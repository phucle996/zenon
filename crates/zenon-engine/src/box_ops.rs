use zenon_box::{
    BoxClaimReq, BoxOpKind, BoxPushInput, BoxRecordOwned, BoxRuleAction, BoxRuleDef,
    BoxRuleTrigger, BoxSchema, BoxWalPush, DEFAULT_BOX_LEASE_MS, DEFAULT_BOX_MAX_RAM_BYTES,
    decode_wal_box_ack, decode_wal_box_push, encode_wal_box_ack, encode_wal_box_push,
    validate_rule_no_cycle, wal_box_tablet_id,
};
use zenon_core::{
    BoxId, BoxRuleId, ColType, CoreClock, Lsn, NamespaceId, ProducerId, RaftTerm, Result,
    StorageEnv, TableId, TableSchema, TxId, Value, ZenonError, decode_tuple, encode_tuple_into,
};
use zenon_planner::{
    BoxOpPlan, BoxRuleActionAst, BoxRuleTriggerAst, CreateBoxRuleStmt, CreateBoxStmt, OutputCol,
    Statement, box_record_output_cols, parse_sql,
};
use zenon_wal::{WalRecord, WalRecordKind};
use zenon_worker::{ExecResult, InsertOutcome, QueryBackend, eval_expr};

use super::{DeferredExecOutcome, ZenonEngine};

#[derive(Debug, Clone)]
pub struct BoxPushOutcome {
    pub seq: Option<u64>,
    pub wal_dirty: bool,
    pub dirty_keys: Vec<(TableId, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingBoxOp {
    Push(BoxWalPush),
    Ack { box_id: BoxId, seq: u64 },
}

impl<E: StorageEnv> ZenonEngine<E> {
    #[inline]
    pub fn box_id_by_name(&self, ns_id: NamespaceId, name: &str) -> Option<BoxId> {
        self.catalog.box_by_name_in_ns(ns_id, name).map(|b| b.id)
    }

    #[inline]
    pub fn box_schema(&self, box_id: BoxId) -> Option<&BoxSchema> {
        self.box_store.schema(box_id)
    }

    #[inline(always)]
    pub fn has_boxes(&self) -> bool {
        !self.box_store.is_empty()
    }

    #[inline(always)]
    pub fn take_ready_boxes(&mut self) -> Vec<BoxId> {
        std::mem::take(&mut self.pending_box_ready)
    }

    pub fn sweep_expired_boxes(&mut self, now_ns: u64, now_ms: u64) {
        if self.box_store.is_empty() {
            return;
        }
        let awakened = self
            .box_store
            .sweep_expired(now_ns, now_ms, Some(&self.data_dir));
        if !awakened.is_empty() {
            self.pending_box_ready.extend(awakened);
        }
    }

    pub fn release_box_claims_for_producer(&mut self, ns_id: NamespaceId, producer: ProducerId) {
        let freed = self.box_store.release_claims_for_producer(ns_id, producer);
        if !freed.is_empty() {
            self.pending_box_ready.extend(freed);
        }
    }

    pub fn box_claim_direct(
        &mut self,
        ns_id: NamespaceId,
        box_id: BoxId,
        producer: ProducerId,
        limit: usize,
        lease_ms: u64,
    ) -> Result<Vec<BoxRecordOwned>> {
        let schema = self
            .box_store
            .schema(box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        if schema.ns_id != ns_id {
            return Err(ZenonError::AuthFailed(
                "cross-namespace box access denied".into(),
            ));
        }
        self.box_store.claim(
            BoxClaimReq {
                box_id,
                owner: producer,
                limit,
                lease_ms,
                now_ns: CoreClock::coarse_ns(),
                now_ms: CoreClock::wall_ms(),
            },
            Some(&self.data_dir),
        )
    }

    pub fn box_nack_direct(
        &mut self,
        ns_id: NamespaceId,
        box_id: BoxId,
        seqs: &[u64],
        producer: ProducerId,
    ) -> Result<u64> {
        let schema = self
            .box_store
            .schema(box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        if schema.ns_id != ns_id {
            return Err(ZenonError::AuthFailed(
                "cross-namespace box access denied".into(),
            ));
        }
        let mut released = 0u64;
        for &seq in seqs {
            if self.box_store.nack(box_id, seq, producer) {
                released += 1;
            }
        }
        if released > 0 {
            self.pending_box_ready.push(box_id);
        }
        Ok(released)
    }

    pub fn box_ack_direct(
        &mut self,
        ns_id: NamespaceId,
        box_id: BoxId,
        seqs: &[u64],
        sync_wal: bool,
    ) -> Result<(u64, bool)> {
        let schema = self
            .box_store
            .schema(box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        if schema.ns_id != ns_id {
            return Err(ZenonError::AuthFailed(
                "cross-namespace box access denied".into(),
            ));
        }
        if seqs.is_empty() {
            return Ok((0, false));
        }
        let tx_id = self.tx_mgr.begin_tx();
        for &seq in seqs {
            self.tx_box_ops
                .entry(tx_id)
                .or_default()
                .push(PendingBoxOp::Ack { box_id, seq });
        }
        let (acked, wal_dirty) = self.commit_tx_box_ops(tx_id, sync_wal)?;
        let _ = self.tx_mgr.commit_tx_deferred(tx_id);
        Ok((acked, wal_dirty))
    }

    pub fn box_push_direct(
        &mut self,
        ns_id: NamespaceId,
        box_id: BoxId,
        key: &[u8],
        payload: &[u8],
        sync_wal: bool,
    ) -> Result<BoxPushOutcome> {
        let schema = self
            .box_store
            .schema(box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        if schema.ns_id != ns_id {
            return Err(ZenonError::AuthFailed(
                "cross-namespace box access denied".into(),
            ));
        }
        let tx_id = self.tx_mgr.begin_tx();
        let prev_ns = self.active_ns;
        self.active_ns = ns_id;
        self.active_tx = Some(tx_id);
        let push_res = self.stage_box_push_with_rules(
            tx_id,
            box_id,
            TableId(0),
            BoxOpKind::Manual,
            key,
            payload,
        );
        self.active_tx = None;
        self.active_ns = prev_ns;

        match push_res {
            Ok(seq_opt) => {
                self.tx_dirty_tables.remove(&tx_id);
                let dirty_keys = self.tx_dirty_keys.remove(&tx_id).unwrap_or_default();
                let _ = self.tx_row_changes.remove(&tx_id);
                let _ = self.tx_use_partitioned_wal.remove(&tx_id);
                let mut wal_dirty = false;
                if sync_wal {
                    self.tx_mgr.commit_tx(tx_id)?;
                } else {
                    self.tx_mgr.commit_tx_deferred(tx_id)?;
                    wal_dirty |= !dirty_keys.is_empty();
                }
                let (_, box_dirty) = self.commit_tx_box_ops(tx_id, sync_wal)?;
                wal_dirty |= box_dirty;
                self.release_tx_locks(tx_id, &dirty_keys);
                Ok(BoxPushOutcome {
                    seq: seq_opt,
                    wal_dirty,
                    dirty_keys,
                })
            }
            Err(e) => {
                self.abort_tx(tx_id);
                Err(e)
            }
        }
    }

    pub(crate) fn abort_tx_box_ops(&mut self, tx_id: TxId) {
        self.tx_box_ops.remove(&tx_id);
    }

    pub(crate) fn commit_tx_box_ops(&mut self, tx_id: TxId, sync_wal: bool) -> Result<(u64, bool)> {
        let Some(ops) = self.tx_box_ops.remove(&tx_id) else {
            return Ok((0, false));
        };
        if ops.is_empty() {
            return Ok((0, false));
        }
        let mut lsns = Vec::with_capacity(ops.len());
        for op in &ops {
            let rec = match op {
                PendingBoxOp::Push(p) => WalRecord {
                    kind: WalRecordKind::BoxPush,
                    tablet_id: wal_box_tablet_id(p.box_id),
                    raft_term: RaftTerm(0),
                    tablet_lsn: Lsn(0),
                    tx_id,
                    payload: encode_wal_box_push(p),
                },
                PendingBoxOp::Ack { box_id, seq } => WalRecord {
                    kind: WalRecordKind::BoxAck,
                    tablet_id: wal_box_tablet_id(*box_id),
                    raft_term: RaftTerm(0),
                    tablet_lsn: Lsn(0),
                    tx_id,
                    payload: encode_wal_box_ack(*box_id, *seq),
                },
            };
            lsns.push(self.tx_mgr.wal_mut().append_record(&rec));
        }
        let wal_dirty = if sync_wal {
            self.tx_mgr.wal_mut().flush_group_commit(true)?;
            self.wal_sync_barriers += 1;
            false
        } else {
            true
        };
        let now_ms = CoreClock::wall_ms();
        let mut applied = 0u64;
        for (op, lsn) in ops.into_iter().zip(lsns) {
            match op {
                PendingBoxOp::Push(p) => {
                    let bid = p.box_id;
                    if self.box_store.push_committed(
                        bid,
                        BoxPushInput {
                            seq: p.seq,
                            created_ms: p.created_ms,
                            source_table: p.source_table,
                            op: p.op,
                            key: &p.key,
                            payload: &p.payload,
                        },
                        lsn,
                        Some(&self.data_dir),
                    )? {
                        applied += 1;
                        self.pending_box_ready.push(bid);
                    }
                }
                PendingBoxOp::Ack { box_id, seq } => {
                    if self
                        .box_store
                        .ack(box_id, seq, lsn, Some(&self.data_dir), now_ms)?
                    {
                        applied += 1;
                    }
                }
            }
        }
        Ok((applied, wal_dirty))
    }

    pub(crate) fn replay_recovered_box_wal(&mut self, records: &[WalRecord]) -> Result<()> {
        for rec in records {
            match rec.kind {
                WalRecordKind::BoxPush => {
                    let push = decode_wal_box_push(&rec.payload)?;
                    self.box_store.replay_wal_push(&push, rec.tablet_lsn);
                }
                WalRecordKind::BoxAck => {
                    let (box_id, seq) = decode_wal_box_ack(&rec.payload)?;
                    self.box_store.replay_wal_ack(
                        box_id,
                        seq,
                        rec.tablet_lsn,
                        Some(&self.data_dir),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn checkpoint_boxes(&mut self, checkpoint_lsn: Lsn) -> Result<Vec<(BoxId, Lsn)>> {
        if self.box_store.is_empty() {
            return Ok(Vec::new());
        }
        self.box_store
            .checkpoint_all(&self.data_dir, checkpoint_lsn, CoreClock::wall_ms())
    }

    pub(crate) fn fire_table_box_rules(
        &mut self,
        tx_id: TxId,
        schema: &TableSchema,
        op: BoxOpKind,
        pk_bytes: &[u8],
        row: &[Value],
    ) -> Result<()> {
        if self.catalog.box_rules.is_empty() {
            return Ok(());
        }
        let matching: Vec<(BoxId, Option<u16>, Option<u16>)> = self
            .catalog
            .box_rules
            .iter()
            .filter_map(|r| {
                if r.ns_id != schema.tenant_id {
                    return None;
                }
                let BoxRuleTrigger::TableWrite {
                    table_id,
                    on_insert,
                    on_update,
                    on_delete,
                } = r.trigger
                else {
                    return None;
                };
                if table_id != schema.id {
                    return None;
                }
                let fires = match op {
                    BoxOpKind::Insert => on_insert,
                    BoxOpKind::Update => on_update,
                    BoxOpKind::Delete => on_delete,
                    BoxOpKind::Manual => false,
                };
                if !fires {
                    return None;
                }
                if let BoxRuleAction::PushIntoBox {
                    box_id,
                    key_col,
                    payload_col,
                } = r.action
                {
                    Some((box_id, key_col, payload_col))
                } else {
                    None
                }
            })
            .collect();
        if matching.is_empty() {
            return Ok(());
        }

        let mut default_tuple: Option<Vec<u8>> = None;
        for (box_id, key_col, payload_col) in matching {
            let key_buf: Vec<u8> = match key_col {
                Some(col_idx) => row
                    .get(col_idx as usize)
                    .map(value_to_box_bytes)
                    .unwrap_or_default(),
                None => pk_bytes.to_vec(),
            };
            let payload_buf: Vec<u8> = match payload_col {
                Some(col_idx) => row
                    .get(col_idx as usize)
                    .map(value_to_box_bytes)
                    .unwrap_or_default(),
                None => {
                    if default_tuple.is_none() {
                        let mut encoded = Vec::with_capacity(64);
                        encode_tuple_into(schema, row, &mut encoded)?;
                        default_tuple = Some(encoded);
                    }
                    default_tuple.as_ref().unwrap().clone()
                }
            };
            let _ = self.stage_box_push_with_rules(
                tx_id,
                box_id,
                schema.id,
                op,
                &key_buf,
                &payload_buf,
            )?;
        }
        Ok(())
    }

    pub(crate) fn stage_box_push_with_rules(
        &mut self,
        tx_id: TxId,
        box_id: BoxId,
        source_table: TableId,
        op: BoxOpKind,
        key: &[u8],
        payload: &[u8],
    ) -> Result<Option<u64>> {
        let now_ms = CoreClock::wall_ms();
        let dedup = self
            .box_store
            .schema(box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?
            .dedup;
        if dedup && !key.is_empty() {
            if self
                .box_store
                .check_dedup(box_id, key, now_ms, Some(&self.data_dir))?
            {
                return Ok(None);
            }
            if let Some(staged) = self.tx_box_ops.get(&tx_id)
                && staged.iter().any(
                    |o| matches!(o, PendingBoxOp::Push(p) if p.box_id == box_id && p.key == key),
                )
            {
                return Ok(None);
            }
        }
        let seq = self.box_store.alloc_seq(box_id)?;
        let wal_push = BoxWalPush {
            box_id,
            seq,
            created_ms: now_ms,
            source_table,
            op,
            key: key.to_vec(),
            payload: payload.to_vec(),
        };
        self.tx_box_ops
            .entry(tx_id)
            .or_default()
            .push(PendingBoxOp::Push(wal_push));

        let apply_rules: Vec<(TableId, bool, bool)> = self
            .catalog
            .box_rules
            .iter()
            .filter_map(|r| {
                if !matches!(r.trigger, BoxRuleTrigger::BoxPush { box_id: b } if b == box_id) {
                    return None;
                }
                if let BoxRuleAction::ApplyIntoTable {
                    table_id,
                    on_conflict_nothing,
                    consume,
                } = r.action
                {
                    Some((table_id, on_conflict_nothing, consume))
                } else {
                    None
                }
            })
            .collect();

        let mut should_consume = false;
        for (target_table_id, on_conflict_nothing, consume) in apply_rules {
            let target_schema = self
                .catalog
                .by_id
                .get(&target_table_id)
                .ok_or_else(|| {
                    ZenonError::NotFound(format!("table {} not found", target_table_id.0))
                })?
                .clone();
            let row = decode_tuple(&target_schema, payload).map_err(|e| {
                ZenonError::InvalidArg(format!(
                    "cannot apply box payload into table '{}': {e}",
                    target_schema.name
                ))
            })?;
            match self.insert_row(target_table_id, row)? {
                InsertOutcome::Inserted(_) => {}
                InsertOutcome::Conflict { .. } => {
                    if !on_conflict_nothing {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in table '{}'",
                            target_schema.name
                        )));
                    }
                }
            }
            should_consume |= consume;
        }
        if should_consume {
            self.tx_box_ops
                .entry(tx_id)
                .or_default()
                .push(PendingBoxOp::Ack { box_id, seq });
        }
        Ok(Some(seq))
    }

    pub(crate) fn stage_box_pop(
        &mut self,
        tx_id: TxId,
        ns_id: NamespaceId,
        box_name: &str,
        limit: usize,
    ) -> Result<Vec<BoxRecordOwned>> {
        let box_id = self
            .box_id_by_name(ns_id, box_name)
            .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
        let producer = self.effective_producer(ns_id);
        let recs = self.box_store.claim(
            BoxClaimReq {
                box_id,
                owner: producer,
                limit,
                lease_ms: DEFAULT_BOX_LEASE_MS,
                now_ns: CoreClock::coarse_ns(),
                now_ms: CoreClock::wall_ms(),
            },
            Some(&self.data_dir),
        )?;
        let staged = self.tx_box_ops.entry(tx_id).or_default();
        for r in &recs {
            staged.push(PendingBoxOp::Ack { box_id, seq: r.seq });
        }
        Ok(recs)
    }

    pub(crate) fn exec_box_claim_rows(
        &mut self,
        ns_id: NamespaceId,
        box_name: &str,
        limit: usize,
        lease_ms: u64,
    ) -> Result<Vec<BoxRecordOwned>> {
        let box_id = self
            .box_id_by_name(ns_id, box_name)
            .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
        let producer = self.effective_producer(ns_id);
        self.box_store.claim(
            BoxClaimReq {
                box_id,
                owner: producer,
                limit,
                lease_ms,
                now_ns: CoreClock::coarse_ns(),
                now_ms: CoreClock::wall_ms(),
            },
            Some(&self.data_dir),
        )
    }

    #[inline]
    fn effective_producer(&self, ns_id: NamespaceId) -> ProducerId {
        self.active_producer
            .filter(|(p_ns, _)| *p_ns == ns_id)
            .map(|(_, pid)| pid)
            .unwrap_or_else(|| ProducerId::new("local").unwrap())
    }

    pub(crate) fn try_exec_box_sql(
        &mut self,
        ns_id: NamespaceId,
        _conn_tx: &mut Option<TxId>,
        trimmed: &str,
        _params: &[Value],
        _sync_wal: bool,
    ) -> Option<Result<DeferredExecOutcome>> {
        if !looks_like_box_ddl(trimmed) {
            return None;
        }
        let stmt = match parse_sql(trimmed) {
            Ok(s) => s,
            Err(_) => return None,
        };
        match stmt {
            Statement::CreateBox(s) => Some(self.exec_create_box(ns_id, &s)),
            Statement::DropBox { name, if_exists } => {
                Some(self.exec_drop_box(ns_id, &name, if_exists))
            }
            Statement::ShowBoxes => Some(Ok(DeferredExecOutcome::clean(
                self.exec_show_boxes(ns_id),
                false,
            ))),
            Statement::CreateBoxRule(s) => Some(self.exec_create_box_rule(ns_id, &s)),
            Statement::DropBoxRule { name, if_exists } => {
                Some(self.exec_drop_box_rule(ns_id, &name, if_exists))
            }
            Statement::ShowBoxRules => Some(Ok(DeferredExecOutcome::clean(
                self.exec_show_box_rules(ns_id),
                false,
            ))),
            _ => None,
        }
    }

    fn exec_create_box(
        &mut self,
        ns_id: NamespaceId,
        stmt: &CreateBoxStmt,
    ) -> Result<DeferredExecOutcome> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "system namespace is read-only".into(),
            ));
        }
        if self.catalog.box_by_name_in_ns(ns_id, &stmt.name).is_some() {
            if stmt.if_not_exists {
                return Ok(DeferredExecOutcome::clean(
                    empty_tag_result("CREATE BOX"),
                    false,
                ));
            }
            return Err(ZenonError::DuplicateKey(format!(
                "box '{}' already exists",
                stmt.name
            )));
        }
        let box_id = BoxId(self.catalog.next_box_id);
        self.catalog.next_box_id = self.catalog.next_box_id.saturating_add(1);
        let schema = BoxSchema {
            id: box_id,
            ns_id,
            name: stmt.name.clone(),
            retention_ms: stmt.retention_ms,
            max_ram_bytes: stmt.max_ram_bytes.unwrap_or(DEFAULT_BOX_MAX_RAM_BYTES),
            dedup: stmt.dedup,
        };
        self.box_store.create_box(schema.clone())?;
        self.catalog.insert_box(schema);
        self.catalog.epoch = self.catalog.epoch.saturating_add(1);
        self.persist_catalog()?;
        Ok(DeferredExecOutcome::clean(
            empty_tag_result("CREATE BOX"),
            true,
        ))
    }

    fn exec_drop_box(
        &mut self,
        ns_id: NamespaceId,
        name: &str,
        if_exists: bool,
    ) -> Result<DeferredExecOutcome> {
        let Some(box_id) = self.box_id_by_name(ns_id, name) else {
            if if_exists {
                return Ok(DeferredExecOutcome::clean(
                    empty_tag_result("DROP BOX"),
                    false,
                ));
            }
            return Err(ZenonError::NotFound(format!("box '{name}' not found")));
        };
        self.box_store.drop_box(box_id, Some(&self.data_dir));
        self.catalog.remove_box(box_id);
        self.catalog.epoch = self.catalog.epoch.saturating_add(1);
        self.persist_catalog()?;
        Ok(DeferredExecOutcome::clean(
            empty_tag_result("DROP BOX"),
            true,
        ))
    }

    fn exec_show_boxes(&self, ns_id: NamespaceId) -> ExecResult {
        let mut list: Vec<&BoxSchema> = self
            .catalog
            .boxes
            .values()
            .filter(|b| b.ns_id == ns_id)
            .collect();
        list.sort_by_key(|b| b.id);
        let rows: Vec<Vec<Value>> = list
            .into_iter()
            .map(|b| {
                let st = self.box_store.stats(b.id).unwrap_or_default();
                vec![
                    Value::Int64(i64::from(b.id.0)),
                    Value::Text(b.name.clone()),
                    Value::Bool(b.dedup),
                    Value::Int64(b.retention_ms as i64),
                    Value::Int64(st.live_records as i64),
                    Value::Int64(st.claimed_records as i64),
                    Value::Int64(st.slab_count as i64),
                    Value::Int64(st.resident_bytes as i64),
                    Value::Int64(st.total_bytes as i64),
                ]
            })
            .collect();
        let count = rows.len() as u64;
        ExecResult {
            columns: vec![
                OutputCol {
                    name: "box_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "dedup".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "retention_ms".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "live".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "claimed".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "slabs".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "ram_bytes".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "total_bytes".into(),
                    col_type: ColType::Int64,
                },
            ],
            rows,
            rows_affected: count,
            command_tag: "SHOW BOXES".into(),
            batches_yielded: 0,
        }
    }

    fn exec_create_box_rule(
        &mut self,
        ns_id: NamespaceId,
        stmt: &CreateBoxRuleStmt,
    ) -> Result<DeferredExecOutcome> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "system namespace is read-only".into(),
            ));
        }
        if self
            .catalog
            .box_rules
            .iter()
            .any(|r| r.ns_id == ns_id && r.name.eq_ignore_ascii_case(&stmt.name))
        {
            return Err(ZenonError::DuplicateKey(format!(
                "box rule '{}' already exists",
                stmt.name
            )));
        }

        let (trigger, source_schema_opt) = match &stmt.trigger {
            BoxRuleTriggerAst::TableWrite {
                table,
                on_insert,
                on_update,
                on_delete,
            } => {
                let schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, table)
                    .ok_or_else(|| ZenonError::NotFound(format!("table '{table}' not found")))?
                    .clone();
                (
                    BoxRuleTrigger::TableWrite {
                        table_id: schema.id,
                        on_insert: *on_insert,
                        on_update: *on_update,
                        on_delete: *on_delete,
                    },
                    Some(schema),
                )
            }
            BoxRuleTriggerAst::BoxPush { box_name } => {
                let bid = self
                    .box_id_by_name(ns_id, box_name)
                    .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
                (BoxRuleTrigger::BoxPush { box_id: bid }, None)
            }
        };

        let action = match &stmt.action {
            BoxRuleActionAst::PushIntoBox {
                box_name,
                key_col,
                payload_col,
            } => {
                let bid = self
                    .box_id_by_name(ns_id, box_name)
                    .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
                let resolve_col = |col_name: &Option<String>| -> Result<Option<u16>> {
                    let Some(name) = col_name else {
                        return Ok(None);
                    };
                    let Some(schema) = source_schema_opt.as_ref() else {
                        return Err(ZenonError::InvalidSql(
                            "column selector requires WHEN TABLE trigger".into(),
                        ));
                    };
                    let idx = schema
                        .cols
                        .iter()
                        .position(|c| c.name.eq_ignore_ascii_case(name))
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!(
                                "column '{name}' not found in table '{}'",
                                schema.name
                            ))
                        })?;
                    Ok(Some(idx as u16))
                };
                BoxRuleAction::PushIntoBox {
                    box_id: bid,
                    key_col: resolve_col(key_col)?,
                    payload_col: resolve_col(payload_col)?,
                }
            }
            BoxRuleActionAst::ApplyIntoTable {
                table,
                on_conflict_nothing,
                consume,
            } => {
                let schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, table)
                    .ok_or_else(|| ZenonError::NotFound(format!("table '{table}' not found")))?;
                BoxRuleAction::ApplyIntoTable {
                    table_id: schema.id,
                    on_conflict_nothing: *on_conflict_nothing,
                    consume: *consume,
                }
            }
        };

        let rule_id = BoxRuleId(self.catalog.next_box_rule_id);
        let rule = BoxRuleDef {
            id: rule_id,
            ns_id,
            name: stmt.name.clone(),
            trigger,
            action,
        };
        validate_rule_no_cycle(&self.catalog.box_rules, &rule)?;
        self.catalog.next_box_rule_id = self.catalog.next_box_rule_id.saturating_add(1);
        self.catalog.box_rules.push(rule);
        self.catalog.epoch += 1;
        self.persist_catalog()?;
        Ok(DeferredExecOutcome::clean(
            empty_tag_result("CREATE BOX RULE"),
            false,
        ))
    }

    fn exec_drop_box_rule(
        &mut self,
        ns_id: NamespaceId,
        name: &str,
        if_exists: bool,
    ) -> Result<DeferredExecOutcome> {
        let before = self.catalog.box_rules.len();
        self.catalog
            .box_rules
            .retain(|r| !(r.ns_id == ns_id && r.name.eq_ignore_ascii_case(name)));
        if self.catalog.box_rules.len() == before {
            if if_exists {
                return Ok(DeferredExecOutcome::clean(
                    empty_tag_result("DROP BOX RULE"),
                    false,
                ));
            }
            return Err(ZenonError::NotFound(format!("box rule '{name}' not found")));
        }
        self.catalog.epoch += 1;
        self.persist_catalog()?;
        Ok(DeferredExecOutcome::clean(
            empty_tag_result("DROP BOX RULE"),
            false,
        ))
    }

    fn exec_show_box_rules(&self, ns_id: NamespaceId) -> ExecResult {
        let rows: Vec<Vec<Value>> = self
            .catalog
            .box_rules
            .iter()
            .filter(|r| r.ns_id == ns_id)
            .map(|r| {
                let trig = match r.trigger {
                    BoxRuleTrigger::TableWrite {
                        table_id,
                        on_insert,
                        on_update,
                        on_delete,
                    } => {
                        let tname = self
                            .catalog
                            .by_id
                            .get(&table_id)
                            .map_or("?", |s| s.name.as_str());
                        let mut evs = Vec::new();
                        if on_insert {
                            evs.push("INSERT");
                        }
                        if on_update {
                            evs.push("UPDATE");
                        }
                        if on_delete {
                            evs.push("DELETE");
                        }
                        format!("TABLE {tname} ON {}", evs.join(","))
                    }
                    BoxRuleTrigger::BoxPush { box_id } => {
                        let bname = self
                            .catalog
                            .boxes
                            .get(&box_id)
                            .map_or("?", |b| b.name.as_str());
                        format!("BOX {bname} ON PUSH")
                    }
                };
                let act = match r.action {
                    BoxRuleAction::PushIntoBox { box_id, .. } => {
                        let bname = self
                            .catalog
                            .boxes
                            .get(&box_id)
                            .map_or("?", |b| b.name.as_str());
                        format!("PUSH INTO {bname}")
                    }
                    BoxRuleAction::ApplyIntoTable {
                        table_id, consume, ..
                    } => {
                        let tname = self
                            .catalog
                            .by_id
                            .get(&table_id)
                            .map_or("?", |s| s.name.as_str());
                        if consume {
                            format!("APPLY INTO {tname} CONSUME")
                        } else {
                            format!("APPLY INTO {tname}")
                        }
                    }
                };
                vec![
                    Value::Int64(i64::from(r.id.0)),
                    Value::Text(r.name.clone()),
                    Value::Text(trig),
                    Value::Text(act),
                ]
            })
            .collect();
        let count = rows.len() as u64;
        ExecResult {
            columns: vec![
                OutputCol {
                    name: "rule_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "trigger".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "action".into(),
                    col_type: ColType::Text,
                },
            ],
            rows,
            rows_affected: count,
            command_tag: "SHOW BOX RULES".into(),
            batches_yielded: 0,
        }
    }

    pub(crate) fn exec_box_op_plan(
        &mut self,
        ns_id: NamespaceId,
        conn_tx: &mut Option<TxId>,
        op: &BoxOpPlan,
        params: &[Value],
        sync_wal: bool,
    ) -> Result<DeferredExecOutcome> {
        match op {
            BoxOpPlan::Peek {
                box_name,
                limit,
                as_json,
                ..
            } => {
                let box_id = self
                    .box_id_by_name(ns_id, box_name)
                    .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
                let recs = self.box_store.peek(
                    box_id,
                    *limit,
                    CoreClock::wall_ms(),
                    Some(&self.data_dir),
                )?;
                if *as_json {
                    return Ok(DeferredExecOutcome::clean(
                        self.format_box_records_json(&recs),
                        false,
                    ));
                }
                Ok(DeferredExecOutcome::clean(
                    format_box_records_raw(&recs),
                    false,
                ))
            }
            BoxOpPlan::Claim {
                box_name,
                limit,
                lease_ms,
                ..
            } => {
                let recs = self.exec_box_claim_rows(ns_id, box_name, *limit, *lease_ms)?;
                Ok(DeferredExecOutcome::clean(
                    format_box_records_raw(&recs),
                    false,
                ))
            }
            BoxOpPlan::Push {
                box_name,
                key_expr,
                payload_expr,
                ..
            } => {
                let box_id = self
                    .box_id_by_name(ns_id, box_name)
                    .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
                let key_val = eval_expr(key_expr, &[], params)?;
                let pay_val = eval_expr(payload_expr, &[], params)?;
                let key_bytes = value_to_box_bytes(&key_val);
                let pay_bytes = value_to_box_bytes(&pay_val);
                let (tx_id, auto_commit) = match *conn_tx {
                    Some(tx) => (tx, false),
                    None => (self.tx_mgr.begin_tx(), true),
                };
                let prev_ns = self.active_ns;
                self.active_ns = ns_id;
                self.active_tx = Some(tx_id);
                let res = self.stage_box_push_with_rules(
                    tx_id,
                    box_id,
                    TableId(0),
                    BoxOpKind::Manual,
                    &key_bytes,
                    &pay_bytes,
                );
                self.active_tx = None;
                self.active_ns = prev_ns;
                match res {
                    Ok(seq_opt) => {
                        let mut wal_dirty = false;
                        let mut dirty_keys = Vec::new();
                        if auto_commit {
                            self.tx_dirty_tables.remove(&tx_id);
                            dirty_keys = self.tx_dirty_keys.remove(&tx_id).unwrap_or_default();
                            let _ = self.tx_row_changes.remove(&tx_id);
                            let _ = self.tx_use_partitioned_wal.remove(&tx_id);
                            if sync_wal {
                                self.tx_mgr.commit_tx(tx_id)?;
                            } else {
                                self.tx_mgr.commit_tx_deferred(tx_id)?;
                                wal_dirty |= !dirty_keys.is_empty();
                            }
                            let (_, box_dirty) = self.commit_tx_box_ops(tx_id, sync_wal)?;
                            wal_dirty |= box_dirty;
                            self.release_tx_locks(tx_id, &dirty_keys);
                        }
                        let rows = match seq_opt {
                            Some(seq) => vec![vec![Value::Int64(seq as i64)]],
                            None => Vec::new(),
                        };
                        let count = rows.len() as u64;
                        Ok(DeferredExecOutcome {
                            result: ExecResult {
                                columns: vec![OutputCol {
                                    name: "seq".into(),
                                    col_type: ColType::Int64,
                                }],
                                rows,
                                rows_affected: count,
                                command_tag: format!("BOX PUSH {count}"),
                                batches_yielded: 0,
                            },
                            wal_dirty,
                            full_snapshot_rebuild: false,
                            dirty_keys,
                            committed_changes: Vec::new(),
                            blocked_waiter: None,
                            blocked_autocommit_tx: None,
                        })
                    }
                    Err(e) => {
                        if auto_commit {
                            self.abort_tx(tx_id);
                        }
                        Err(e)
                    }
                }
            }
            BoxOpPlan::Ack { box_name, seqs } => {
                let box_id = self
                    .box_id_by_name(ns_id, box_name)
                    .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
                let (tx_id, auto_commit) = match *conn_tx {
                    Some(tx) => (tx, false),
                    None => (self.tx_mgr.begin_tx(), true),
                };
                let staged = self.tx_box_ops.entry(tx_id).or_default();
                for &seq in seqs {
                    staged.push(PendingBoxOp::Ack { box_id, seq });
                }
                let (acked, wal_dirty) = if auto_commit {
                    let (a, d) = self.commit_tx_box_ops(tx_id, sync_wal)?;
                    let _ = self.tx_mgr.commit_tx_deferred(tx_id);
                    (a, d)
                } else {
                    (seqs.len() as u64, false)
                };
                Ok(DeferredExecOutcome {
                    result: ExecResult {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        rows_affected: acked,
                        command_tag: format!("BOX ACK {acked}"),
                        batches_yielded: 0,
                    },
                    wal_dirty,
                    full_snapshot_rebuild: false,
                    dirty_keys: Vec::new(),
                    committed_changes: Vec::new(),
                    blocked_waiter: None,
                    blocked_autocommit_tx: None,
                })
            }
            BoxOpPlan::Pop {
                box_name, limit, ..
            } => {
                let (tx_id, auto_commit) = match *conn_tx {
                    Some(tx) => (tx, false),
                    None => (self.tx_mgr.begin_tx(), true),
                };
                let recs = self.stage_box_pop(tx_id, ns_id, box_name, *limit)?;
                let wal_dirty = if auto_commit {
                    let (_, d) = self.commit_tx_box_ops(tx_id, sync_wal)?;
                    let _ = self.tx_mgr.commit_tx_deferred(tx_id);
                    d
                } else {
                    false
                };
                Ok(DeferredExecOutcome {
                    result: format_box_records_raw(&recs),
                    wal_dirty,
                    full_snapshot_rebuild: false,
                    dirty_keys: Vec::new(),
                    committed_changes: Vec::new(),
                    blocked_waiter: None,
                    blocked_autocommit_tx: None,
                })
            }
        }
    }

    fn format_box_records_json(&self, recs: &[BoxRecordOwned]) -> ExecResult {
        let rows: Vec<Vec<Value>> = recs
            .iter()
            .map(|r| {
                let payload_json = self.decode_box_payload_for_debug(r.source_table, &r.payload);
                let key_str = match std::str::from_utf8(&r.key) {
                    Ok(s) => s.to_owned(),
                    Err(_) => hex_encode(&r.key),
                };
                vec![
                    Value::Int64(r.seq as i64),
                    Value::Text(key_str),
                    Value::Text(payload_json),
                    Value::Int64(i64::from(r.source_table.0)),
                    Value::Text(r.op.as_str().into()),
                    Value::Timestamp(r.created_ms as i64),
                ]
            })
            .collect();
        let count = rows.len() as u64;
        ExecResult {
            columns: vec![
                OutputCol {
                    name: "seq".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "key".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "payload_json".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "source_table".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "op".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "created_at".into(),
                    col_type: ColType::Timestamp,
                },
            ],
            rows,
            rows_affected: count,
            command_tag: format!("SELECT {count}"),
            batches_yielded: 0,
        }
    }

    fn decode_box_payload_for_debug(&self, source_table: TableId, payload: &[u8]) -> String {
        if source_table.0 != 0
            && let Some(schema) = self.catalog.by_id.get(&source_table)
            && let Ok(vals) = decode_tuple(schema, payload)
        {
            let mut obj = serde_json::Map::with_capacity(schema.cols.len());
            for (col, val) in schema.cols.iter().zip(vals.iter()) {
                obj.insert(col.name.clone(), value_to_json(val));
            }
            return serde_json::Value::Object(obj).to_string();
        }
        if let Ok(s) = std::str::from_utf8(payload) {
            return s.to_owned();
        }
        format!("0x{}", hex_encode(payload))
    }
}

#[inline]
pub(crate) fn looks_like_box_ddl(trimmed: &str) -> bool {
    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    (first.eq_ignore_ascii_case("create") && second.eq_ignore_ascii_case("box"))
        || (first.eq_ignore_ascii_case("drop") && second.eq_ignore_ascii_case("box"))
        || (first.eq_ignore_ascii_case("show")
            && (second.eq_ignore_ascii_case("boxes") || second.eq_ignore_ascii_case("box")))
}

#[inline]
pub(crate) fn format_box_records_raw(recs: &[BoxRecordOwned]) -> ExecResult {
    let rows = box_records_to_rows(recs);
    let count = rows.len() as u64;
    ExecResult {
        columns: box_record_output_cols(),
        rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: 0,
    }
}

pub(crate) fn box_records_to_rows(recs: &[BoxRecordOwned]) -> Vec<Vec<Value>> {
    recs.iter()
        .map(|r| {
            vec![
                Value::Int64(r.seq as i64),
                Value::Bytes(r.key.clone()),
                Value::Bytes(r.payload.clone()),
                Value::Int64(i64::from(r.source_table.0)),
                Value::Text(r.op.as_str().into()),
                Value::Timestamp(r.created_ms as i64),
            ]
        })
        .collect()
}

#[inline]
pub(crate) fn value_to_box_bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::Null => Vec::new(),
        Value::Bytes(b) | Value::Jsonb(b) => b.clone(),
        Value::Text(s) => s.as_bytes().to_vec(),
        Value::Int64(n) | Value::Timestamp(n) => n.to_string().into_bytes(),
        Value::Int32(n) => n.to_string().into_bytes(),
        Value::Float64(f) => f.to_string().into_bytes(),
        Value::Bool(b) => {
            if *b {
                b"true".to_vec()
            } else {
                b"false".to_vec()
            }
        }
        Value::Uuid(u) => u.to_vec(),
        Value::Ulid(u) => u.to_vec(),
        Value::Decimal64 { val, scale } => zenon_core::format_decimal64(*val, *scale).into_bytes(),
        Value::Decimal128 { raw, scale } => {
            zenon_core::format_decimal128(zenon_core::dec128_to_i128(*raw), *scale).into_bytes()
        }
    }
}

fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int32(n) => serde_json::Value::Number(i64::from(*n).into()),
        Value::Int64(n) | Value::Timestamp(n) => serde_json::Value::Number((*n).into()),
        Value::Float64(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Bytes(b) => serde_json::Value::String(format!("0x{}", hex_encode(b))),
        Value::Jsonb(b) => serde_json::from_slice(b)
            .unwrap_or_else(|_| serde_json::Value::String(format!("0x{}", hex_encode(b)))),
        Value::Uuid(u) => serde_json::Value::String(zenon_core::format_uuid_string(u)),
        Value::Ulid(u) => serde_json::Value::String(zenon_core::format_ulid_string(u)),
        Value::Decimal64 { val, scale } => {
            serde_json::Value::String(zenon_core::format_decimal64(*val, *scale))
        }
        Value::Decimal128 { raw, scale } => serde_json::Value::String(
            zenon_core::format_decimal128(zenon_core::dec128_to_i128(*raw), *scale),
        ),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn empty_tag_result(tag: &str) -> ExecResult {
    ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: tag.into(),
        batches_yielded: 0,
    }
}
