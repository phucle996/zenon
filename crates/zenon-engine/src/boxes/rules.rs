use zenon_box::{
    BoxClaimReq, BoxOpKind, BoxRecordOwned, BoxRuleAction, BoxRuleTrigger, BoxWalPush,
    DEFAULT_BOX_LEASE_MS,
};
use zenon_core::{
    BoxId, CoreClock, NamespaceId, ProducerId, Result, StorageEnv, TableId, TableSchema, TxId,
    Value, ZenonError, decode_tuple, encode_tuple_into,
};
use zenon_worker::{InsertOutcome, QueryBackend};

use super::PendingBoxOp;
use super::sql::value_to_box_bytes;
use crate::ZenonEngine;

impl<E: StorageEnv> ZenonEngine<E> {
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
                None => match &default_tuple {
                    Some(encoded) => encoded.clone(),
                    None => {
                        let mut encoded = Vec::with_capacity(64);
                        encode_tuple_into(schema, row, &mut encoded)?;
                        default_tuple = Some(encoded.clone());
                        encoded
                    }
                },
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
            if let Some(scratch) = self.tx_state.get(&tx_id)
                && scratch.box_ops.iter().any(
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
        self.tx_state
            .entry(tx_id)
            .or_default()
            .box_ops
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
            self.tx_state
                .entry(tx_id)
                .or_default()
                .box_ops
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
        let staged = &mut self.tx_state.entry(tx_id).or_default().box_ops;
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
            .unwrap_or(ProducerId::LOCAL)
    }
}
