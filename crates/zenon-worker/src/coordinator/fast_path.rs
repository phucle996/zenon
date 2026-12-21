use zenon_core::{IndexId, Lsn, PreAggregates, Result, StorageEnv, TableId, TabletId, TxId};
use zenon_storage::{
    Tablet, decode_wal_delete_payload, decode_wal_put_payload, encode_wal_delete_payload,
    encode_wal_put_payload,
};
use zenon_wal::{
    PartitionedWalCluster, RecoveredPartitionedRecord, ShardWriteItem, WalRecord, WalRecordKind,
};

use super::{RowDelta, TxManager, TxWriteSet, wal_tablet_id};

const PART_OP_BASE_PUT: u8 = 1;
const PART_OP_BASE_DEL: u8 = 2;
const PART_OP_GLOBAL_IDX_PUT: u8 = 3;
const PART_OP_GLOBAL_IDX_DEL: u8 = 4;

fn encode_tagged_payload(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(tag);
    out.extend_from_slice(body);
    out
}

fn encode_tagged_idx_payload(tag: u8, idx_id: IndexId, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&idx_id.0.to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn tablet_has_newer_or_equal_tx(tablet: &Tablet, pk_bytes: &[u8], tx_id: TxId) -> bool {
    if let Some((meta, _)) = tablet.hot.get_raw(pk_bytes)
        && meta.tx_id >= tx_id
    {
        return true;
    }
    if let Some((meta, _)) = tablet.delta.overlay.get_raw(pk_bytes)
        && meta.tx_id >= tx_id
    {
        return true;
    }
    if let Some(cold) = tablet.cold.as_ref()
        && let Some((page_idx, row_idx, _)) = cold.find_row_by_key(pk_bytes)
        && cold.pages[page_idx].row_tx_id(row_idx) >= tx_id
    {
        return true;
    }
    false
}

impl<E: StorageEnv> TxManager<E> {
    pub fn begin_tx(&mut self) -> TxId {
        let tx_id = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
        self.tx_table.begin(tx_id);
        self.write_sets.insert(tx_id, TxWriteSet::default());
        tx_id
    }

    pub fn tx_pre_aggregates(
        &self,
        tx_id: TxId,
        table_id: TableId,
        col_idx: usize,
    ) -> Option<PreAggregates> {
        let store = self.tables.get(&table_id)?;
        if col_idx >= store.schema.cols.len() {
            return None;
        }
        if let Some(ws) = self.write_sets.get(&tx_id)
            && ws.ops.keys().any(|(tid, _)| *tid == table_id)
        {
            return None;
        }

        let mut combined = PreAggregates::default();
        let mut any_tablet = false;
        for tablet in store.tablets_iter() {
            any_tablet = true;
            if !tablet.hot.is_empty()
                || tablet.delta.dead_count() > 0
                || !tablet.delta.overlay.is_empty()
            {
                return None;
            }
            let cold = tablet.cold.as_ref()?;
            if !cold.all_visible {
                return None;
            }
            combined.merge(&cold.tablet_pre_aggregates[col_idx]);
        }
        if !any_tablet {
            return None;
        }
        Some(combined)
    }

    pub fn commit_tx(&mut self, tx_id: TxId) -> Result<TxId> {
        self.commit_tx_with_sync(tx_id, true)
    }

    pub fn commit_tx_deferred(&mut self, tx_id: TxId) -> Result<TxId> {
        self.commit_tx_with_sync(tx_id, false)
    }

    fn commit_tx_with_sync(&mut self, tx_id: TxId, sync_wal: bool) -> Result<TxId> {
        if self.staged_contexts.contains_key(&tx_id) {
            return self.resolve_staged_tx(tx_id);
        }
        self.ensure_tx_pending(tx_id)?;
        let ws = self.write_sets.remove(&tx_id).unwrap_or_default();
        if ws.ops.is_empty() {
            let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
            self.tx_table.commit(tx_id, commit_ts);
            return Ok(commit_ts);
        }

        let plan = match self.validate_and_plan_commit(tx_id, &ws) {
            Ok(p) => p,
            Err(e) => {
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        };

        let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);

        if plan.touched_base_tablets.len() == 1 && !plan.has_global_index_ops {
            let mut applied_lsns: Vec<(TableId, TabletId, Lsn)> =
                Vec::with_capacity(plan.base_ops.len());
            for op in &plan.base_ops {
                let store = self.tables.get(&op.table_id).unwrap();
                let tablet = store.tablet(op.tablet_id).unwrap();
                let wal_tid = wal_tablet_id(op.table_id, None, op.tablet_id);
                let rec = match &op.tuple_bytes {
                    Some(tuple) => WalRecord {
                        kind: WalRecordKind::Put,
                        tablet_id: wal_tid,
                        raft_term: tablet.raft_term,
                        tablet_lsn: Lsn(0),
                        tx_id: commit_ts,
                        payload: encode_wal_put_payload(
                            op.table_id,
                            &op.part_bytes,
                            &op.pk_bytes,
                            tuple,
                        ),
                    },
                    None => WalRecord {
                        kind: WalRecordKind::Delete,
                        tablet_id: wal_tid,
                        raft_term: tablet.raft_term,
                        tablet_lsn: Lsn(0),
                        tx_id: commit_ts,
                        payload: encode_wal_delete_payload(
                            op.table_id,
                            &op.part_bytes,
                            &op.pk_bytes,
                        ),
                    },
                };
                let lsn = self.wal.append_record(&rec);
                applied_lsns.push((op.table_id, op.tablet_id, lsn));
            }
            if sync_wal {
                self.wal.flush_group_commit(true)?;
            }

            for (op, (_, _, lsn)) in plan.base_ops.into_iter().zip(applied_lsns) {
                let store = self.tables.get_mut(&op.table_id).unwrap();
                let tablet = store.tablet_mut(op.tablet_id).unwrap();
                match op.tuple_bytes {
                    Some(tuple) => tablet.put(op.pk_bytes, tuple, commit_ts)?,
                    None => {
                        tablet.delete(&op.pk_bytes, commit_ts)?;
                    }
                }
                tablet.last_lsn = tablet.last_lsn.max(lsn);
            }

            self.apply_local_index_ops(&plan.local_index_ops, commit_ts)?;
            self.tx_table.commit(tx_id, commit_ts);
            self.apply_rollup_deltas(&plan.base_deltas);

            for (table_id, tablet_id) in plan.touched_base_tablets {
                if let Some(store) = self.tables.get_mut(&table_id) {
                    let _ = store.check_and_split(tablet_id);
                }
            }

            self.single_tablet_commits += 1;
            return Ok(commit_ts);
        }

        self.execute_stage_2pc(tx_id, commit_ts, plan, sync_wal)?;
        self.resolve_staged_tx(tx_id)
    }

    pub fn commit_tx_partitioned(
        &mut self,
        tx_id: TxId,
        cluster: &mut PartitionedWalCluster<E>,
    ) -> Result<(TxId, usize)>
    where
        E: Send,
    {
        if self.staged_contexts.contains_key(&tx_id) {
            let ts = self.resolve_staged_tx(tx_id)?;
            return Ok((ts, 0));
        }
        self.ensure_tx_pending(tx_id)?;
        let ws = self.write_sets.remove(&tx_id).unwrap_or_default();
        if ws.ops.is_empty() {
            let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
            self.tx_table.commit(tx_id, commit_ts);
            return Ok((commit_ts, 0));
        }

        let plan = match self.validate_and_plan_commit(tx_id, &ws) {
            Ok(p) => p,
            Err(e) => {
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        };

        let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
        let num_cores = cluster.num_cores();
        let mut touched_mask = vec![false; num_cores];
        let mut items = Vec::with_capacity(
            plan.base_ops
                .len()
                .saturating_add(plan.global_index_ops.len()),
        );

        for op in &plan.base_ops {
            let core_idx = cluster.route_core(op.table_id, &op.pk_bytes);
            touched_mask[core_idx] = true;
            let wal_tid = wal_tablet_id(op.table_id, None, op.tablet_id);
            let payload = match &op.tuple_bytes {
                Some(tuple) => encode_tagged_payload(
                    PART_OP_BASE_PUT,
                    &encode_wal_put_payload(op.table_id, &op.part_bytes, &op.pk_bytes, tuple),
                ),
                None => encode_tagged_payload(
                    PART_OP_BASE_DEL,
                    &encode_wal_delete_payload(op.table_id, &op.part_bytes, &op.pk_bytes),
                ),
            };
            items.push(ShardWriteItem {
                core_idx,
                tablet_id: wal_tid,
                tx_id: commit_ts,
                hlc_ts: commit_ts.0,
                payload,
            });
        }

        for op in &plan.global_index_ops {
            let core_idx = cluster.route_core(op.table_id, &op.key);
            touched_mask[core_idx] = true;
            let wal_tid = wal_tablet_id(op.table_id, Some(op.index_id), op.tablet_id);
            let payload = match &op.tuple_bytes {
                Some(tuple) => encode_tagged_idx_payload(
                    PART_OP_GLOBAL_IDX_PUT,
                    op.index_id,
                    &encode_wal_put_payload(op.table_id, &op.part_bytes, &op.key, tuple),
                ),
                None => encode_tagged_idx_payload(
                    PART_OP_GLOBAL_IDX_DEL,
                    op.index_id,
                    &encode_wal_delete_payload(op.table_id, &op.part_bytes, &op.key),
                ),
            };
            items.push(ShardWriteItem {
                core_idx,
                tablet_id: wal_tid,
                tx_id: commit_ts,
                hlc_ts: commit_ts.0,
                payload,
            });
        }

        let touched_shards = touched_mask.iter().filter(|&&b| b).count();
        if items.len() == 1 {
            let item = &items[0];
            cluster.append_and_sync_shard(
                item.core_idx,
                item.tablet_id,
                item.tx_id,
                item.hlc_ts,
                &item.payload,
            )?;
        } else {
            cluster.commit_atomic_multi_shard(commit_ts, commit_ts.0, &items)?;
        }

        let single_tablet = plan.touched_base_tablets.len() == 1 && !plan.has_global_index_ops;
        for op in plan.base_ops {
            let store = self.tables.get_mut(&op.table_id).unwrap();
            let tablet = store.tablet_mut(op.tablet_id).unwrap();
            match op.tuple_bytes {
                Some(tuple) => tablet.put(op.pk_bytes, tuple, commit_ts)?,
                None => {
                    tablet.delete(&op.pk_bytes, commit_ts)?;
                }
            }
        }
        for op in plan.global_index_ops {
            let idx_store = self.global_indexes.get_mut(&op.index_id).unwrap();
            let tablet = idx_store.tablet_mut(op.tablet_id).unwrap();
            match op.tuple_bytes {
                Some(tuple) => tablet.put(op.key, tuple, commit_ts)?,
                None => {
                    tablet.delete(&op.key, commit_ts)?;
                }
            }
        }

        self.apply_local_index_ops(&plan.local_index_ops, commit_ts)?;
        self.tx_table.commit(tx_id, commit_ts);
        self.apply_rollup_deltas(&plan.base_deltas);

        for (table_id, tablet_id) in plan.touched_base_tablets {
            if let Some(store) = self.tables.get_mut(&table_id) {
                let _ = store.check_and_split(tablet_id);
            }
        }

        if single_tablet {
            self.single_tablet_commits += 1;
        } else {
            self.parallel_2pc_commits += 1;
        }
        Ok((commit_ts, touched_shards))
    }

    pub fn replay_partitioned_records(
        &mut self,
        records: &[RecoveredPartitionedRecord],
        pax_checkpoint_hlc: u64,
    ) -> Result<usize> {
        let mut applied = 0usize;
        for rec in records {
            self.hlc.advance_to(rec.tx_id);
            let Some(&tag) = rec.payload.first() else {
                continue;
            };
            match tag {
                PART_OP_BASE_PUT => {
                    let put = decode_wal_put_payload(&rec.payload[1..])?;
                    if let Some(store) = self.tables.get_mut(&put.table_id) {
                        let skip_pax = pax_checkpoint_hlc > 0
                            && rec.tx_id.0 <= pax_checkpoint_hlc
                            && store.tablets_iter().all(|t| t.cold.is_some());
                        if skip_pax {
                            continue;
                        }
                        let tid = store.route_tablet(put.partition_key, put.pk_bytes);
                        if let Some(tablet) = store.tablet(tid)
                            && tablet_has_newer_or_equal_tx(tablet, put.pk_bytes, rec.tx_id)
                        {
                            continue;
                        }
                        let tid = store.put(
                            put.partition_key,
                            put.pk_bytes.to_vec(),
                            put.tuple_bytes.to_vec(),
                            rec.tx_id,
                        )?;
                        let _ = store.check_and_split(tid);
                        self.tx_table.commit(rec.tx_id, rec.tx_id);
                        applied += 1;
                    }
                }
                PART_OP_BASE_DEL => {
                    let del = decode_wal_delete_payload(&rec.payload[1..])?;
                    if let Some(store) = self.tables.get_mut(&del.table_id) {
                        let skip_pax = pax_checkpoint_hlc > 0
                            && rec.tx_id.0 <= pax_checkpoint_hlc
                            && store.tablets_iter().all(|t| t.cold.is_some());
                        if skip_pax {
                            continue;
                        }
                        let tid = store.route_tablet(del.partition_key, del.pk_bytes);
                        if let Some(tablet) = store.tablet(tid)
                            && tablet_has_newer_or_equal_tx(tablet, del.pk_bytes, rec.tx_id)
                        {
                            continue;
                        }
                        let _ = store.delete(del.partition_key, del.pk_bytes, rec.tx_id)?;
                        self.tx_table.commit(rec.tx_id, rec.tx_id);
                        applied += 1;
                    }
                }
                PART_OP_GLOBAL_IDX_PUT if rec.payload.len() >= 5 => {
                    let idx_id = IndexId(u32::from_le_bytes(rec.payload[1..5].try_into().unwrap()));
                    let put = decode_wal_put_payload(&rec.payload[5..])?;
                    if let Some(idx_store) = self.global_indexes.get_mut(&idx_id) {
                        let tid = idx_store.route_tablet(put.partition_key, put.pk_bytes);
                        if let Some(tablet) = idx_store.tablet(tid)
                            && tablet_has_newer_or_equal_tx(tablet, put.pk_bytes, rec.tx_id)
                        {
                            continue;
                        }
                        let tid = idx_store.put(
                            put.partition_key,
                            put.pk_bytes.to_vec(),
                            put.tuple_bytes.to_vec(),
                            rec.tx_id,
                        )?;
                        let _ = idx_store.check_and_split(tid);
                        self.tx_table.commit(rec.tx_id, rec.tx_id);
                        applied += 1;
                    }
                }
                PART_OP_GLOBAL_IDX_DEL if rec.payload.len() >= 5 => {
                    let idx_id = IndexId(u32::from_le_bytes(rec.payload[1..5].try_into().unwrap()));
                    let del = decode_wal_delete_payload(&rec.payload[5..])?;
                    if let Some(idx_store) = self.global_indexes.get_mut(&idx_id) {
                        let tid = idx_store.route_tablet(del.partition_key, del.pk_bytes);
                        if let Some(tablet) = idx_store.tablet(tid)
                            && tablet_has_newer_or_equal_tx(tablet, del.pk_bytes, rec.tx_id)
                        {
                            continue;
                        }
                        let _ = idx_store.delete(del.partition_key, del.pk_bytes, rec.tx_id)?;
                        self.tx_table.commit(rec.tx_id, rec.tx_id);
                        applied += 1;
                    }
                }
                _ => {}
            }
        }
        if applied > 0 {
            self.rebuild_local_indexes()?;
        }
        Ok(applied)
    }

    pub(super) fn apply_rollup_deltas(&mut self, deltas: &[RowDelta]) {
        if self.rollups.is_empty() {
            return;
        }
        for delta in deltas {
            for rollup in self.rollups.values_mut() {
                if rollup.def().table_id != delta.table_id {
                    continue;
                }
                if let Some(old) = &delta.old_row {
                    rollup.apply_delete(old);
                }
                if let Some(new) = &delta.new_row {
                    rollup.apply_insert(new);
                }
            }
        }
    }
}
