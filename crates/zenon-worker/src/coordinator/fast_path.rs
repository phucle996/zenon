use zenon_core::{Lsn, PreAggregates, Result, StorageEnv, TableId, TabletId, TxId};
use zenon_storage::{encode_wal_delete_payload, encode_wal_put_payload};
use zenon_wal::{WalRecord, WalRecordKind};

use super::{RowDelta, TxManager, TxWriteSet, wal_tablet_id};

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
