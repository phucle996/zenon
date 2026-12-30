mod rules;
mod sql;

use zenon_box::{
    BoxClaimReq, BoxOpKind, BoxPushInput, BoxRecordOwned, BoxSchema, BoxWalPush,
    decode_wal_box_ack, decode_wal_box_push, encode_wal_box_ack, encode_wal_box_push,
    wal_box_tablet_id,
};
use zenon_core::{
    BoxId, CoreClock, Lsn, NamespaceId, ProducerId, RaftTerm, Result, StorageEnv, TableId, TxId,
    ZenonError,
};
use zenon_wal::{WalRecord, WalRecordKind};

use crate::ZenonEngine;

pub(crate) use sql::{box_records_to_rows, looks_like_box_ddl};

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
        let staged = &mut self.tx_state.entry(tx_id).or_default().box_ops;
        for &seq in seqs {
            staged.push(PendingBoxOp::Ack { box_id, seq });
        }
        let ops = self
            .tx_state
            .remove(&tx_id)
            .map(|s| s.box_ops)
            .unwrap_or_default();
        let (acked, wal_dirty) = self.commit_box_ops_vec(tx_id, ops, sync_wal)?;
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
                let c = self.commit_tx_epilogue(tx_id, sync_wal)?;
                Ok(BoxPushOutcome {
                    seq: seq_opt,
                    wal_dirty: c.wal_dirty,
                    dirty_keys: c.dirty_keys,
                })
            }
            Err(e) => {
                self.abort_tx(tx_id);
                Err(e)
            }
        }
    }

    pub(crate) fn commit_box_ops_vec(
        &mut self,
        tx_id: TxId,
        ops: Vec<PendingBoxOp>,
        sync_wal: bool,
    ) -> Result<(u64, bool)> {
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
}
