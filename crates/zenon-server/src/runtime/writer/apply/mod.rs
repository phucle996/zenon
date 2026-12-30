mod cluster_apply;
mod cmd;
mod standalone;

use std::sync::Arc;

use zenon_core::{Lsn, StorageEnv, TableId};
use zenon_engine::{DeferredExecOutcome, PendingRowChange, ZenonEngine};
use zenon_wal::{TX_FLAG_DURABLE, TxDurabilityBits, WalChangeRecord};
use zenon_worker::ExecResult;

use crate::runtime::stream_hub::StreamHub;

use super::boxes::{BoxWatchHub, PendingBoxAck};
use super::locks::LockWaiterTable;
use super::{SnapshotSlot, WriteReq};

pub(super) use cluster_apply::{ClusterApplyCtx, apply_committed_cluster_entries};
pub(super) use cmd::{CmdCtx, handle_engine_cmd};
pub(super) use standalone::{StandaloneBatchBufs, apply_standalone_batch};

#[inline]
pub(super) fn rebuild_and_publish<E: StorageEnv>(
    engine: &ZenonEngine<E>,
    snap: &mut SnapshotSlot<'_>,
) {
    *snap.current = Arc::new(engine.build_read_snapshot());
    snap.published.publish(Arc::clone(snap.current));
}

pub(super) struct LocalWriteState<'a> {
    pub(super) lock_waiters: &'a mut LockWaiterTable,
    pub(super) box_hub: &'a mut BoxWatchHub,
    pub(super) pending_box_acks: &'a mut Vec<PendingBoxAck>,
    pub(super) stream_hub: &'a StreamHub,
    pub(super) dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(super) wal_dirty: bool,
}

pub(super) fn handle_local_write_req<E: StorageEnv>(
    req: WriteReq,
    engine: &mut ZenonEngine<E>,
    local: &mut LocalWriteState<'_>,
) -> Option<WriteReq> {
    match req {
        WriteReq::AbortTx { tx_id } => {
            engine.abort_tx(tx_id);
        }
        WriteReq::ProducerConnect { ns_id, producer } => {
            engine.on_producer_connect(ns_id, producer);
        }
        WriteReq::ConnClosed {
            worker_id,
            handle,
            ns_id,
            producer,
            now_ns,
        } => {
            local
                .lock_waiters
                .on_conn_closed(engine, worker_id, handle, ns_id, producer, now_ns);
            local
                .box_hub
                .on_conn_closed(engine, local.stream_hub, worker_id, handle);
        }
        WriteReq::LockAcquire { target, req } => {
            local
                .lock_waiters
                .handle_lock_acquire(engine, local.stream_hub, target, req);
        }
        WriteReq::LockRelease { target, req } => {
            local
                .lock_waiters
                .handle_lock_release(engine, local.stream_hub, target, req);
        }
        WriteReq::LockCancel { target, waiter_id } => {
            local
                .lock_waiters
                .handle_lock_cancel(engine, local.stream_hub, target, waiter_id);
        }
        WriteReq::BoxPush { target, req } => {
            let (dirty, dkeys) = local.box_hub.handle_box_push(
                engine,
                local.stream_hub,
                local.pending_box_acks,
                target,
                req,
            );
            local.wal_dirty |= dirty;
            local.dirty_keys.extend(dkeys);
        }
        WriteReq::BoxWatchOpen { target, req } => {
            local
                .box_hub
                .handle_box_watch_open(engine, local.stream_hub, target, req);
        }
        WriteReq::BoxAck { target, req } => {
            local.wal_dirty |= local.box_hub.handle_box_ack(
                engine,
                local.stream_hub,
                local.pending_box_acks,
                target,
                req,
            );
        }
        WriteReq::BoxWatchClose { target, req } => {
            local
                .box_hub
                .handle_box_watch_close(engine, local.stream_hub, target, req);
        }
        other => return Some(other),
    }
    None
}

pub(super) struct BatchOutcomeAccum<'a> {
    pub(super) wal_dirty: bool,
    pub(super) full_snapshot_rebuild: bool,
    pub(super) dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(super) wal_changes: &'a mut Vec<WalChangeRecord>,
}

pub(super) fn record_exec_outcome(
    outcome: DeferredExecOutcome,
    producer_bytes: &[u8],
    accum: &mut BatchOutcomeAccum<'_>,
) -> (ExecResult, TxDurabilityBits) {
    let durability = if outcome.wal_dirty {
        0
    } else {
        TX_FLAG_DURABLE
    };
    accum.wal_dirty |= outcome.wal_dirty;
    accum.full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
    if !outcome.committed_changes.is_empty() {
        push_committed_changes(outcome.committed_changes, producer_bytes, accum.wal_changes);
    }
    accum.dirty_keys.extend(outcome.dirty_keys);
    (outcome.result, durability)
}

fn push_committed_changes(
    changes: Vec<PendingRowChange>,
    producer_bytes: &[u8],
    out: &mut Vec<WalChangeRecord>,
) {
    for ch in changes {
        let mut rec = WalChangeRecord {
            lsn: Lsn(0),
            hlc_ts: 0,
            ns_id: ch.ns_id,
            table_id: ch.table_id,
            bucket_id: ch.bucket_id,
            op: ch.op,
            producer_len: 0,
            producer: [0u8; 32],
            pk: ch.pk,
            before: ch.before,
            after: ch.after,
        };
        rec.set_producer(producer_bytes);
        out.push(rec);
    }
}
