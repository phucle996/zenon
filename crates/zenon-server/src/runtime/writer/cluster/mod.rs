mod batch;
mod ddl;
mod exec;
mod meta;

use std::collections::VecDeque;
use std::sync::mpsc;

use hashbrown::HashSet;
use zenon_core::{CoreClock, NamespaceId, Result, StorageEnv, TableId, TxId, ZenonError};
use zenon_engine::ZenonEngine;
use zenon_identity::{IdentityEngine, IdentityOp, decode_identity_op};
use zenon_pool::ZenonPoolManager;
use zenon_worker::ExecResult;

use crate::cluster::{ClusterRuntime, ForwardReq, NativeForwardConn};
use crate::ingress::ConnHandle;
use crate::runtime::stream_hub::StreamHub;
use crate::sql::ddl_rbac::{identity_op_affected_tenant, rbac_ok_result};

use super::boxes::{BoxWatchHub, PendingBoxAck};
use super::locks::LockWaiterTable;
use super::{
    PendingMetaProposal, PendingProposal, PendingRead, ReplyMeta, SnapshotSlot, WorkerReplyBus,
    abort_pending_proposal,
};

pub(in crate::runtime::writer) use batch::submit_cluster_batch;

#[inline]
pub(super) fn send_simple_reply(
    bus: &mut WorkerReplyBus<'_>,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
    result: Result<ExecResult>,
) {
    bus.send_simple(worker_id, handle, meta, result);
}

#[inline]
pub(super) fn send_tx_reply(
    bus: &mut WorkerReplyBus<'_>,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
    conn_tx: Option<TxId>,
    tx_still_pending: bool,
    result: Result<ExecResult>,
) {
    bus.send_tx(
        worker_id,
        handle,
        meta,
        conn_tx,
        tx_still_pending,
        result,
    );
}

pub(super) fn poll_cluster_and_meta<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    identity: &IdentityEngine,
    forward_pool: &ZenonPoolManager<NativeForwardConn>,
    pending_meta_proposals: &mut Vec<PendingMetaProposal>,
    reply_bus: &mut WorkerReplyBus<'_>,
) -> bool {
    let mut did_work = false;
    let now_ns = CoreClock::now_ns();
    if cl.poll_and_step(now_ns) {
        did_work = true;
    }
    let id_ops = cl.drain_identity_ops();
    if !id_ops.is_empty() {
        did_work = true;
        for op_bytes in id_ops {
            let (affected_tenant, poison_ns) = match decode_identity_op(&op_bytes) {
                Ok(op) => {
                    let affected = identity_op_affected_tenant(identity, &op);
                    let poison = match op {
                        IdentityOp::SetNamespaceSuspended {
                            ns_id,
                            suspended: true,
                        }
                        | IdentityOp::ReassignNamespaceOwner { ns_id, .. }
                        | IdentityOp::PurgeNamespace { ns_id } => Some(NamespaceId(ns_id)),
                        _ => None,
                    };
                    (affected, poison)
                }
                Err(_) => (None, None),
            };
            let apply_res = identity.apply_replicated_op(&op_bytes);
            if let Ok(new_epoch) = apply_res {
                if let Some(pns) = poison_ns {
                    forward_pool.poison_namespace(pns);
                }
                forward_pool.on_identity_epoch_change(new_epoch, affected_tenant);
            }
            if let Some(pos) = pending_meta_proposals
                .iter()
                .position(|p| p.op_bytes == op_bytes)
            {
                let done = pending_meta_proposals.remove(pos);
                let reply_res = apply_res.map(|_| rbac_ok_result(done.command_tag));
                send_simple_reply(reply_bus, done.worker_id, done.handle, done.meta, reply_res);
            }
        }
        reply_bus.flush();
    }
    if !pending_meta_proposals.is_empty() {
        let now_coarse_ns = CoreClock::coarse_ns();
        let mut idx = 0usize;
        while idx < pending_meta_proposals.len() {
            if now_coarse_ns >= pending_meta_proposals[idx].deadline_ns {
                let expired = pending_meta_proposals.remove(idx);
                did_work = true;
                send_simple_reply(
                    reply_bus,
                    expired.worker_id,
                    expired.handle,
                    expired.meta,
                    Err(ZenonError::Timeout(
                        "meta-raft identity proposal timed out".into(),
                    )),
                );
                continue;
            }
            if pending_meta_proposals[idx].lsn.is_none()
                && now_coarse_ns.saturating_sub(pending_meta_proposals[idx].last_send_ns)
                    >= 120_000_000
            {
                if cl.is_meta_leader() {
                    let bytes = pending_meta_proposals[idx].op_bytes.clone();
                    if let Ok((term, lsn)) = cl.propose_identity_op(bytes, now_ns) {
                        pending_meta_proposals[idx].lsn = Some((term, lsn));
                    }
                } else {
                    let _ = cl
                        .forward_identity_op_to_meta_leader(&pending_meta_proposals[idx].op_bytes);
                }
                pending_meta_proposals[idx].last_send_ns = now_coarse_ns;
            }
            idx += 1;
        }
        reply_bus.flush();
    }
    did_work
}

pub(super) struct ClusterBatchState<'a> {
    pub(super) forward_tx: Option<&'a mpsc::Sender<ForwardReq>>,
    pub(super) max_staleness_ns: u64,
    pub(super) in_flight_raft_keys: &'a mut HashSet<(TableId, Vec<u8>)>,
    pub(super) pending_proposals: &'a mut VecDeque<PendingProposal>,
    pub(super) pending_meta_proposals: &'a mut Vec<PendingMetaProposal>,
    pub(super) pending_reads: &'a mut Vec<PendingRead>,
    pub(super) dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(super) snap: &'a mut SnapshotSlot<'a>,
    pub(super) reply_bus: &'a mut WorkerReplyBus<'a>,
    pub(super) lock_waiters: &'a mut LockWaiterTable,
    pub(super) box_hub: &'a mut BoxWatchHub,
    pub(super) pending_box_acks: &'a mut Vec<PendingBoxAck>,
    pub(super) stream_hub: &'a StreamHub,
}

pub(super) fn complete_pending_reads<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    pending_reads: &mut Vec<PendingRead>,
    reply_bus: &mut WorkerReplyBus<'_>,
) -> bool {
    let mut did_work = false;
    let completed_reads = cl.drain_completed_reads();
    let lease_ok = cl.is_lease_valid(CoreClock::now_ns());
    let applied_idx = cl.applied_index();
    let commit_idx = cl.commit_index();
    let is_leader = cl.is_data_leader();
    let now_coarse_ns = CoreClock::coarse_ns();
    let mut idx = 0usize;
    while idx < pending_reads.len() {
        let req_id = pending_reads[idx].req_id;
        let matched = completed_reads.iter().find(|r| r.req_id == req_id);
        if let Some(r) = matched
            && r.ok
        {
            pending_reads[idx].required_lsn = Some(r.read_index);
        }
        let read_failed = matched.is_some_and(|r| !r.ok);
        let ready = match pending_reads[idx].required_lsn {
            Some(req_lsn) => applied_idx >= req_lsn,
            None => lease_ok && applied_idx >= commit_idx,
        };
        if ready {
            let pr = pending_reads.swap_remove(idx);
            did_work = true;
            let mut local_tx = None;
            let res = engine
                .execute_sql_statement_deferred(pr.ns_id, &mut local_tx, &pr.sql, &pr.params)
                .map(|o| o.result);
            reply_bus.send_simple(pr.worker_id, pr.handle, pr.meta, res);
        } else if read_failed || now_coarse_ns >= pending_reads[idx].deadline_ns || !is_leader {
            let pr = pending_reads.swap_remove(idx);
            did_work = true;
            reply_bus.send_simple(
                pr.worker_id,
                pr.handle,
                pr.meta,
                Err(ZenonError::TxConflict("leader read index failed".into())),
            );
        } else {
            idx += 1;
        }
    }
    reply_bus.flush();
    did_work
}

pub(super) fn fail_lost_leadership_proposals<E: StorageEnv>(
    engine: &mut ZenonEngine<E>,
    pending_proposals: &mut VecDeque<PendingProposal>,
    in_flight_raft_keys: &mut HashSet<(TableId, Vec<u8>)>,
    reply_bus: &mut WorkerReplyBus<'_>,
) {
    while let Some(prop) = pending_proposals.pop_front() {
        abort_pending_proposal(engine, in_flight_raft_keys, &prop);
        reply_bus.send_simple(
            prop.worker_id,
            prop.handle,
            prop.meta,
            Err(ZenonError::TxConflict("leadership lost".into())),
        );
    }
    reply_bus.flush();
}
