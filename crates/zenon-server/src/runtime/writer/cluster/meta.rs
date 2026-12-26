use zenon_core::{CoreClock, StorageEnv};

use crate::topology_runtime::ClusterRuntime;

use super::super::{PendingMetaProposal, WorkerReplyBus, WriteReply, push_reply_to_worker};

pub(super) struct MetaProposalTarget {
    pub(super) worker_id: usize,
    pub(super) handle: crate::ingress::ConnHandle,
    pub(super) meta: super::super::ReplyMeta,
    pub(super) command_tag: &'static str,
}

pub(super) fn submit_meta_identity_op<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    pending_meta_proposals: &mut Vec<PendingMetaProposal>,
    op_bytes: Vec<u8>,
    target: MetaProposalTarget,
    now_ns: u64,
    reply_bus: &mut WorkerReplyBus<'_>,
) {
    let now_coarse_ns = CoreClock::coarse_ns();
    let deadline_ns = now_coarse_ns.saturating_add(5_000_000_000);
    if cl.is_meta_leader() {
        match cl.propose_identity_op(op_bytes.clone(), now_ns) {
            Ok((term, lsn)) => {
                pending_meta_proposals.push(PendingMetaProposal {
                    lsn: Some((term, lsn)),
                    op_bytes,
                    worker_id: target.worker_id,
                    handle: target.handle,
                    meta: target.meta,
                    command_tag: target.command_tag,
                    deadline_ns,
                    last_send_ns: now_coarse_ns,
                });
            }
            Err(e) => {
                push_reply_to_worker(
                    target.worker_id,
                    WriteReply {
                        handle: target.handle,
                        meta: target.meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: Err(e),
                    },
                    reply_bus.out_rings,
                    reply_bus.out_efds,
                    reply_bus.notify_workers,
                );
            }
        }
    } else {
        let _ = cl.forward_identity_op_to_meta_leader(&op_bytes);
        pending_meta_proposals.push(PendingMetaProposal {
            lsn: None,
            op_bytes,
            worker_id: target.worker_id,
            handle: target.handle,
            meta: target.meta,
            command_tag: target.command_tag,
            deadline_ns,
            last_send_ns: now_coarse_ns,
        });
    }
}
