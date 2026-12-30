use zenon_core::{CoreClock, NamespaceId, StorageEnv};
use zenon_engine::ZenonEngine;

use crate::cluster::ClusterRuntime;

use super::super::apply::{LocalWriteState, handle_local_write_req};
use super::super::{WriteReq, WriterServices, flush_worker_signals};
use super::ClusterBatchState;
use super::ddl::{ClusterDdlReq, handle_cluster_namespace_ddl, handle_cluster_rbac_ddl};
use super::exec::{ClusterExecReq, handle_cluster_exec};

pub(in crate::runtime::writer) fn submit_cluster_batch<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    svc: &WriterServices<'_>,
    batch: &mut Vec<WriteReq>,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    state.dirty_keys.clear();
    let now_ns = CoreClock::now_ns();
    let mut local_wal_dirty = false;
    let mut proposed_any = false;

    for req in batch.drain(..) {
        let mut local = LocalWriteState {
            lock_waiters: state.lock_waiters,
            box_hub: state.box_hub,
            pending_box_acks: state.pending_box_acks,
            stream_hub: state.stream_hub,
            dirty_keys: state.dirty_keys,
            wal_dirty: local_wal_dirty,
        };
        let remaining = handle_local_write_req(req, engine, &mut local);
        local_wal_dirty = local.wal_dirty;
        let Some(req) = remaining else {
            continue;
        };

        match req {
            WriteReq::RbacDdl {
                worker_id,
                handle,
                actor,
                stmt,
                meta,
            } => {
                handle_cluster_rbac_ddl(
                    cl,
                    engine,
                    svc,
                    ClusterDdlReq {
                        worker_id,
                        handle,
                        ns_id: NamespaceId(0),
                        actor: &actor,
                        stmt: &stmt,
                        meta,
                        now_ns,
                    },
                    state,
                );
            }
            WriteReq::NamespaceDdl {
                worker_id,
                handle,
                ns_id,
                actor,
                stmt,
                meta,
            } => {
                proposed_any |= handle_cluster_namespace_ddl(
                    cl,
                    engine,
                    svc,
                    ClusterDdlReq {
                        worker_id,
                        handle,
                        ns_id,
                        actor: &actor,
                        stmt: &stmt,
                        meta,
                        now_ns,
                    },
                    state,
                );
            }
            WriteReq::Exec {
                worker_id,
                handle,
                ns_id,
                conn_tx,
                producer,
                sql,
                params,
                meta,
            } => {
                proposed_any |= handle_cluster_exec(
                    cl,
                    engine,
                    ClusterExecReq {
                        worker_id,
                        handle,
                        ns_id,
                        conn_tx,
                        producer,
                        sql,
                        params,
                        meta,
                    },
                    now_ns,
                    state,
                );
            }
            _ => unreachable!(),
        }
    }

    if proposed_any {
        cl.flush_replicated(now_ns);
    }
    flush_worker_signals(state.reply_bus.out_efds, state.reply_bus.notify_workers);
    local_wal_dirty
}
