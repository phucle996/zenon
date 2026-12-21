use zenon_core::{NamespaceId, Value};
use zenon_identity::{PermMask, SessionIdentityCache, check_base_perm_fast, check_perm_fast};
use zenon_planner::{Statement, parse_sql, required_permissions};
use zenon_transport::{
    ExecPreparedReq, NativeFlags, NativeFrameHeader, NativeOp, PrepareAck, PrepareReq, WireColDesc,
    ZNW1_MAGIC,
};

use crate::engine::wal_writer::{ReplyMeta, WriteReq};
use crate::engine::{LocalTryResult, prepare_statement_on_snapshot, try_execute_local};
use crate::ingress::{ConnHandle, WorkerCtx, push_to_writer_ring};
use crate::sql::ddl_namespace::exec_show_namespaces_for_user;
use crate::sql::ddl_rbac::{exec_show_roles, exec_show_users};
use crate::sql::system_views::{exec_system_view_for_user, match_system_view_query};

use super::auth::resolve_ns_id_from_str;
use super::wire::{
    col_type_to_wire, convert_wire_params, send_error_resp, send_exec_result, send_ok_ack,
    send_zenon_error, send_znw1_frame,
};
use super::{NativeConn, PreparedNativeStmt};

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_prepare(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    target_ns: NamespaceId,
    req_identity: SessionIdentityCache,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let req = match PrepareReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    let trimmed = req.sql.trim().trim_end_matches(';').trim();
    if let Ok(stmt) = parse_sql(trimmed)
        && !check_native_stmt_perm(&stmt, target_ns, &req_identity, ctx)
    {
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"42501",
            403,
            "permission denied",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }

    let rsnap = ctx.read_snapshot.load();
    let info = match prepare_statement_on_snapshot(&rsnap, target_ns, ctx.plan_cache, &req.sql, &[])
    {
        Ok(i) => i,
        Err(e) => {
            return send_zenon_error(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                &e,
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    let stmt_id = conn.next_stmt_id;
    conn.next_stmt_id = conn.next_stmt_id.wrapping_add(1).max(1);
    let columns: Vec<WireColDesc> = info
        .output_cols
        .iter()
        .map(|c| WireColDesc {
            name: c.name.clone(),
            col_type: col_type_to_wire(c.col_type),
        })
        .collect();
    let param_count = info.param_oids.len() as u16;
    conn.prepared_stmts.insert(
        stmt_id,
        PreparedNativeStmt {
            sql: req.sql,
            param_oids: info.param_oids,
            param_types: info.param_types,
        },
    );

    let ack = PrepareAck {
        stmt_id,
        param_count,
        columns,
    };
    payload_scratch.clear();
    if ack.encode(payload_scratch).is_err() {
        return true;
    }
    let resp_hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        op: NativeOp::Prepare as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id: hdr.tx_id,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &resp_hdr, payload_scratch, frame_slot)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_exec_prepared(
    handle: ConnHandle,
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    target_ns: NamespaceId,
    req_identity: SessionIdentityCache,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let req = match ExecPreparedReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            let crc_flag = conn.crc_flag();
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        }
    };
    let Some(stmt) = conn.prepared_stmts.get(&req.stmt_id) else {
        let crc_flag = conn.crc_flag();
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"26000",
            404,
            &format!("prepared statement {} does not exist", req.stmt_id),
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return (close, false);
    };
    if req.params.len() != stmt.param_oids.len() {
        let crc_flag = conn.crc_flag();
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"08P01",
            400,
            &format!(
                "expected {} parameters, got {}",
                stmt.param_oids.len(),
                req.params.len()
            ),
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return (close, false);
    }
    let sql = stmt.sql.clone();
    let params = match convert_wire_params(&req.params, &stmt.param_oids, &stmt.param_types) {
        Ok(p) => p,
        Err(e) => {
            let crc_flag = conn.crc_flag();
            let close = send_zenon_error(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                &e,
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        }
    };
    dispatch_native_sql(
        handle,
        conn,
        hdr,
        target_ns,
        req_identity,
        &sql,
        params,
        frame_slot,
        payload_scratch,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_native_sql(
    handle: ConnHandle,
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    target_ns: NamespaceId,
    req_identity: SessionIdentityCache,
    sql: &str,
    params: Vec<Value>,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let crc_flag = conn.crc_flag();
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let parsed = parse_sql(trimmed).ok();

    if let Some(ref stmt) = parsed {
        if let Some((view_name, query)) = match_system_view_query(target_ns, stmt) {
            let res = exec_system_view_for_user(&view_name, &query, req_identity.user_id, ctx);
            let close = match res {
                Ok(exec) => send_exec_result(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    hdr.flags,
                    crc_flag,
                    &exec,
                    frame_slot,
                    payload_scratch,
                ),
                Err(e) => send_zenon_error(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    &e,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                ),
            };
            return (close, false);
        }

        if !check_native_stmt_perm(stmt, target_ns, &req_identity, ctx) {
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"42501",
                403,
                "permission denied",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        }

        match stmt {
            Statement::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &req_identity.to_actor());
                let close = match res {
                    Ok(exec) => send_exec_result(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        hdr.flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    ),
                    Err(e) => send_zenon_error(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    ),
                };
                return (close, false);
            }
            Statement::ShowUsers => {
                let res = exec_show_users(ctx.identity, &req_identity.to_actor());
                let close = match res {
                    Ok(exec) => send_exec_result(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        hdr.flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    ),
                    Err(e) => send_zenon_error(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    ),
                };
                return (close, false);
            }
            Statement::ShowNamespaces => {
                let res = exec_show_namespaces_for_user(req_identity.user_id, ctx);
                let close = match res {
                    Ok(exec) => send_exec_result(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        hdr.flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    ),
                    Err(e) => send_zenon_error(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    ),
                };
                return (close, false);
            }
            Statement::UseNamespace { name } => {
                let close = handle_use_namespace(
                    conn,
                    hdr,
                    name,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                    ctx,
                );
                return (close, false);
            }
            Statement::CreateNamespace(_)
            | Statement::DropNamespace { .. }
            | Statement::SnapshotNamespace { .. }
            | Statement::ShowSnapshots { .. }
            | Statement::RollbackSnapshot { .. }
            | Statement::CloneNamespace { .. }
            | Statement::DropSnapshot { .. }
            | Statement::CreateBackupProfile { .. }
            | Statement::DropBackupProfile { .. } => {
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::NamespaceDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: target_ns,
                        actor: req_identity.to_actor(),
                        stmt: Box::new(stmt.clone()),
                        meta: ReplyMeta {
                            stream_id: hdr.stream_id,
                            ns_id: hdr.ns_id,
                            req_tx_id: hdr.tx_id,
                            op: hdr.op,
                            req_flags: hdr.flags,
                            use_crc: conn.use_crc,
                        },
                    },
                );
                ctx.pushed_to_writer = true;
                return (false, true);
            }
            Statement::CreateRole(_)
            | Statement::DropRole(_)
            | Statement::CreateUser(_)
            | Statement::DropUser { .. }
            | Statement::Grant(_)
            | Statement::Revoke(_)
            | Statement::ResetPassword { .. }
            | Statement::BindUserNamespace { .. }
            | Statement::UnbindUserNamespace { .. } => {
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::RbacDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        actor: req_identity.to_actor(),
                        stmt: Box::new(stmt.clone()),
                        meta: ReplyMeta {
                            stream_id: hdr.stream_id,
                            ns_id: hdr.ns_id,
                            req_tx_id: hdr.tx_id,
                            op: hdr.op,
                            req_flags: hdr.flags,
                            use_crc: conn.use_crc,
                        },
                    },
                );
                ctx.pushed_to_writer = true;
                return (false, true);
            }
            _ => {}
        }
    }

    let conn_tx = if hdr.tx_id != 0 {
        let Some(active) = conn.active_txs.get(&hdr.tx_id) else {
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"25P01",
                400,
                "no active transaction for tx_id",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        };
        if active.ns_id != target_ns {
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"0A000",
                400,
                "cannot span namespaces within a single transaction",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        }
        Some(active.engine_tx_id)
    } else {
        None
    };

    if conn_tx.is_none() {
        let snap = ctx.read_snapshot.load();
        let gate = ctx.read_gate();
        match try_execute_local(
            &snap,
            target_ns,
            ctx.plan_cache,
            &mut conn.session_vars,
            ctx.metrics,
            gate,
            sql,
            &params,
        ) {
            LocalTryResult::Handled(Ok(exec)) => {
                let close = send_exec_result(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    hdr.flags,
                    crc_flag,
                    &exec,
                    frame_slot,
                    payload_scratch,
                );
                return (close, false);
            }
            LocalTryResult::Handled(Err(e)) => {
                let close = send_zenon_error(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    &e,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                return (close, false);
            }
            LocalTryResult::NeedsWriter => {}
        }
    }

    push_to_writer_ring(
        ctx.to_writer,
        WriteReq::Exec {
            worker_id: ctx.worker_id,
            handle,
            ns_id: target_ns,
            conn_tx,
            sql: sql.to_owned(),
            params,
            meta: ReplyMeta {
                stream_id: hdr.stream_id,
                ns_id: hdr.ns_id,
                req_tx_id: hdr.tx_id,
                op: hdr.op,
                req_flags: hdr.flags,
                use_crc: conn.use_crc,
            },
        },
    );
    ctx.pushed_to_writer = true;
    (false, true)
}

fn handle_use_namespace(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    name: &str,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    if !conn.active_txs.is_empty() {
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"25001",
            400,
            "cannot switch namespace with open transactions",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }
    let rsnap = ctx.read_snapshot.load();
    let Some(target_ns_id) = resolve_ns_id_from_str(&rsnap, name) else {
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"42P01",
            404,
            "namespace not found",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    };
    if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        match id_snap.resolve_session_for_namespace(conn.identity.user_id, target_ns_id) {
            Ok(new_cache) => conn.identity = new_cache,
            Err(_) => {
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    *b"42P01",
                    404,
                    "namespace not found",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
        }
    }
    conn.ns_id = NamespaceId(target_ns_id);
    conn.prepared_stmts.clear();
    send_ok_ack(
        conn,
        hdr.stream_id,
        target_ns_id,
        hdr.tx_id,
        0,
        "USE NAMESPACE",
        crc_flag,
        frame_slot,
        payload_scratch,
    )
}

fn check_native_stmt_perm(
    stmt: &Statement,
    target_ns: NamespaceId,
    identity: &SessionIdentityCache,
    ctx: &WorkerCtx<'_>,
) -> bool {
    if !ctx.cfg.auth.is_identity() {
        return true;
    }
    let perms = required_permissions(stmt);
    if perms.is_empty() {
        return true;
    }
    let id_snap = ctx.identity.snapshot_guard();
    let is_ns_bind = matches!(
        stmt,
        Statement::BindUserNamespace { .. } | Statement::UnbindUserNamespace { .. }
    );
    let is_backup_profile = matches!(
        stmt,
        Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. }
    );
    let is_snap_ddl = matches!(
        stmt,
        Statement::SnapshotNamespace { .. }
            | Statement::RollbackSnapshot { .. }
            | Statement::CloneNamespace { .. }
            | Statement::DropSnapshot { .. }
    );
    if is_backup_profile {
        return target_ns.is_system()
            && (check_base_perm_fast(identity, id_snap.epoch, PermMask::BACKUP_ADMIN)
                || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN));
    }
    if is_snap_ddl {
        return check_base_perm_fast(identity, id_snap.epoch, PermMask::CREATE_TABLE)
            || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN);
    }
    if is_ns_bind {
        return check_base_perm_fast(identity, id_snap.epoch, PermMask::USER_ADMIN)
            || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN);
    }
    let rsnap = ctx.read_snapshot.load();
    for (req_mask, table_name) in perms {
        if req_mask == PermMask::NONE || check_base_perm_fast(identity, id_snap.epoch, req_mask) {
            continue;
        }
        let table_id =
            table_name.and_then(|t| rsnap.table_id_by_name_in_ns(target_ns, t).map(|id| id.0));
        if check_perm_fast(identity, &id_snap, req_mask, table_id).is_err() {
            return false;
        }
    }
    true
}
