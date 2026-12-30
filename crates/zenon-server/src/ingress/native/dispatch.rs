use std::rc::Rc;
use std::sync::Arc;

use zenon_core::{NamespaceId, Result, Value, ZenonError};
use zenon_engine::{format_describe_table_result, format_show_tables_result};
use zenon_engine::{
    LocalReadCtx, LocalTryResult, prepare_statement_on_snapshot, try_execute_local,
};
use zenon_identity::{PermMask, SessionIdentityCache, check_base_perm_fast, check_perm_fast};
use zenon_planner::{Statement, parse_sql, required_permissions};
use zenon_transport::{
    NativeFlags, NativeFrameHeader, NativeOp, PrepareReq, ZNW1_IDEMPOTENT_SEQ_BIT, ZNW1_MAGIC,
    decode_exec_prepared_header, decode_exec_prepared_params_into, encode_col_descs_from_types,
};
use zenon_worker::ExecResult;

use crate::ingress::{ConnHandle, WorkerCtx};
use crate::runtime::writer::{ReplyMeta, WriteReq};
use crate::sql::ddl_namespace::exec_show_namespaces_for_user;
use crate::sql::ddl_rbac::{exec_show_roles, exec_show_users};
use crate::sql::system_views::{exec_system_view_for_user, match_system_view_query};

use super::wire::{
    FrameBufs, WireHeader, send_error_resp, send_exec_result, send_zenon_error, send_znw1_frame,
};
use super::{
    CONN_FLAG_USE_CRC, MAX_PREPARED_STMTS_PER_CONN, NativeConn, PreparedNativeStmt,
    PreparedStmtKind,
};

#[derive(Clone, Copy)]
pub(super) struct AuthedRequest {
    pub(super) hdr: NativeFrameHeader,
    pub(super) target_ns: NamespaceId,
    pub(super) identity: SessionIdentityCache,
}

enum SqlText<'a> {
    Borrowed(&'a str),
    Shared(Arc<str>),
}

impl SqlText<'_> {
    #[inline(always)]
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Shared(s) => s,
        }
    }

    #[inline(always)]
    fn into_arc(self) -> Arc<str> {
        match self {
            Self::Borrowed(s) => Arc::from(s),
            Self::Shared(s) => s,
        }
    }
}

pub(super) fn handle_prepare(
    conn: &mut NativeConn,
    req_ctx: AuthedRequest,
    payload: &[u8],
    bufs: &mut FrameBufs<'_>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let AuthedRequest {
        hdr,
        target_ns,
        identity: req_identity,
    } = req_ctx;
    let crc_flag = conn.crc_flag();
    let target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: hdr.tx_id,
        crc_flag,
    };
    if conn.prepared_stmts.len() >= MAX_PREPARED_STMTS_PER_CONN {
        return send_error_resp(
            conn,
            target,
            *b"53300",
            429,
            "prepared statement limit exceeded on connection",
            bufs,
        );
    }
    let req = match PrepareReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            return send_error_resp(conn, target, *b"08P01", 400, &e.to_string(), bufs);
        }
    };

    let trimmed = req.sql.trim().trim_end_matches(';').trim();
    let parsed_stmt = parse_sql(trimmed).ok();
    if let Some(ref stmt) = parsed_stmt
        && !check_native_stmt_perm(stmt, target_ns, &req_identity, ctx)
    {
        return send_error_resp(conn, target, *b"42501", 403, "permission denied", bufs);
    }

    ctx.sync_snapshot();
    let info = match prepare_statement_on_snapshot(
        ctx.snap_cache.current(),
        target_ns,
        ctx.plan_cache,
        &req.sql,
        &[],
    ) {
        Ok(i) => i,
        Err(e) => {
            return send_zenon_error(conn, target, &e, bufs);
        }
    };

    let Ok(col_count) = u16::try_from(info.output_cols.len()) else {
        return send_error_resp(
            conn,
            target,
            *b"54000",
            500,
            "prepare.columns exceeds u16::MAX",
            bufs,
        );
    };
    let Ok(param_count) = u16::try_from(info.param_oids.len()) else {
        return send_error_resp(
            conn,
            target,
            *b"54000",
            500,
            "prepare.params exceeds u16::MAX",
            bufs,
        );
    };
    let kind = match parsed_stmt.as_ref() {
        Some(stmt)
            if match_system_view_query(target_ns, stmt).is_none()
                && !matches!(
                    stmt,
                    Statement::ShowRoles
                        | Statement::ShowUsers
                        | Statement::ShowNamespaces
                        | Statement::ShowTables
                        | Statement::ShowBoxes
                        | Statement::ShowBoxRules
                        | Statement::CreateBox(_)
                        | Statement::DropBox { .. }
                        | Statement::CreateBoxRule(_)
                        | Statement::DropBoxRule { .. }
                        | Statement::BoxOp(_)
                        | Statement::DescribeTable { .. }
                        | Statement::CreateNamespace(_)
                        | Statement::AlterNamespace { .. }
                        | Statement::DropNamespace { .. }
                        | Statement::SnapshotNamespace { .. }
                        | Statement::ShowSnapshots { .. }
                        | Statement::RollbackSnapshot { .. }
                        | Statement::CloneNamespace { .. }
                        | Statement::DropSnapshot { .. }
                        | Statement::CreateBackupProfile { .. }
                        | Statement::DropBackupProfile { .. }
                        | Statement::CreateRole(_)
                        | Statement::DropRole(_)
                        | Statement::CreateUser(_)
                        | Statement::DropUser { .. }
                        | Statement::Grant(_)
                        | Statement::Revoke(_)
                        | Statement::ResetPassword { .. }
                ) =>
        {
            PreparedStmtKind::FastLocal
        }
        _ => PreparedStmtKind::General,
    };
    conn.prepared_stmts.push(PreparedNativeStmt {
        sql: Arc::from(req.sql),
        parsed: parsed_stmt.map(Rc::new),
        param_oids: info.param_oids,
        param_types: info.param_types,
        kind,
        checked_ns: target_ns,
        checked_id_epoch: req_identity.cached_epoch,
    });
    let stmt_id = conn.prepared_stmts.len() as u32;

    bufs.payload_scratch.clear();
    bufs.payload_scratch
        .reserve(8 + info.output_cols.len() * 8);
    bufs.payload_scratch
        .extend_from_slice(&stmt_id.to_le_bytes());
    bufs.payload_scratch
        .extend_from_slice(&param_count.to_le_bytes());
    bufs.payload_scratch
        .extend_from_slice(&col_count.to_le_bytes());
    if encode_col_descs_from_types(
        info.output_cols
            .iter()
            .map(|c| (c.name.as_str(), c.col_type)),
        bufs.payload_scratch,
    )
    .is_err()
    {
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
        payload_len: bufs.payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &resp_hdr, bufs.payload_scratch, bufs.frame_slot)
}

pub(super) fn handle_exec_prepared(
    handle: ConnHandle,
    conn: &mut NativeConn,
    req_ctx: AuthedRequest,
    payload: &[u8],
    bufs: &mut FrameBufs<'_>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let hdr = req_ctx.hdr;
    let target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: hdr.tx_id,
        crc_flag: conn.crc_flag(),
    };
    let (stmt_id, param_count) = match decode_exec_prepared_header(payload) {
        Ok(pair) => pair,
        Err(e) => {
            let close = send_error_resp(conn, target, *b"08P01", 400, &e.to_string(), bufs);
            return (close, false);
        }
    };
    let Some(stmt) = stmt_id
        .checked_sub(1)
        .and_then(|idx| conn.prepared_stmts.get(idx as usize))
    else {
        let close = send_error_resp(
            conn,
            target,
            *b"26000",
            404,
            &format!("prepared statement {stmt_id} does not exist"),
            bufs,
        );
        return (close, false);
    };
    if param_count != stmt.param_oids.len() {
        let close = send_error_resp(
            conn,
            target,
            *b"08P01",
            400,
            &format!(
                "expected {} parameters, got {param_count}",
                stmt.param_oids.len()
            ),
            bufs,
        );
        return (close, false);
    }
    if let Err(e) = decode_exec_prepared_params_into(
        payload,
        param_count,
        &stmt.param_oids,
        &stmt.param_types,
        ctx.params_scratch,
    ) {
        let close = send_zenon_error(conn, target, &e, bufs);
        return (close, false);
    }
    let sql = Arc::clone(&stmt.sql);
    let perm_valid = !ctx.cfg.auth.is_identity()
        || (stmt.checked_ns == req_ctx.target_ns
            && stmt.checked_id_epoch == req_ctx.identity.cached_epoch);
    if stmt.kind == PreparedStmtKind::FastLocal && hdr.tx_id == 0 && perm_valid {
        ctx.sync_snapshot();
        let gate = ctx.read_gate();
        let mut local_ctx = LocalReadCtx {
            worker_id: ctx.worker_id,
            snap: ctx.snap_cache.current(),
            ns_id: req_ctx.target_ns,
            plan_cache: ctx.plan_cache,
            session_vars: &mut conn.cold.session_vars,
            metrics: ctx.metrics,
            observability: ctx.observability,
            log_tx: ctx.log_tx,
            gate,
        };
        match try_execute_local(&mut local_ctx, &sql, ctx.params_scratch) {
            LocalTryResult::Handled(Ok(exec)) => {
                let close = send_exec_result(conn, target, hdr.flags, &exec, bufs);
                return (close, false);
            }
            LocalTryResult::Handled(Err(e)) => {
                let close = send_zenon_error(conn, target, &e, bufs);
                return (close, false);
            }
            LocalTryResult::NeedsWriter => {
                let params = std::mem::take(ctx.params_scratch);
                if !ctx.push_to_writer(WriteReq::Exec {
                    worker_id: ctx.worker_id,
                    handle,
                    ns_id: req_ctx.target_ns,
                    conn_tx: None,
                    producer: conn.cold.producer_id,
                    sql,
                    params,
                    meta: ReplyMeta {
                        stream_id: hdr.stream_id,
                        ns_id: hdr.ns_id,
                        req_tx_id: hdr.tx_id,
                        op: hdr.op,
                        req_flags: hdr.flags,
                        use_crc: conn.has_flag(CONN_FLAG_USE_CRC),
                    },
                }) {
                    return (true, false);
                }
                return (false, true);
            }
        }
    }
    let parsed = stmt.parsed.clone();
    let params = std::mem::take(ctx.params_scratch);
    dispatch_native_sql_with(
        handle,
        conn,
        req_ctx,
        SqlPayload {
            sql: SqlText::Shared(sql),
            parsed: parsed.as_deref(),
            params,
        },
        bufs,
        ctx,
    )
}

struct SqlPayload<'a> {
    sql: SqlText<'a>,
    parsed: Option<&'a Statement>,
    params: Vec<Value>,
}

pub(super) fn dispatch_native_sql(
    handle: ConnHandle,
    conn: &mut NativeConn,
    req_ctx: AuthedRequest,
    sql: &str,
    params: Vec<Value>,
    bufs: &mut FrameBufs<'_>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    dispatch_native_sql_with(
        handle,
        conn,
        req_ctx,
        SqlPayload {
            sql: SqlText::Borrowed(sql),
            parsed: None,
            params,
        },
        bufs,
        ctx,
    )
}

fn dispatch_native_sql_with(
    handle: ConnHandle,
    conn: &mut NativeConn,
    req_ctx: AuthedRequest,
    req: SqlPayload<'_>,
    bufs: &mut FrameBufs<'_>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let AuthedRequest {
        hdr,
        target_ns,
        identity: req_identity,
    } = req_ctx;
    let SqlPayload {
        sql,
        parsed: pre_parsed,
        params,
    } = req;
    let crc_flag = conn.crc_flag();
    let target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: hdr.tx_id,
        crc_flag,
    };
    let owned_parsed = if pre_parsed.is_none() {
        let trimmed = sql.as_str().trim().trim_end_matches(';').trim();
        if ctx.cfg.auth.is_identity()
            || zenon_planner::is_control_or_meta_sql(trimmed, target_ns.is_system())
        {
            parse_sql(trimmed).ok()
        } else {
            None
        }
    } else {
        None
    };
    let parsed_ref = pre_parsed.or(owned_parsed.as_ref());

    if let Some(stmt) = parsed_ref {
        if let Some((view_name, query)) = match_system_view_query(target_ns, stmt) {
            let res = exec_system_view_for_user(&view_name, &query, req_identity.user_id, ctx);
            let close = match res {
                Ok(exec) => send_exec_result(conn, target, hdr.flags, &exec, bufs),
                Err(e) => send_zenon_error(conn, target, &e, bufs),
            };
            return (close, false);
        }

        let is_control_plane_ddl = matches!(
            stmt,
            Statement::CreateNamespace(_)
                | Statement::AlterNamespace { .. }
                | Statement::DropNamespace { .. }
                | Statement::CloneNamespace { .. }
                | Statement::CreateBackupProfile { .. }
                | Statement::DropBackupProfile { .. }
        );
        if is_control_plane_ddl && !target_ns.is_system() {
            let close = send_error_resp(
                conn,
                target,
                *b"42501",
                403,
                "control-plane DDL requires system namespace (ns_id = 0)",
                bufs,
            );
            return (close, false);
        }

        if !check_native_stmt_perm(stmt, target_ns, &req_identity, ctx) {
            let close = send_error_resp(conn, target, *b"42501", 403, "permission denied", bufs);
            return (close, false);
        }

        match stmt {
            Statement::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &req_identity.to_actor());
                let close = match res {
                    Ok(exec) => send_exec_result(conn, target, hdr.flags, &exec, bufs),
                    Err(e) => send_zenon_error(conn, target, &e, bufs),
                };
                return (close, false);
            }
            Statement::ShowUsers => {
                let res = exec_show_users(ctx.identity, &req_identity.to_actor());
                let close = match res {
                    Ok(exec) => send_exec_result(conn, target, hdr.flags, &exec, bufs),
                    Err(e) => send_zenon_error(conn, target, &e, bufs),
                };
                return (close, false);
            }
            Statement::ShowNamespaces => {
                let res = exec_show_namespaces_for_user(target_ns, ctx);
                let close = match res {
                    Ok(exec) => send_exec_result(conn, target, hdr.flags, &exec, bufs),
                    Err(e) => send_zenon_error(conn, target, &e, bufs),
                };
                return (close, false);
            }
            Statement::ShowTables => {
                if target_ns.is_system()
                    || ctx
                        .read_snapshot
                        .load()
                        .active_namespaces
                        .contains(&target_ns.0)
                {
                    let exec = exec_show_tables_in_ns(target_ns, ctx);
                    let close = send_exec_result(conn, target, hdr.flags, &exec, bufs);
                    return (close, false);
                }
            }
            Statement::DescribeTable { name } => {
                if target_ns.is_system()
                    || ctx
                        .read_snapshot
                        .load()
                        .active_namespaces
                        .contains(&target_ns.0)
                {
                    let res = exec_describe_table_in_ns(target_ns, name, ctx);
                    let close = match res {
                        Ok(exec) => send_exec_result(conn, target, hdr.flags, &exec, bufs),
                        Err(e) => send_zenon_error(conn, target, &e, bufs),
                    };
                    return (close, false);
                }
            }
            Statement::CreateNamespace(_)
            | Statement::AlterNamespace { .. }
            | Statement::DropNamespace { .. }
            | Statement::SnapshotNamespace { .. }
            | Statement::ShowSnapshots { .. }
            | Statement::RollbackSnapshot { .. }
            | Statement::CloneNamespace { .. }
            | Statement::DropSnapshot { .. }
            | Statement::CreateBackupProfile { .. }
            | Statement::DropBackupProfile { .. } => {
                if !ctx.push_to_writer(WriteReq::NamespaceDdl {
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
                        use_crc: conn.has_flag(CONN_FLAG_USE_CRC),
                    },
                }) {
                    return (true, false);
                }
                return (false, true);
            }
            Statement::CreateRole(_)
            | Statement::DropRole(_)
            | Statement::CreateUser(_)
            | Statement::DropUser { .. }
            | Statement::Grant(_)
            | Statement::Revoke(_)
            | Statement::ResetPassword { .. } => {
                if !ctx.push_to_writer(WriteReq::RbacDdl {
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
                        use_crc: conn.has_flag(CONN_FLAG_USE_CRC),
                    },
                }) {
                    return (true, false);
                }
                return (false, true);
            }
            _ => {}
        }
    }

    let is_idempotent_autocommit = (hdr.tx_id & ZNW1_IDEMPOTENT_SEQ_BIT) != 0;
    let conn_tx = if hdr.tx_id != 0 && !is_idempotent_autocommit {
        let Some(active) = conn.cold.active_txs.get(&hdr.tx_id) else {
            let close = send_error_resp(
                conn,
                target,
                *b"25P01",
                400,
                "no active transaction for tx_id",
                bufs,
            );
            return (close, false);
        };
        if active.ns_id != target_ns {
            let close = send_error_resp(
                conn,
                target,
                *b"0A000",
                400,
                "cannot span namespaces within a single transaction",
                bufs,
            );
            return (close, false);
        }
        Some(active.engine_tx_id)
    } else {
        None
    };

    if conn_tx.is_none() {
        ctx.sync_snapshot();
        let gate = ctx.read_gate();
        let mut local_ctx = LocalReadCtx {
            worker_id: ctx.worker_id,
            snap: ctx.snap_cache.current(),
            ns_id: target_ns,
            plan_cache: ctx.plan_cache,
            session_vars: &mut conn.cold.session_vars,
            metrics: ctx.metrics,
            observability: ctx.observability,
            log_tx: ctx.log_tx,
            gate,
        };
        match try_execute_local(&mut local_ctx, sql.as_str(), &params) {
            LocalTryResult::Handled(Ok(exec)) => {
                let close = send_exec_result(conn, target, hdr.flags, &exec, bufs);
                return (close, false);
            }
            LocalTryResult::Handled(Err(e)) => {
                let close = send_zenon_error(conn, target, &e, bufs);
                return (close, false);
            }
            LocalTryResult::NeedsWriter => {}
        }
    }

    if !ctx.push_to_writer(WriteReq::Exec {
        worker_id: ctx.worker_id,
        handle,
        ns_id: target_ns,
        conn_tx,
        producer: conn.cold.producer_id,
        sql: sql.into_arc(),
        params,
        meta: ReplyMeta {
            stream_id: hdr.stream_id,
            ns_id: hdr.ns_id,
            req_tx_id: hdr.tx_id,
            op: hdr.op,
            req_flags: hdr.flags,
            use_crc: conn.has_flag(CONN_FLAG_USE_CRC),
        },
    }) {
        return (true, false);
    }
    (false, true)
}

fn exec_show_tables_in_ns(target_ns: NamespaceId, ctx: &WorkerCtx<'_>) -> ExecResult {
    let rsnap = ctx.snapshot();
    let mut entries: Vec<(u32, String, usize, usize)> = rsnap
        .by_name
        .iter()
        .filter(|((ns, _), _)| *ns == target_ns)
        .filter_map(|((_, name), tid)| {
            let schema = rsnap.schema_by_id(*tid)?;
            Some((tid.0, name.clone(), schema.cols.len(), schema.indexes.len()))
        })
        .collect();
    entries.sort_by_key(|(id, _, _, _)| *id);
    format_show_tables_result(entries)
}

fn exec_describe_table_in_ns(
    target_ns: NamespaceId,
    table_name: &str,
    ctx: &WorkerCtx<'_>,
) -> Result<ExecResult> {
    let rsnap = ctx.snapshot();
    let Some(schema) = rsnap.table_by_name_in_ns(target_ns, table_name) else {
        return Err(ZenonError::NotFound(format!(
            "table not found: {table_name}"
        )));
    };
    Ok(format_describe_table_result(schema))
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
    if let Statement::Query(q) = stmt
        && q.from
            .as_ref()
            .is_some_and(|f| f.name.eq_ignore_ascii_case("zenon_locks"))
    {
        return true;
    }
    let perms = required_permissions(stmt);
    if perms.is_empty() {
        return true;
    }
    let id_snap = ctx.identity.snapshot_guard();
    let is_backup_profile = matches!(
        stmt,
        Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. }
    );
    let is_snap_ddl = matches!(
        stmt,
        Statement::SnapshotNamespace { .. }
            | Statement::RollbackSnapshot { .. }
            | Statement::DropSnapshot { .. }
    );
    if is_backup_profile {
        return target_ns.is_system()
            && (check_base_perm_fast(identity, id_snap.epoch, PermMask::BACKUP_ADMIN)
                || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN));
    }
    if matches!(stmt, Statement::AlterNamespace { .. }) {
        let req_mask = perms.first().map_or(PermMask::SYSTEM_ADMIN, |&(m, _)| m);
        return target_ns.is_system()
            && (check_base_perm_fast(identity, id_snap.epoch, req_mask)
                || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN));
    }
    if is_snap_ddl {
        return check_base_perm_fast(identity, id_snap.epoch, PermMask::CREATE_TABLE)
            || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN);
    }
    let rsnap = ctx.snapshot();
    for (req_mask, table_name) in perms {
        if req_mask == PermMask::NONE || check_base_perm_fast(identity, id_snap.epoch, req_mask) {
            continue;
        }
        let table_id = table_name.and_then(|t| {
            rsnap.table_id_by_name_in_ns(target_ns, t).map(|id| id.0)
        });
        if check_perm_fast(identity, &id_snap, req_mask, table_id).is_err() {
            return false;
        }
    }
    true
}
