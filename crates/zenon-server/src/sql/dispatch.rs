use zenon_core::{Result, TxId, Value, ZenonError};
use zenon_identity::{PermMask, check_base_perm_fast, check_perm_fast};
use zenon_planner::{QueryStmt, Statement, parse_sql, required_permission};
use zenon_wire::{
    ConnHandle, ConnSlot, ConnState, FormatCode, Portal, PreparedStmt, SqlState, TargetKind,
    decode_param_value, encode_bind_complete, encode_command_complete, encode_data_row,
    encode_empty_query_response, encode_error_response, encode_no_data,
    encode_parameter_description, encode_parse_complete, encode_portal_suspended,
    encode_ready_for_query, resolve_format,
};
use zenon_worker::ExecResult;

use crate::engine::wal_writer::{ReplyMeta, WriteReq};
use crate::engine::{
    LocalTryResult, col_type_from_pg_oid, prebaked_row_desc_cached, prepare_statement_on_snapshot,
    try_execute_local,
};
use crate::ingress::{ConnAux, WorkerCtx, push_to_writer_ring};
use crate::server::ESTIMATED_QUERY_MEM;
use crate::sql::ddl_namespace::{exec_show_namespaces, exec_use_namespace};
use crate::sql::ddl_rbac::{exec_show_roles, exec_show_users};
use crate::sql::system_views::{exec_system_view, match_system_view_query};

#[inline]
pub(crate) fn query_error_sqlstate(err: &ZenonError) -> SqlState {
    match err {
        ZenonError::AuthFailed(_) => SqlState::InsufficientPrivilege,
        other => SqlState::from_zenon_error(other),
    }
}

pub(crate) enum PgAuthzAction {
    Proceed,
    ShowRoles,
    ShowUsers,
    ShowNamespaces,
    UseNamespace(String),
    SystemView {
        view_name: String,
        query: Box<QueryStmt>,
    },
    RbacDdl(Box<Statement>),
    NamespaceDdl(Box<Statement>),
    Denied,
    Revoked,
}

pub(crate) fn authorize_pg_sql(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    sql: &str,
) -> PgAuthzAction {
    if let Some(pg_tls) = &ctx.cfg.pg_tls
        && slot.tls_upgraded
        && pg_tls.check_tls_session(&mut aux.tls_meta).is_err()
    {
        ctx.forward_pool
            .on_identity_epoch_change(ctx.identity.epoch(), Some(slot.identity.tenant_id));
        encode_error_response(
            "FATAL",
            SqlState::InvalidPassword,
            "certificate revoked",
            None,
            &mut slot.write_buf,
        );
        aux.closing = true;
        return PgAuthzAction::Revoked;
    }

    let enforce = ctx.cfg.auth.is_identity();
    if enforce {
        let id_snap = ctx.identity.snapshot_guard();
        if slot.identity.cached_epoch != id_snap.epoch {
            match id_snap.refresh_session_for_namespace(slot.identity.user_id, slot.tenant_id.0) {
                Ok(refreshed) => {
                    slot.identity = refreshed;
                }
                Err(_) => {
                    ctx.forward_pool
                        .on_identity_epoch_change(id_snap.epoch, Some(slot.tenant_id.0));
                    encode_error_response(
                        "FATAL",
                        SqlState::InvalidPassword,
                        "session revoked",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return PgAuthzAction::Revoked;
                }
            }
        }
    }

    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return PgAuthzAction::Proceed;
    }

    let Ok(stmt) = parse_sql(trimmed) else {
        return PgAuthzAction::Proceed;
    };

    if let Some((view_name, query)) = match_system_view_query(slot.tenant_id, &stmt) {
        return PgAuthzAction::SystemView {
            view_name,
            query: Box::new(query),
        };
    }

    if enforce {
        let (req_mask, table_name) = required_permission(&stmt);
        if req_mask != PermMask::NONE {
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
            let allowed = if is_backup_profile {
                slot.tenant_id.is_system()
                    && (check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::BACKUP_ADMIN)
                        || check_base_perm_fast(
                            &slot.identity,
                            id_snap.epoch,
                            PermMask::SYSTEM_ADMIN,
                        ))
            } else if is_snap_ddl {
                check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::CREATE_TABLE)
                    || check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::SYSTEM_ADMIN)
            } else if is_ns_bind {
                check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::USER_ADMIN)
                    || check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::SYSTEM_ADMIN)
            } else if check_base_perm_fast(&slot.identity, id_snap.epoch, req_mask) {
                true
            } else {
                let table_id = table_name.and_then(|t| {
                    let rsnap = ctx.read_snapshot.load();
                    rsnap
                        .table_id_by_name_in_ns(slot.tenant_id, t)
                        .map(|id| id.0)
                });
                check_perm_fast(&slot.identity, &id_snap, req_mask, table_id).is_ok()
            };
            if !allowed {
                encode_error_response(
                    "ERROR",
                    SqlState::InsufficientPrivilege,
                    "permission denied",
                    None,
                    &mut slot.write_buf,
                );
                return PgAuthzAction::Denied;
            }
        }
    }

    match stmt {
        Statement::ShowRoles => PgAuthzAction::ShowRoles,
        Statement::ShowUsers => PgAuthzAction::ShowUsers,
        Statement::ShowNamespaces => PgAuthzAction::ShowNamespaces,
        Statement::UseNamespace { name } => PgAuthzAction::UseNamespace(name),
        Statement::CreateNamespace(_)
        | Statement::DropNamespace { .. }
        | Statement::SnapshotNamespace { .. }
        | Statement::ShowSnapshots { .. }
        | Statement::RollbackSnapshot { .. }
        | Statement::CloneNamespace { .. }
        | Statement::DropSnapshot { .. }
        | Statement::CreateBackupProfile { .. }
        | Statement::DropBackupProfile { .. } => PgAuthzAction::NamespaceDdl(Box::new(stmt)),
        Statement::CreateRole(_)
        | Statement::DropRole(_)
        | Statement::CreateUser(_)
        | Statement::DropUser { .. }
        | Statement::Grant(_)
        | Statement::Revoke(_)
        | Statement::ResetPassword { .. }
        | Statement::BindUserNamespace { .. }
        | Statement::UnbindUserNamespace { .. } => PgAuthzAction::RbacDdl(Box::new(stmt)),
        _ => PgAuthzAction::Proceed,
    }
}

pub(crate) fn write_simple_exec_result(
    slot: &mut ConnSlot,
    ctx: &mut WorkerCtx<'_>,
    res: Result<ExecResult>,
) -> bool {
    match res {
        Ok(exec) => {
            if !exec.columns.is_empty() {
                let epoch = ctx.read_snapshot.load().epoch;
                prebaked_row_desc_cached(ctx.row_desc_cache, epoch, &exec.columns, &[])
                    .write_to(&mut slot.write_buf);
                for row in &exec.rows {
                    encode_data_row(row, &[], &mut slot.write_buf);
                }
            }
            encode_command_complete(&exec.command_tag, &mut slot.write_buf);
            true
        }
        Err(e) => {
            encode_error_response(
                "ERROR",
                query_error_sqlstate(&e),
                &e.to_string(),
                None,
                &mut slot.write_buf,
            );
            false
        }
    }
}

pub(crate) fn handle_simple_query(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    sql: &str,
) {
    let stmts = split_sql_statements(sql);
    if stmts.is_empty() {
        encode_empty_query_response(&mut slot.write_buf);
        encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
        return;
    }

    if stmts.len() == 1 && slot.tx_id.0 == 0 && slot.state != ConnState::TxFailed {
        let stmt_sql = stmts[0];
        match authorize_pg_sql(slot, aux, ctx, stmt_sql) {
            PgAuthzAction::Revoked => return,
            PgAuthzAction::Denied => {
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &slot.identity.to_actor());
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::ShowUsers => {
                let res = exec_show_users(ctx.identity, &slot.identity.to_actor());
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::ShowNamespaces => {
                let res = exec_show_namespaces(slot, ctx);
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::UseNamespace(name) => {
                let res = exec_use_namespace(slot, aux, ctx, &name);
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::SystemView { view_name, query } => {
                let res = exec_system_view(&view_name, &query, slot, ctx);
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::RbacDdl(stmt) => {
                aux.in_simple_query = true;
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::RbacDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::NamespaceDdl(stmt) => {
                aux.in_simple_query = true;
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::NamespaceDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: slot.tenant_id,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::Proceed => {}
        }
        if let Err(adm_err) = ctx
            .admission
            .admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM)
        {
            adm_err.write_error_response(&mut slot.write_buf);
            encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            return;
        }
        let snap = ctx.read_snapshot.load();
        let gate = ctx.read_gate();
        match try_execute_local(
            &snap,
            slot.tenant_id,
            ctx.plan_cache,
            &mut aux.session_vars,
            ctx.metrics,
            gate,
            stmt_sql,
            &[],
        ) {
            LocalTryResult::Handled(res) => {
                ctx.admission
                    .release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
                match res {
                    Ok(exec) => {
                        if !exec.columns.is_empty() {
                            prebaked_row_desc_cached(
                                ctx.row_desc_cache,
                                snap.epoch,
                                &exec.columns,
                                &[],
                            )
                            .write_to(&mut slot.write_buf);
                            for row in &exec.rows {
                                encode_data_row(row, &[], &mut slot.write_buf);
                            }
                        }
                        encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                    }
                    Err(e) => {
                        encode_error_response(
                            "ERROR",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                    }
                }
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            LocalTryResult::NeedsWriter => {
                slot.inflight_query = true;
                slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;
                aux.in_simple_query = true;
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::Exec {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: slot.tenant_id,
                        conn_tx: None,
                        sql: stmt_sql.to_owned(),
                        params: Vec::new(),
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
        }
    }

    aux.pending_simple.clear();
    for s in stmts {
        aux.pending_simple.push_back(s.to_owned());
    }
    aux.in_simple_query = true;
    drive_pending_simple(handle, slot, aux, ctx);
}

pub(crate) fn drive_pending_simple(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
) {
    while let Some(stmt_sql) = aux.pending_simple.pop_front() {
        if slot.state == ConnState::TxFailed {
            if is_rollback_or_end(&stmt_sql) {
                if slot.tx_id.0 != 0 {
                    push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id: slot.tx_id });
                    ctx.pushed_to_writer = true;
                    slot.tx_id = TxId(0);
                }
                slot.state = ConnState::Idle;
                encode_command_complete("ROLLBACK", &mut slot.write_buf);
                continue;
            }
            encode_error_response(
                "ERROR",
                SqlState::InFailedSqlTransaction,
                "current transaction is aborted, commands ignored until end of transaction block",
                None,
                &mut slot.write_buf,
            );
            aux.pending_simple.clear();
            break;
        }

        match authorize_pg_sql(slot, aux, ctx, &stmt_sql) {
            PgAuthzAction::Revoked => {
                aux.pending_simple.clear();
                aux.in_simple_query = false;
                return;
            }
            PgAuthzAction::Denied => {
                aux.pending_simple.clear();
                break;
            }
            PgAuthzAction::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &slot.identity.to_actor());
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::ShowUsers => {
                let res = exec_show_users(ctx.identity, &slot.identity.to_actor());
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::ShowNamespaces => {
                let res = exec_show_namespaces(slot, ctx);
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::UseNamespace(name) => {
                let res = exec_use_namespace(slot, aux, ctx, &name);
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::SystemView { view_name, query } => {
                let res = exec_system_view(&view_name, &query, slot, ctx);
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::RbacDdl(stmt) => {
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::RbacDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::NamespaceDdl(stmt) => {
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::NamespaceDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: slot.tenant_id,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::Proceed => {}
        }

        if let Err(adm_err) = ctx
            .admission
            .admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM)
        {
            adm_err.write_error_response(&mut slot.write_buf);
            aux.pending_simple.clear();
            break;
        }

        if slot.tx_id.0 == 0 {
            let snap = ctx.read_snapshot.load();
            let gate = ctx.read_gate();
            match try_execute_local(
                &snap,
                slot.tenant_id,
                ctx.plan_cache,
                &mut aux.session_vars,
                ctx.metrics,
                gate,
                &stmt_sql,
                &[],
            ) {
                LocalTryResult::Handled(res) => {
                    ctx.admission
                        .release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
                    match res {
                        Ok(exec) => {
                            if !exec.columns.is_empty() {
                                prebaked_row_desc_cached(
                                    ctx.row_desc_cache,
                                    snap.epoch,
                                    &exec.columns,
                                    &[],
                                )
                                .write_to(&mut slot.write_buf);
                                for row in &exec.rows {
                                    encode_data_row(row, &[], &mut slot.write_buf);
                                }
                            }
                            encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                        }
                        Err(e) => {
                            encode_error_response(
                                "ERROR",
                                SqlState::from_zenon_error(&e),
                                &e.to_string(),
                                None,
                                &mut slot.write_buf,
                            );
                            aux.pending_simple.clear();
                            break;
                        }
                    }
                    continue;
                }
                LocalTryResult::NeedsWriter => {}
            }
        }

        slot.inflight_query = true;
        slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;
        aux.awaiting_writer = true;
        let conn_tx = if slot.tx_id.0 != 0 {
            Some(slot.tx_id)
        } else {
            None
        };
        push_to_writer_ring(
            ctx.to_writer,
            WriteReq::Exec {
                worker_id: ctx.worker_id,
                handle,
                ns_id: slot.tenant_id,
                conn_tx,
                sql: stmt_sql,
                params: Vec::new(),
                meta: ReplyMeta::Simple,
            },
        );
        ctx.pushed_to_writer = true;
        return;
    }

    aux.in_simple_query = false;
    encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
}

pub(crate) fn handle_parse(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    name: String,
    query: String,
    param_oids: Vec<u32>,
) {
    match authorize_pg_sql(slot, aux, ctx, &query) {
        PgAuthzAction::Revoked => return,
        PgAuthzAction::Denied => {
            aux.extended_skip_until_sync = true;
            return;
        }
        PgAuthzAction::ShowRoles
        | PgAuthzAction::ShowUsers
        | PgAuthzAction::ShowNamespaces
        | PgAuthzAction::UseNamespace(_)
        | PgAuthzAction::SystemView { .. }
        | PgAuthzAction::RbacDdl(_)
        | PgAuthzAction::NamespaceDdl(_)
        | PgAuthzAction::Proceed => {}
    }
    let snap = ctx.read_snapshot.load();
    match prepare_statement_on_snapshot(&snap, slot.tenant_id, ctx.plan_cache, &query, &param_oids)
    {
        Ok(info) => {
            let row_desc = if info.output_cols.is_empty() {
                None
            } else {
                Some(
                    prebaked_row_desc_cached(
                        ctx.row_desc_cache,
                        snap.epoch,
                        &info.output_cols,
                        &[],
                    )
                    .clone(),
                )
            };
            aux.stmt_output_cols.insert(name.clone(), info.output_cols);
            slot.stmts.insert(
                name,
                PreparedStmt {
                    sql: query,
                    param_oids: info.param_oids,
                    row_desc,
                },
            );
            encode_parse_complete(&mut slot.write_buf);
        }
        Err(e) => {
            encode_error_response(
                "ERROR",
                SqlState::from_zenon_error(&e),
                &e.to_string(),
                None,
                &mut slot.write_buf,
            );
            aux.extended_skip_until_sync = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_bind(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    portal: String,
    statement: String,
    param_formats: Vec<FormatCode>,
    params: Vec<Option<Vec<u8>>>,
    result_formats: Vec<FormatCode>,
) {
    if !slot.stmts.contains_key(&statement) {
        encode_error_response(
            "ERROR",
            SqlState::InvalidSqlStatementName,
            &format!("prepared statement '{statement}' does not exist"),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    }

    let epoch = ctx.read_snapshot.load().epoch;
    let row_desc = aux.stmt_output_cols.get(&statement).and_then(|cols| {
        if cols.is_empty() {
            None
        } else {
            Some(prebaked_row_desc_cached(ctx.row_desc_cache, epoch, cols, &result_formats).clone())
        }
    });

    slot.portals.insert(
        portal,
        Portal {
            stmt_name: statement,
            param_formats,
            params,
            result_formats,
            row_desc,
            completed: false,
        },
    );
    encode_bind_complete(&mut slot.write_buf);
}

pub(crate) fn handle_describe(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    kind: TargetKind,
    name: &str,
) {
    match kind {
        TargetKind::Statement => {
            let Some(stmt) = slot.stmts.get(name) else {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidSqlStatementName,
                    &format!("prepared statement '{name}' does not exist"),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            };
            encode_parameter_description(&stmt.param_oids, &mut slot.write_buf);
            if let Some(rd) = &stmt.row_desc {
                rd.write_to(&mut slot.write_buf);
            } else {
                encode_no_data(&mut slot.write_buf);
            }
        }
        TargetKind::Portal => {
            let Some(portal) = slot.portals.get(name) else {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidCursorName,
                    &format!("portal '{name}' does not exist"),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            };
            if let Some(rd) = &portal.row_desc {
                rd.write_to(&mut slot.write_buf);
            } else {
                encode_no_data(&mut slot.write_buf);
            }
        }
    }
}

pub(crate) fn handle_execute(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    portal_name: &str,
    max_rows: u32,
) {
    let Some(portal) = slot.portals.get(portal_name).cloned() else {
        encode_error_response(
            "ERROR",
            SqlState::InvalidCursorName,
            &format!("portal '{portal_name}' does not exist"),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    };
    let Some(stmt) = slot.stmts.get(&portal.stmt_name).cloned() else {
        encode_error_response(
            "ERROR",
            SqlState::InvalidSqlStatementName,
            &format!("prepared statement '{}' does not exist", portal.stmt_name),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    };

    if slot.state == ConnState::TxFailed {
        if is_rollback_or_end(&stmt.sql) {
            if slot.tx_id.0 != 0 {
                push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id: slot.tx_id });
                ctx.pushed_to_writer = true;
                slot.tx_id = TxId(0);
            }
            slot.state = ConnState::Idle;
            encode_command_complete("ROLLBACK", &mut slot.write_buf);
            return;
        }
        encode_error_response(
            "ERROR",
            SqlState::InFailedSqlTransaction,
            "current transaction is aborted, commands ignored until end of transaction block",
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    }

    let mut decoded_params: Vec<Value> = Vec::with_capacity(portal.params.len());
    for (i, raw) in portal.params.iter().enumerate() {
        let oid = stmt.param_oids.get(i).copied().unwrap_or(25);
        let col_type = col_type_from_pg_oid(oid);
        let fmt = resolve_format(&portal.param_formats, i);
        match decode_param_value(raw.as_deref(), col_type, fmt) {
            Ok(v) => decoded_params.push(v),
            Err(e) => {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidTextRepresentation,
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            }
        }
    }

    match authorize_pg_sql(slot, aux, ctx, &stmt.sql) {
        PgAuthzAction::Revoked => return,
        PgAuthzAction::Denied => {
            aux.extended_skip_until_sync = true;
            return;
        }
        PgAuthzAction::ShowRoles
        | PgAuthzAction::ShowUsers
        | PgAuthzAction::ShowNamespaces
        | PgAuthzAction::UseNamespace(_)
        | PgAuthzAction::SystemView { .. } => {
            let res = match authorize_pg_sql(slot, aux, ctx, &stmt.sql) {
                PgAuthzAction::ShowRoles => {
                    exec_show_roles(ctx.identity, &slot.identity.to_actor())
                }
                PgAuthzAction::ShowUsers => {
                    exec_show_users(ctx.identity, &slot.identity.to_actor())
                }
                PgAuthzAction::ShowNamespaces => exec_show_namespaces(slot, ctx),
                PgAuthzAction::UseNamespace(name) => exec_use_namespace(slot, aux, ctx, &name),
                PgAuthzAction::SystemView { view_name, query } => {
                    exec_system_view(&view_name, &query, slot, ctx)
                }
                _ => Err(ZenonError::InvalidSql(
                    "unexpected extended statement".into(),
                )),
            };
            match res {
                Ok(exec) => {
                    let limit = if max_rows == 0 {
                        exec.rows.len()
                    } else {
                        (max_rows as usize).min(exec.rows.len())
                    };
                    for row in &exec.rows[..limit] {
                        encode_data_row(row, &portal.result_formats, &mut slot.write_buf);
                    }
                    if max_rows > 0 && exec.rows.len() > limit {
                        encode_portal_suspended(&mut slot.write_buf);
                    } else {
                        if let Some(p) = slot.portals.get_mut(portal_name) {
                            p.completed = true;
                        }
                        encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                    }
                }
                Err(e) => {
                    encode_error_response(
                        "ERROR",
                        query_error_sqlstate(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.extended_skip_until_sync = true;
                }
            }
            return;
        }
        PgAuthzAction::RbacDdl(rbac_stmt) => {
            aux.awaiting_writer = true;
            push_to_writer_ring(
                ctx.to_writer,
                WriteReq::RbacDdl {
                    worker_id: ctx.worker_id,
                    handle,
                    actor: slot.identity.to_actor(),
                    stmt: rbac_stmt,
                    meta: ReplyMeta::Extended {
                        portal_name: portal_name.to_owned(),
                        result_formats: portal.result_formats,
                        max_rows,
                    },
                },
            );
            ctx.pushed_to_writer = true;
            return;
        }
        PgAuthzAction::NamespaceDdl(ns_stmt) => {
            aux.awaiting_writer = true;
            push_to_writer_ring(
                ctx.to_writer,
                WriteReq::NamespaceDdl {
                    worker_id: ctx.worker_id,
                    handle,
                    ns_id: slot.tenant_id,
                    actor: slot.identity.to_actor(),
                    stmt: ns_stmt,
                    meta: ReplyMeta::Extended {
                        portal_name: portal_name.to_owned(),
                        result_formats: portal.result_formats,
                        max_rows,
                    },
                },
            );
            ctx.pushed_to_writer = true;
            return;
        }
        PgAuthzAction::Proceed => {}
    }

    if let Err(adm_err) = ctx
        .admission
        .admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM)
    {
        adm_err.write_error_response(&mut slot.write_buf);
        aux.extended_skip_until_sync = true;
        return;
    }

    if slot.tx_id.0 == 0 {
        let snap = ctx.read_snapshot.load();
        let gate = ctx.read_gate();
        match try_execute_local(
            &snap,
            slot.tenant_id,
            ctx.plan_cache,
            &mut aux.session_vars,
            ctx.metrics,
            gate,
            &stmt.sql,
            &decoded_params,
        ) {
            LocalTryResult::Handled(res) => {
                ctx.admission
                    .release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
                match res {
                    Ok(exec) => {
                        let limit = if max_rows == 0 {
                            exec.rows.len()
                        } else {
                            (max_rows as usize).min(exec.rows.len())
                        };
                        for row in &exec.rows[..limit] {
                            encode_data_row(row, &portal.result_formats, &mut slot.write_buf);
                        }
                        if max_rows > 0 && exec.rows.len() > limit {
                            encode_portal_suspended(&mut slot.write_buf);
                        } else {
                            if let Some(p) = slot.portals.get_mut(portal_name) {
                                p.completed = true;
                            }
                            encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                        }
                    }
                    Err(e) => {
                        encode_error_response(
                            "ERROR",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.extended_skip_until_sync = true;
                    }
                }
                return;
            }
            LocalTryResult::NeedsWriter => {}
        }
    }

    slot.inflight_query = true;
    slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;
    aux.awaiting_writer = true;
    let conn_tx = if slot.tx_id.0 != 0 {
        Some(slot.tx_id)
    } else {
        None
    };
    push_to_writer_ring(
        ctx.to_writer,
        WriteReq::Exec {
            worker_id: ctx.worker_id,
            handle,
            ns_id: slot.tenant_id,
            conn_tx,
            sql: stmt.sql,
            params: decoded_params,
            meta: ReplyMeta::Extended {
                portal_name: portal_name.to_owned(),
                result_formats: portal.result_formats,
                max_rows,
            },
        },
    );
    ctx.pushed_to_writer = true;
}

pub(crate) fn update_tx_state_from_reply(
    slot: &mut ConnSlot,
    conn_tx: Option<TxId>,
    tx_still_pending: bool,
) {
    match conn_tx {
        Some(tx_id) if tx_still_pending => {
            slot.tx_id = tx_id;
            slot.state = ConnState::TxFailed;
        }
        _ => {
            slot.tx_id = TxId(0);
            slot.state = ConnState::Idle;
        }
    }
}

fn split_sql_statements(sql: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = sql.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b';' {
            let part = sql[start..i].trim();
            if !part.is_empty() {
                out.push(part);
            }
            start = i + 1;
        }
        i += 1;
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn is_rollback_or_end(sql: &str) -> bool {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(';');
    first.eq_ignore_ascii_case("rollback")
        || first.eq_ignore_ascii_case("commit")
        || first.eq_ignore_ascii_case("end")
}
