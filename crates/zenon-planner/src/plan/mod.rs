pub mod backup;
mod bind;
mod cache;
mod dml;
pub mod explain;
pub mod ir;
pub mod optimize;
pub mod pipeline;
mod subquery;
mod wcte;

use zenon_core::{ColType, Result, TableId, TableSchema, ZenonError};
use zenon_identity::PermMask;

use crate::sql::ast::{
    AlterNamespaceAction, BoxOpStmt, CteBody, Expr, InsertSource, InsertStmt, OnConflictAction,
    QueryStmt, SelectItem, Statement,
};
use crate::sql::parse_sql;
use ir::{
    BoxOpPlan, CompiledPlan, DdlPlan, OutputCol, PhysicalPlan, TxControlPlan, WriteCteStepKind,
    box_record_json_output_cols, box_record_output_cols,
};

pub use backup::{
    BACKUP_KIND_PAX_SEGMENT, BackupPlan, BackupPlanCold, BackupSourceDesc, BackupTaskInput,
    BaseChunkRef, build_sql_subtask, plan_backup,
};
pub use cache::{
    PlanCache, normalize_sql_fingerprint, plan_sql_cached, plan_sql_cached_arc,
    sql_fingerprint_hash,
};
pub use dml::{compile_check_constraint, compile_default_literal, compile_index_predicate};
pub use explain::format_explain;
pub use pipeline::{
    BatchPipelinePlan, BuildTableSpec, FinalizeOp, FlatAggOp, FlatGroupAggSpec, PROBE_OP_EXISTS,
    PROBE_OP_MATCH_ONLY, PROBE_OP_NOT_EXISTS, PROBE_OP_PRESERVE_PROBE, ScanTaskSpec, WorkerBatchOp,
    compile_batch_pipeline,
};
pub use wcte::{
    DEFAULT_MICRO_CACHE_CAP, MicroPlanCache, MicroPlanCacheStats, compute_micro_query_hash,
};

pub trait CatalogProvider {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema>;
    fn table_by_id(&self, id: zenon_core::TableId) -> Option<&TableSchema>;
    fn schema_epoch(&self) -> u64 {
        0
    }
    fn namespace_id(&self) -> u32 {
        1
    }
    fn estimated_rows(&self, _id: zenon_core::TableId) -> Option<u64> {
        None
    }
}

pub fn plan_sql<C: CatalogProvider>(catalog: &C, sql: &str) -> Result<PhysicalPlan> {
    let stmt = parse_sql(sql)?;
    plan_statement(catalog, &stmt)
}

pub fn plan_statement<C: CatalogProvider>(catalog: &C, stmt: &Statement) -> Result<PhysicalPlan> {
    plan_statement_inner(catalog, stmt, None)
}

pub fn plan_statement_with_micro_cache<C: CatalogProvider>(
    catalog: &C,
    stmt: &Statement,
    micro_cache: &mut MicroPlanCache,
) -> Result<PhysicalPlan> {
    plan_statement_inner(catalog, stmt, Some(micro_cache))
}

fn plan_statement_inner<C: CatalogProvider>(
    catalog: &C,
    stmt: &Statement,
    micro_cache: Option<&mut MicroPlanCache>,
) -> Result<PhysicalPlan> {
    match stmt {
        Statement::Query(q) => bind::plan_query(catalog, q, &[], micro_cache),
        Statement::WithDml { ctes, target } => {
            wcte::plan_with_dml(catalog, ctes, target, micro_cache)
        }
        Statement::BoxOp(op) => plan_box_op(op),
        Statement::CreateTable(s) => Ok(PhysicalPlan::Ddl(DdlPlan::CreateTable(s.clone()))),
        Statement::AlterTable(s) => Ok(PhysicalPlan::Ddl(DdlPlan::AlterTable(s.clone()))),
        Statement::DropTable(s) => Ok(PhysicalPlan::Ddl(DdlPlan::DropTable(s.clone()))),
        Statement::CreateIndex(s) => Ok(PhysicalPlan::Ddl(DdlPlan::CreateIndex(s.clone()))),
        Statement::DropIndex(s) => Ok(PhysicalPlan::Ddl(DdlPlan::DropIndex(s.clone()))),
        Statement::CreateRollup(s) => Ok(PhysicalPlan::Ddl(DdlPlan::CreateRollup(s.clone()))),
        Statement::CreateSnapshot(s) => Ok(PhysicalPlan::Ddl(DdlPlan::CreateSnapshot(s.clone()))),
        Statement::Begin { isolation } => Ok(PhysicalPlan::TxControl(TxControlPlan::Begin {
            isolation: *isolation,
        })),
        Statement::Commit => Ok(PhysicalPlan::TxControl(TxControlPlan::Commit)),
        Statement::Rollback => Ok(PhysicalPlan::TxControl(TxControlPlan::Rollback)),
        Statement::Savepoint(name) => {
            Ok(PhysicalPlan::TxControl(TxControlPlan::Savepoint(name.clone())))
        }
        Statement::RollbackToSavepoint(name) => Ok(PhysicalPlan::TxControl(
            TxControlPlan::RollbackToSavepoint(name.clone()),
        )),
        Statement::ReleaseSavepoint(name) => Ok(PhysicalPlan::TxControl(
            TxControlPlan::ReleaseSavepoint(name.clone()),
        )),
        Statement::Set { key, value } => Ok(PhysicalPlan::TxControl(TxControlPlan::Set {
            key: key.clone(),
            value: value.clone(),
        })),
        Statement::Show { key } => Ok(PhysicalPlan::TxControl(TxControlPlan::Show {
            key: key.clone(),
        })),
        Statement::Copy(c) => Ok(PhysicalPlan::TxControl(TxControlPlan::Copy(c.clone()))),
        Statement::Insert(ins) => dml::plan_insert(catalog, ins),
        Statement::Update(upd) => dml::plan_update(catalog, upd),
        Statement::Delete(del) => dml::plan_delete(catalog, del),
        Statement::Explain {
            analyze,
            perf,
            stmt,
        } => {
            let inner = plan_statement_inner(catalog, stmt, micro_cache)?;
            Ok(PhysicalPlan::Explain {
                analyze: *analyze,
                perf: *perf,
                inner: Box::new(inner),
                output_cols: vec![OutputCol {
                    name: "QUERY PLAN".into(),
                    col_type: ColType::Text,
                }],
            })
        }
        Statement::CreateRole(_)
        | Statement::DropRole(_)
        | Statement::CreateUser(_)
        | Statement::DropUser { .. }
        | Statement::Grant(_)
        | Statement::Revoke(_)
        | Statement::ResetPassword { .. }
        | Statement::ShowRoles
        | Statement::ShowUsers => Err(ZenonError::InvalidSql(
            "RBAC DDL statements must be executed by the identity coordinator".into(),
        )),
        Statement::CreateNamespace(_)
        | Statement::AlterNamespace { .. }
        | Statement::DropNamespace { .. }
        | Statement::ShowNamespaces
        | Statement::ShowTables
        | Statement::DescribeTable { .. }
        | Statement::SnapshotNamespace { .. }
        | Statement::ShowSnapshots { .. }
        | Statement::RollbackSnapshot { .. }
        | Statement::CloneNamespace { .. }
        | Statement::DropSnapshot { .. } => Err(ZenonError::InvalidSql(
            "namespace DDL statements must be executed by the namespace coordinator".into(),
        )),
        Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. } => {
            Err(ZenonError::InvalidSql(
                "backup profile DDL statements must be executed by the backup coordinator".into(),
            ))
        }
        Statement::CreateBox(_)
        | Statement::DropBox { .. }
        | Statement::ShowBoxes
        | Statement::CreateBoxRule(_)
        | Statement::DropBoxRule { .. }
        | Statement::ShowBoxRules => Err(ZenonError::InvalidSql(
            "BOX DDL statements must be executed by the engine coordinator".into(),
        )),
    }
}

fn plan_box_op(op: &BoxOpStmt) -> Result<PhysicalPlan> {
    let empty_scope = bind::Scope::default();
    let plan = match op {
        BoxOpStmt::Push {
            box_name,
            key,
            payload,
        } => BoxOpPlan::Push {
            box_name: box_name.clone(),
            key_expr: bind::bind_expr(key, &empty_scope)?,
            payload_expr: bind::bind_expr(payload, &empty_scope)?,
            output_cols: vec![OutputCol {
                name: "seq".into(),
                col_type: ColType::Int64,
            }],
        },
        BoxOpStmt::Claim {
            box_name,
            limit,
            lease_ms,
        } => BoxOpPlan::Claim {
            box_name: box_name.clone(),
            limit: *limit,
            lease_ms: *lease_ms,
            output_cols: box_record_output_cols(),
        },
        BoxOpStmt::Ack { box_name, seqs } => BoxOpPlan::Ack {
            box_name: box_name.clone(),
            seqs: seqs.clone(),
        },
        BoxOpStmt::Pop { box_name, limit } => BoxOpPlan::Pop {
            box_name: box_name.clone(),
            limit: *limit,
            output_cols: box_record_output_cols(),
        },
        BoxOpStmt::Peek {
            box_name,
            limit,
            as_json,
        } => BoxOpPlan::Peek {
            box_name: box_name.clone(),
            limit: *limit,
            as_json: *as_json,
            output_cols: if *as_json {
                box_record_json_output_cols()
            } else {
                box_record_output_cols()
            },
        },
    };
    Ok(PhysicalPlan::BoxOp(plan))
}

fn insert_perm_mask(ins: &InsertStmt) -> PermMask {
    match &ins.on_conflict {
        Some(c) if matches!(c.action, OnConflictAction::DoUpdate { .. }) => {
            PermMask::INSERT | PermMask::UPDATE
        }
        _ => PermMask::INSERT,
    }
}

fn push_perm<'a>(
    out: &mut Vec<(PermMask, Option<&'a str>)>,
    mask: PermMask,
    table: Option<&'a str>,
) {
    if mask == PermMask::NONE {
        return;
    }
    if let Some(existing) = out.iter_mut().find(|(_, t)| match (*t, table) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    }) {
        existing.0 |= mask;
    } else {
        out.push((mask, table));
    }
}

fn collect_expr_perms<'a>(
    expr: &'a Expr,
    cte_names: &[&'a str],
    out: &mut Vec<(PermMask, Option<&'a str>)>,
) {
    match expr {
        Expr::Exists { query, .. } | Expr::ScalarSubquery(query) => {
            collect_query_perms(query, cte_names, out);
        }
        Expr::Binary { left, right, .. } => {
            collect_expr_perms(left, cte_names, out);
            collect_expr_perms(right, cte_names, out);
        }
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            collect_expr_perms(expr, cte_names, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_expr_perms(expr, cte_names, out);
            for item in list {
                collect_expr_perms(item, cte_names, out);
            }
        }
        Expr::Between { expr, lo, hi, .. } => {
            collect_expr_perms(expr, cte_names, out);
            collect_expr_perms(lo, cte_names, out);
            collect_expr_perms(hi, cte_names, out);
        }
        Expr::Like { expr, pattern, .. } => {
            collect_expr_perms(expr, cte_names, out);
            collect_expr_perms(pattern, cte_names, out);
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                collect_expr_perms(o, cte_names, out);
            }
            for (w, t) in when_then {
                collect_expr_perms(w, cte_names, out);
                collect_expr_perms(t, cte_names, out);
            }
            if let Some(e) = else_expr {
                collect_expr_perms(e, cte_names, out);
            }
        }
        Expr::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_perms(a, cte_names, out);
            }
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_expr_perms(a, cte_names, out);
            }
        }
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => {}
    }
}

fn collect_query_perms<'a>(
    q: &'a QueryStmt,
    outer_ctes: &[&'a str],
    out: &mut Vec<(PermMask, Option<&'a str>)>,
) {
    let mut owned_visible: Vec<&'a str>;
    let visible: &[&'a str] = if q.ctes.is_empty() {
        outer_ctes
    } else {
        owned_visible = Vec::with_capacity(outer_ctes.len() + q.ctes.len());
        owned_visible.extend_from_slice(outer_ctes);
        for cte in &q.ctes {
            collect_cte_body_perms(&cte.body, &owned_visible, out);
            owned_visible.push(cte.name.as_str());
        }
        &owned_visible
    };

    if let Some(from) = &q.from
        && !visible.iter().any(|c| c.eq_ignore_ascii_case(&from.name))
    {
        push_perm(out, PermMask::SELECT, Some(from.name.as_str()));
    }
    for j in &q.joins {
        if !visible
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&j.table.name))
        {
            push_perm(out, PermMask::SELECT, Some(j.table.name.as_str()));
        }
    }
    for item in &q.projection {
        if let SelectItem::Expr { expr, .. } = item {
            collect_expr_perms(expr, visible, out);
        }
    }
    if let Some(f) = &q.filter {
        collect_expr_perms(f, visible, out);
    }
}

fn collect_cte_body_perms<'a>(
    body: &'a CteBody,
    visible: &[&'a str],
    out: &mut Vec<(PermMask, Option<&'a str>)>,
) {
    match body {
        CteBody::Query(subq) => collect_query_perms(subq, visible, out),
        CteBody::Insert(ins) => {
            push_perm(out, insert_perm_mask(ins), Some(ins.table.as_str()));
            if let InsertSource::Query(subq) = &ins.source {
                collect_query_perms(subq, visible, out);
            }
        }
        CteBody::Update(upd) => {
            push_perm(out, PermMask::UPDATE, Some(upd.table.as_str()));
            if let Some(from) = &upd.from
                && !visible.iter().any(|c| c.eq_ignore_ascii_case(&from.name))
            {
                push_perm(out, PermMask::SELECT, Some(from.name.as_str()));
            }
            if let Some(f) = &upd.filter {
                collect_expr_perms(f, visible, out);
            }
        }
        CteBody::Delete(del) => {
            push_perm(out, PermMask::DELETE, Some(del.table.as_str()));
            if let Some(f) = &del.filter {
                collect_expr_perms(f, visible, out);
            }
        }
        CteBody::BoxPop { .. } | CteBody::BoxClaim { .. } | CteBody::BoxPushFromCte { .. } => {
            push_perm(out, PermMask::INSERT | PermMask::SELECT, None);
        }
    }
}

pub fn required_permissions(stmt: &Statement) -> Vec<(PermMask, Option<&str>)> {
    let mut out = Vec::new();
    match stmt {
        Statement::Query(q) => collect_query_perms(q, &[], &mut out),
        Statement::WithDml { ctes, target } => {
            let mut visible: Vec<&str> = Vec::with_capacity(ctes.len());
            for cte in ctes {
                collect_cte_body_perms(&cte.body, &visible, &mut out);
                visible.push(cte.name.as_str());
            }
            collect_cte_body_perms(target, &visible, &mut out);
        }
        Statement::Insert(ins) => {
            push_perm(&mut out, insert_perm_mask(ins), Some(ins.table.as_str()));
            if let InsertSource::Query(subq) = &ins.source {
                collect_query_perms(subq, &[], &mut out);
            }
        }
        Statement::Explain {
            analyze,
            perf,
            stmt,
        } => {
            let mut extra = PermMask::EXPLAIN;
            if *analyze {
                extra |= PermMask::ANALYZE;
            }
            if *perf {
                extra |= PermMask::ANALYZE | PermMask::PERF;
            }
            out = required_permissions(stmt);
            if let Some(first) = out.first_mut() {
                first.0 |= extra;
            } else {
                out.push((extra, None));
            }
        }
        _ => {
            let (mask, table) = single_stmt_permission(stmt);
            if mask != PermMask::NONE {
                out.push((mask, table));
            }
        }
    }
    out
}

fn single_stmt_permission(stmt: &Statement) -> (PermMask, Option<&str>) {
    match stmt {
        Statement::Update(s) => (PermMask::UPDATE, Some(s.table.as_str())),
        Statement::Delete(s) => (PermMask::DELETE, Some(s.table.as_str())),
        Statement::CreateTable(s) => (PermMask::CREATE_TABLE, Some(s.name.as_str())),
        Statement::AlterTable(s) => (PermMask::CREATE_TABLE, Some(s.table.as_str())),
        Statement::DropTable(s) => (PermMask::DROP_TABLE, Some(s.name.as_str())),
        Statement::CreateIndex(s) => (PermMask::CREATE_INDEX, Some(s.table.as_str())),
        Statement::DropIndex(_) => (PermMask::DROP_INDEX, None),
        Statement::CreateRollup(s) => (PermMask::CREATE_ROLLUP, Some(s.table.as_str())),
        Statement::CreateSnapshot(s) => (PermMask::CREATE_SNAPSHOT, s.table.as_deref()),
        Statement::Copy(s) => (PermMask::COPY, Some(s.table.as_str())),
        Statement::CreateRole(_) => (PermMask::CREATE_ROLE, None),
        Statement::DropRole(_) => (PermMask::DROP_ROLE, None),
        Statement::CreateUser(_) => (PermMask::CREATE_USER, None),
        Statement::DropUser { .. } => (PermMask::DROP_USER, None),
        Statement::Grant(_) => (PermMask::GRANT_PERM, None),
        Statement::Revoke(_) => (PermMask::REVOKE_PERM, None),
        Statement::ResetPassword { .. } => (PermMask::RESET_PASSWORD, None),
        Statement::CreateNamespace(_)
        | Statement::DropNamespace { .. }
        | Statement::CloneNamespace { .. } => (PermMask::SYSTEM_ADMIN, None),
        Statement::AlterNamespace { action, .. } => match action {
            AlterNamespaceAction::Suspend
            | AlterNamespaceAction::Resume
            | AlterNamespaceAction::SetReplicas(_)
            | AlterNamespaceAction::TransferOwner(_) => (PermMask::SYSTEM_ADMIN, None),
            AlterNamespaceAction::SetQuota { .. } => (PermMask::MANAGE_QUOTA, None),
            AlterNamespaceAction::GrantOwner(_) => (PermMask::GRANT_PERM, None),
            AlterNamespaceAction::RevokeOwner(_) => (PermMask::REVOKE_PERM, None),
            AlterNamespaceAction::ResetOwnerPassword(_) => (PermMask::RESET_PASSWORD, None),
        },
        Statement::SnapshotNamespace { .. }
        | Statement::RollbackSnapshot { .. }
        | Statement::DropSnapshot { .. } => (PermMask::CREATE_TABLE, None),
        Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. } => {
            (PermMask::BACKUP_ADMIN, None)
        }
        Statement::CreateBox(_)
        | Statement::DropBox { .. }
        | Statement::CreateBoxRule(_)
        | Statement::DropBoxRule { .. } => (PermMask::CREATE_TABLE, None),
        Statement::BoxOp(BoxOpStmt::Peek { .. }) => (PermMask::SELECT, None),
        Statement::BoxOp(_) => (PermMask::INSERT, None),
        Statement::Query(_)
        | Statement::WithDml { .. }
        | Statement::Insert(_)
        | Statement::Explain { .. }
        | Statement::ShowNamespaces
        | Statement::ShowTables
        | Statement::ShowBoxes
        | Statement::ShowBoxRules
        | Statement::DescribeTable { .. }
        | Statement::ShowSnapshots { .. }
        | Statement::ShowRoles
        | Statement::ShowUsers
        | Statement::Begin { .. }
        | Statement::Commit
        | Statement::Rollback
        | Statement::Savepoint(_)
        | Statement::RollbackToSavepoint(_)
        | Statement::ReleaseSavepoint(_)
        | Statement::Set { .. }
        | Statement::Show { .. } => (PermMask::NONE, None),
    }
}

pub fn primary_table_id(plan: &PhysicalPlan) -> Option<TableId> {
    match plan {
        PhysicalPlan::PreAggregateShortcut { table_id, .. }
        | PhysicalPlan::PkPointLookup { table_id, .. }
        | PhysicalPlan::PkMultiLookup { table_id, .. }
        | PhysicalPlan::IndexLookup { table_id, .. }
        | PhysicalPlan::ParallelTableScan { table_id, .. }
        | PhysicalPlan::DmlInsert { table_id, .. }
        | PhysicalPlan::DmlUpdate { table_id, .. }
        | PhysicalPlan::DmlDelete { table_id, .. } => Some(*table_id),
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => primary_table_id(input),
        PhysicalPlan::HashJoin { left, .. } | PhysicalPlan::CoLocatedJoin { left, .. } => {
            primary_table_id(left)
        }
        PhysicalPlan::WithCte { main, .. } => primary_table_id(main),
        PhysicalPlan::WriteCtePipeline(pipe) => pipe
            .steps
            .iter()
            .find_map(|s| match &s.kind {
                WriteCteStepKind::InsertValues { table_id, .. }
                | WriteCteStepKind::InsertFromCte { table_id, .. }
                | WriteCteStepKind::InsertSelectConst { table_id, .. }
                | WriteCteStepKind::InsertFromQuery { table_id, .. }
                | WriteCteStepKind::Update { table_id, .. }
                | WriteCteStepKind::Delete { table_id, .. } => Some(*table_id),
                WriteCteStepKind::SelectCte { plan } => primary_table_id(plan),
                WriteCteStepKind::BoxPop { .. }
                | WriteCteStepKind::BoxClaim { .. }
                | WriteCteStepKind::BoxPushFromCte { .. } => None,
            })
            .or_else(|| primary_table_id(&pipe.final_query.plan)),
        PhysicalPlan::Explain { inner, .. } => primary_table_id(inner),
        PhysicalPlan::Values { .. }
        | PhysicalPlan::CteScan { .. }
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => None,
    }
}

pub fn compile_plan(plan: PhysicalPlan, ns_id: u32, schema_epoch: u64, fingerprint: String) -> CompiledPlan {
    let output_cols = plan.output_cols().to_vec();
    let batch_pipeline = compile_batch_pipeline(&plan);
    let jit_filter = crate::jit::compile_plan_filter_jit(&plan);
    let sub_task = build_sql_subtask(&plan, ns_id, schema_epoch);
    let can_stream_chunks = backup::plan_can_stream(&plan);
    CompiledPlan {
        fingerprint,
        schema_epoch,
        plan,
        output_cols,
        batch_pipeline,
        jit_filter,
        sub_task,
        can_stream_chunks,
    }
}

pub fn compile_sql<C: CatalogProvider>(catalog: &C, sql: &str) -> Result<CompiledPlan> {
    let plan = plan_sql(catalog, sql)?;
    let fp = normalize_sql_fingerprint(sql);
    Ok(compile_plan(plan, catalog.namespace_id(), catalog.schema_epoch(), fp))
}
