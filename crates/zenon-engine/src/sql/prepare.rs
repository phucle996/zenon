use zenon_core::{ColType, NamespaceId, Result, TxId};
use zenon_planner::{
    BoundExpr, BoundOnConflict, BoxOpPlan, CatalogProvider, DmlAccessPath, IndexRangePlan,
    OutputCol, PhysicalPlan, PlanCache, Statement, TxControlPlan, WriteCteStepKind, parse_sql,
    plan_sql_cached,
};

use crate::state::snapshot::{NsSnapshotView, ReadSnapshot};
use crate::PreparedPlanInfo;
use crate::session::{strip_trailing_semis, try_probe_query_common};

pub fn prepare_statement_on_snapshot(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    plan_cache: &mut PlanCache,
    sql: &str,
    client_param_oids: &[u32],
) -> Result<PreparedPlanInfo> {
    let view = NsSnapshotView { ns_id, snap };
    prepare_statement_with_catalog(&view, plan_cache, sql, client_param_oids, snap.last_tx_id)
}

pub(crate) fn prepare_statement_with_catalog<C: CatalogProvider>(
    catalog: &C,
    plan_cache: &mut PlanCache,
    sql: &str,
    client_param_oids: &[u32],
    last_tx_id: TxId,
) -> Result<PreparedPlanInfo> {
    let trimmed = strip_trailing_semis(sql);
    if trimmed.is_empty() {
        return Ok(PreparedPlanInfo {
            param_oids: Vec::new(),
            param_types: Vec::new(),
            output_cols: Vec::new(),
        });
    }
    if let Some(res) = try_probe_query_common(trimmed, None, last_tx_id) {
        return Ok(PreparedPlanInfo {
            param_oids: client_param_oids.to_vec(),
            param_types: vec![None; client_param_oids.len()],
            output_cols: res.columns,
        });
    }
    if let Ok(stmt) = parse_sql(trimmed) {
        match stmt {
            Statement::ShowRoles => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    param_types: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "role_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "scope".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "tenant_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "role_name".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "base_mask_hex".into(),
                            col_type: ColType::Text,
                        },
                    ],
                });
            }
            Statement::ShowUsers => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    param_types: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "user_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "tenant_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "role_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "username".into(),
                            col_type: ColType::Text,
                        },
                    ],
                });
            }
            Statement::ShowTables => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    param_types: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "table_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "name".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "columns".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "indexes".into(),
                            col_type: ColType::Int64,
                        },
                    ],
                });
            }
            Statement::DescribeTable { .. } => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    param_types: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "column".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "type".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "nullable".into(),
                            col_type: ColType::Bool,
                        },
                        OutputCol {
                            name: "primary_key".into(),
                            col_type: ColType::Bool,
                        },
                    ],
                });
            }
            Statement::ShowNamespaces => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    param_types: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "ns_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "name".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "state".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "ram_bytes".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "pax_disk_bytes".into(),
                            col_type: ColType::Int64,
                        },
                    ],
                });
            }
            Statement::CreateRole(_)
            | Statement::DropRole(_)
            | Statement::CreateUser(_)
            | Statement::DropUser { .. }
            | Statement::Grant(_)
            | Statement::Revoke(_)
            | Statement::ResetPassword { .. }
            | Statement::CreateNamespace(_)
            | Statement::AlterNamespace { .. }
            | Statement::DropNamespace { .. } => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    param_types: Vec::new(),
                    output_cols: Vec::new(),
                });
            }
            _ => {}
        }
    }
    let compiled = plan_sql_cached(catalog, plan_cache, trimmed)?;
    let (param_oids, param_types) = resolve_param_meta(&compiled.plan, client_param_oids);
    let output_cols = match &compiled.plan {
        PhysicalPlan::TxControl(TxControlPlan::Show { key }) => vec![OutputCol {
            name: key.to_ascii_lowercase(),
            col_type: ColType::Text,
        }],
        _ => compiled.output_cols,
    };
    Ok(PreparedPlanInfo {
        param_oids,
        param_types,
        output_cols,
    })
}

fn resolve_param_meta(
    plan: &PhysicalPlan,
    client_oids: &[u32],
) -> (Vec<u32>, Vec<Option<ColType>>) {
    let mut inferred: Vec<Option<ColType>> = Vec::new();
    collect_plan_params(plan, &mut inferred);
    let count = inferred.len().max(client_oids.len());
    let mut oids = Vec::with_capacity(count);
    let mut types = Vec::with_capacity(count);
    for i in 0..count {
        let client = client_oids.get(i).copied().unwrap_or(0);
        let inf = inferred.get(i).copied().flatten();
        types.push(inf);
        if client != 0 {
            oids.push(client);
        } else if let Some(ty) = inf {
            oids.push(ty.pg_oid());
        } else {
            oids.push(ColType::Text.pg_oid());
        }
    }
    (oids, types)
}

fn collect_expr_params(expr: &BoundExpr, out: &mut Vec<Option<ColType>>) {
    match expr {
        BoundExpr::Param { idx, expected_type } => {
            let pos = idx.0 as usize;
            if pos >= out.len() {
                out.resize(pos + 1, None);
            }
            if out[pos].is_none() {
                out[pos] = *expected_type;
            }
        }
        BoundExpr::Col { .. } | BoundExpr::Literal(_) | BoundExpr::AutoId(_) => {}
        BoundExpr::Binary { left, right, .. } => {
            collect_expr_params(left, out);
            collect_expr_params(right, out);
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => collect_expr_params(expr, out),
        BoundExpr::InList { expr, list, .. } => {
            collect_expr_params(expr, out);
            for item in list {
                collect_expr_params(item, out);
            }
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            collect_expr_params(expr, out);
            collect_expr_params(lo, out);
            collect_expr_params(hi, out);
        }
        BoundExpr::Like { expr, pattern, .. } => {
            collect_expr_params(expr, out);
            collect_expr_params(pattern, out);
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                collect_expr_params(o, out);
            }
            for (w, t) in when_then {
                collect_expr_params(w, out);
                collect_expr_params(t, out);
            }
            if let Some(e) = else_expr {
                collect_expr_params(e, out);
            }
        }
        BoundExpr::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_params(a, out);
            }
        }
        BoundExpr::ScalarFunc { args, .. } => {
            for a in args {
                collect_expr_params(a, out);
            }
        }
        BoundExpr::CteExists { filter, .. } | BoundExpr::CteScalarCount { filter, .. } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
        }
        BoundExpr::CteScalarSubquery { filter, proj, .. } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            collect_expr_params(proj, out);
        }
    }
}

fn collect_index_range_params(range: Option<&IndexRangePlan>, out: &mut Vec<Option<ColType>>) {
    let Some(r) = range else {
        return;
    };
    if let Some(lo) = &r.lower {
        collect_expr_params(&lo.expr, out);
    }
    if let Some(hi) = &r.upper {
        collect_expr_params(&hi.expr, out);
    }
    for e in &r.in_list {
        collect_expr_params(e, out);
    }
}

fn collect_on_conflict_params(
    on_conflict: Option<&BoundOnConflict>,
    out: &mut Vec<Option<ColType>>,
) {
    if let Some(BoundOnConflict::DoUpdate {
        assignments,
        filter,
        ..
    }) = on_conflict
    {
        for (_, e) in assignments {
            collect_expr_params(e, out);
        }
        if let Some(f) = filter {
            collect_expr_params(f, out);
        }
    }
}

fn collect_dml_access_params(access: &DmlAccessPath, out: &mut Vec<Option<ColType>>) {
    match access {
        DmlAccessPath::FullScan => {}
        DmlAccessPath::PkPoint(pks) => {
            for e in pks {
                collect_expr_params(e, out);
            }
        }
        DmlAccessPath::PkMulti(multi) => {
            for e in &multi.prefix_exprs {
                collect_expr_params(e, out);
            }
            for e in &multi.in_exprs {
                collect_expr_params(e, out);
            }
        }
        DmlAccessPath::Index(idx) => {
            if let Some(bp) = &idx.bucket_prune {
                for e in bp {
                    collect_expr_params(e, out);
                }
            }
            for e in &idx.key_exprs {
                collect_expr_params(e, out);
            }
            collect_index_range_params(idx.range.as_ref(), out);
            if let Some(rf) = &idx.residual_filter {
                collect_expr_params(rf, out);
            }
        }
    }
}

fn collect_plan_params(plan: &PhysicalPlan, out: &mut Vec<Option<ColType>>) {
    match plan {
        PhysicalPlan::Values { rows, .. } => {
            for row in rows {
                for e in row {
                    collect_expr_params(e, out);
                }
            }
        }
        PhysicalPlan::PreAggregateShortcut { .. }
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => {}
        PhysicalPlan::PkPointLookup {
            key_exprs,
            residual_filter,
            projection,
            ..
        } => {
            for e in key_exprs {
                collect_expr_params(e, out);
            }
            if let Some(f) = residual_filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::PkMultiLookup {
            prefix_exprs,
            in_exprs,
            residual_filter,
            projection,
            ..
        } => {
            for e in prefix_exprs {
                collect_expr_params(e, out);
            }
            for e in in_exprs {
                collect_expr_params(e, out);
            }
            if let Some(f) = residual_filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::IndexLookup {
            bucket_prune,
            key_exprs,
            range,
            residual_filter,
            projection,
            ..
        } => {
            if let Some(bp) = bucket_prune {
                for e in bp {
                    collect_expr_params(e, out);
                }
            }
            for e in key_exprs {
                collect_expr_params(e, out);
            }
            collect_index_range_params(range.as_ref(), out);
            if let Some(f) = residual_filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::ParallelTableScan {
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            ..
        } => {
            if let Some(bp) = bucket_prune {
                for e in bp {
                    collect_expr_params(e, out);
                }
            }
            for zp in zone_predicates {
                collect_expr_params(&zp.val, out);
                if let Some(h) = &zp.hi_val {
                    collect_expr_params(h, out);
                }
            }
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                collect_plan_params(&cte.plan, out);
            }
            collect_plan_params(main, out);
        }
        PhysicalPlan::CteScan {
            filter, projection, ..
        } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            left_keys,
            right_keys,
            on_filter,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            left_keys,
            right_keys,
            on_filter,
            ..
        } => {
            collect_plan_params(left, out);
            collect_plan_params(right, out);
            for e in left_keys {
                collect_expr_params(e, out);
            }
            for e in right_keys {
                collect_expr_params(e, out);
            }
            if let Some(f) = on_filter {
                collect_expr_params(f, out);
            }
        }
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            post_proj,
            ..
        } => {
            collect_plan_params(input, out);
            for e in group_exprs {
                collect_expr_params(e, out);
            }
            for a in aggs {
                if let Some(arg) = &a.arg {
                    collect_expr_params(arg, out);
                }
            }
            if let Some(h) = having {
                collect_expr_params(h, out);
            }
            for e in post_proj {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::Filter { input, predicate } => {
            collect_plan_params(input, out);
            collect_expr_params(predicate, out);
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            collect_plan_params(input, out);
            for e in exprs {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::Distinct { input }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => {
            collect_plan_params(input, out);
        }
        PhysicalPlan::Sort { input, keys } => {
            collect_plan_params(input, out);
            for k in keys {
                collect_expr_params(&k.expr, out);
            }
        }
        PhysicalPlan::DmlInsert {
            rows,
            on_conflict,
            returning,
            ..
        } => {
            for r in rows {
                for e in r {
                    collect_expr_params(e, out);
                }
            }
            collect_on_conflict_params(on_conflict.as_ref(), out);
            for e in returning {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::DmlUpdate {
            assignments,
            filter,
            access,
            returning,
            ..
        } => {
            for (_, e) in assignments {
                collect_expr_params(e, out);
            }
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            collect_dml_access_params(access, out);
            for e in returning {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::DmlDelete {
            filter,
            access,
            returning,
            ..
        } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            collect_dml_access_params(access, out);
            for e in returning {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            for step in &pipe.steps {
                match &step.kind {
                    WriteCteStepKind::InsertValues {
                        rows,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        for r in rows {
                            for e in r {
                                collect_expr_params(e, out);
                            }
                        }
                        collect_on_conflict_params(on_conflict.as_ref(), out);
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::InsertFromCte {
                        select_exprs,
                        filter,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        for e in select_exprs {
                            collect_expr_params(e, out);
                        }
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        collect_on_conflict_params(on_conflict.as_ref(), out);
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::InsertSelectConst {
                        row_exprs,
                        filter,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        for e in row_exprs {
                            collect_expr_params(e, out);
                        }
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        collect_on_conflict_params(on_conflict.as_ref(), out);
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::InsertFromQuery {
                        input,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        collect_plan_params(input, out);
                        collect_on_conflict_params(on_conflict.as_ref(), out);
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::Update {
                        assignments,
                        filter,
                        access,
                        returning,
                        ..
                    } => {
                        for (_, e) in assignments {
                            collect_expr_params(e, out);
                        }
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        collect_dml_access_params(access, out);
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::Delete {
                        filter,
                        access,
                        returning,
                        ..
                    } => {
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        collect_dml_access_params(access, out);
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::SelectCte { plan } => {
                        collect_plan_params(plan, out);
                    }
                    WriteCteStepKind::BoxPop { .. } | WriteCteStepKind::BoxClaim { .. } => {}
                    WriteCteStepKind::BoxPushFromCte {
                        key_expr,
                        payload_expr,
                        ..
                    } => {
                        collect_expr_params(key_expr, out);
                        collect_expr_params(payload_expr, out);
                    }
                }
            }
            collect_plan_params(&pipe.final_query.plan, out);
        }
        PhysicalPlan::BoxOp(op) => {
            if let BoxOpPlan::Push {
                key_expr,
                payload_expr,
                ..
            } = op
            {
                collect_expr_params(key_expr, out);
                collect_expr_params(payload_expr, out);
            }
        }
        PhysicalPlan::Explain { inner, .. } => {
            collect_plan_params(inner, out);
        }
    }
}
