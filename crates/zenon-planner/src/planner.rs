use zenon_core::{ColType, IndexKind, Result, TableSchema, Value, ZenonError};
use zenon_identity::PermMask;

use crate::ast::*;
use crate::ir::*;
use crate::parser::parse_sql;

fn query_primary_table(q: &QueryStmt) -> Option<&str> {
    if let Some(from) = &q.from {
        if let Some(cte) = q
            .ctes
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&from.name))
        {
            if let Some(inner) = query_primary_table(&cte.query) {
                return Some(inner);
            }
        } else {
            return Some(from.name.as_str());
        }
    }
    for cte in &q.ctes {
        if let Some(inner) = query_primary_table(&cte.query) {
            return Some(inner);
        }
    }
    None
}

pub fn required_permission(stmt: &Statement) -> (PermMask, Option<&str>) {
    match stmt {
        Statement::Query(q) => match query_primary_table(q) {
            Some(table) => (PermMask::SELECT, Some(table)),
            None => (PermMask::NONE, None),
        },
        Statement::Insert(s) => {
            let mask = match &s.on_conflict {
                Some(c) if matches!(c.action, OnConflictAction::DoUpdate { .. }) => {
                    PermMask::INSERT | PermMask::UPDATE
                }
                _ => PermMask::INSERT,
            };
            (mask, Some(s.table.as_str()))
        }
        Statement::Update(s) => (PermMask::UPDATE, Some(s.table.as_str())),
        Statement::Delete(s) => (PermMask::DELETE, Some(s.table.as_str())),
        Statement::CreateTable(s) => (PermMask::CREATE_TABLE, Some(s.name.as_str())),
        Statement::DropTable(s) => (PermMask::DROP_TABLE, Some(s.name.as_str())),
        Statement::CreateIndex(s) => (PermMask::CREATE_INDEX, Some(s.table.as_str())),
        Statement::DropIndex(_) => (PermMask::DROP_INDEX, None),
        Statement::CreateRollup(s) => (PermMask::CREATE_ROLLUP, Some(s.table.as_str())),
        Statement::CreateSnapshot(s) => (PermMask::CREATE_SNAPSHOT, s.table.as_deref()),
        Statement::Copy(s) => (PermMask::COPY, Some(s.table.as_str())),
        Statement::Explain { stmt, .. } => {
            let (mask, table) = required_permission(stmt);
            (mask | PermMask::EXPLAIN, table)
        }
        Statement::CreateRole(_) => (PermMask::CREATE_ROLE, None),
        Statement::DropRole(_) => (PermMask::DROP_ROLE, None),
        Statement::CreateUser(_) => (PermMask::CREATE_USER, None),
        Statement::DropUser { .. } => (PermMask::DROP_USER, None),
        Statement::Grant(_) => (PermMask::GRANT_PERM, None),
        Statement::Revoke(_) => (PermMask::REVOKE_PERM, None),
        Statement::ResetPassword { .. } => (PermMask::RESET_PASSWORD, None),
        Statement::CreateNamespace(_) | Statement::DropNamespace { .. } => {
            (PermMask::SYSTEM_ADMIN, None)
        }
        Statement::BindUserNamespace { .. } | Statement::UnbindUserNamespace { .. } => {
            (PermMask::USER_ADMIN, None)
        }
        Statement::SnapshotNamespace { .. }
        | Statement::RollbackSnapshot { .. }
        | Statement::CloneNamespace { .. }
        | Statement::DropSnapshot { .. } => (PermMask::CREATE_TABLE, None),
        Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. } => {
            (PermMask::BACKUP_ADMIN, None)
        }
        Statement::ShowNamespaces
        | Statement::ShowSnapshots { .. }
        | Statement::UseNamespace { .. }
        | Statement::ShowRoles
        | Statement::ShowUsers
        | Statement::Begin { .. }
        | Statement::Commit
        | Statement::Rollback
        | Statement::Set { .. }
        | Statement::Show { .. } => (PermMask::NONE, None),
    }
}

pub trait CatalogProvider {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema>;
    fn table_by_id(&self, id: zenon_core::TableId) -> Option<&TableSchema>;
    fn schema_epoch(&self) -> u64 {
        0
    }
    fn namespace_id(&self) -> u32 {
        1
    }
}

pub fn plan_sql<C: CatalogProvider>(catalog: &C, sql: &str) -> Result<PhysicalPlan> {
    let stmt = parse_sql(sql)?;
    plan_statement(catalog, &stmt)
}

pub fn plan_sql_cached<C: CatalogProvider>(
    catalog: &C,
    cache: &mut PlanCache,
    sql: &str,
) -> Result<CompiledPlan> {
    let epoch = catalog.schema_epoch();
    let ns_id = catalog.namespace_id();
    let base_key = canonical_cache_key(sql);
    let cache_key = if ns_id == 1 {
        base_key
    } else {
        format!("ns{ns_id}:{base_key}")
    };
    if let Some(hit) = cache.get(&cache_key, epoch) {
        return Ok(hit.clone());
    }
    let stmt = parse_sql(sql)?;
    let plan = plan_statement(catalog, &stmt)?;
    let output_cols = plan.output_cols().to_vec();
    let compiled = CompiledPlan {
        fingerprint: normalize_sql_fingerprint(sql),
        plan,
        output_cols,
    };
    if !matches!(
        compiled.plan,
        PhysicalPlan::Ddl(_) | PhysicalPlan::TxControl(_)
    ) {
        cache.insert(cache_key, compiled.clone(), epoch);
    }
    Ok(compiled)
}

pub fn plan_statement<C: CatalogProvider>(catalog: &C, stmt: &Statement) -> Result<PhysicalPlan> {
    match stmt {
        Statement::Query(q) => plan_query(catalog, q, &[]),
        Statement::CreateTable(s) => Ok(PhysicalPlan::Ddl(DdlPlan::CreateTable(s.clone()))),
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
        Statement::Set { key, value } => Ok(PhysicalPlan::TxControl(TxControlPlan::Set {
            key: key.clone(),
            value: value.clone(),
        })),
        Statement::Show { key } => Ok(PhysicalPlan::TxControl(TxControlPlan::Show {
            key: key.clone(),
        })),
        Statement::Copy(c) => Ok(PhysicalPlan::TxControl(TxControlPlan::Copy(c.clone()))),
        Statement::Insert(ins) => plan_insert(catalog, ins),
        Statement::Update(upd) => plan_update(catalog, upd),
        Statement::Delete(del) => plan_delete(catalog, del),
        Statement::Explain { analyze, stmt } => {
            let inner = plan_statement(catalog, stmt)?;
            Ok(PhysicalPlan::Explain {
                analyze: *analyze,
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
        | Statement::DropNamespace { .. }
        | Statement::ShowNamespaces
        | Statement::UseNamespace { .. }
        | Statement::BindUserNamespace { .. }
        | Statement::UnbindUserNamespace { .. }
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
    }
}

#[derive(Debug, Clone)]
struct ScopeCol {
    qualifier: String,
    name: String,
    idx: u16,
    col_type: ColType,
}

#[derive(Debug, Clone, Default)]
struct Scope {
    cols: Vec<ScopeCol>,
}

impl Scope {
    fn from_table(schema: &TableSchema, alias: Option<&str>) -> Self {
        let qualifier = alias.unwrap_or(&schema.name).to_string();
        let cols = schema
            .cols
            .iter()
            .enumerate()
            .map(|(i, c)| ScopeCol {
                qualifier: qualifier.clone(),
                name: c.name.clone(),
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        Self { cols }
    }

    fn from_outputs(outputs: &[OutputCol], qualifier: &str) -> Self {
        let cols = outputs
            .iter()
            .enumerate()
            .map(|(i, c)| ScopeCol {
                qualifier: qualifier.to_string(),
                name: c.name.clone(),
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        Self { cols }
    }

    fn extend(&mut self, other: &Scope) {
        let base = self.cols.len() as u16;
        for c in &other.cols {
            self.cols.push(ScopeCol {
                qualifier: c.qualifier.clone(),
                name: c.name.clone(),
                idx: base + c.idx,
                col_type: c.col_type,
            });
        }
    }

    fn resolve(&self, table: Option<&str>, name: &str) -> Result<(u16, ColType)> {
        if let Some(t) = table {
            for c in &self.cols {
                if c.qualifier.eq_ignore_ascii_case(t) && c.name.eq_ignore_ascii_case(name) {
                    return Ok((c.idx, c.col_type));
                }
            }
            return Err(ZenonError::InvalidSql(format!(
                "unknown column '{t}.{name}'"
            )));
        }
        let mut found: Option<(u16, ColType)> = None;
        for c in &self.cols {
            if c.name.eq_ignore_ascii_case(name) {
                if found.is_some() {
                    return Err(ZenonError::InvalidSql(format!(
                        "ambiguous column reference '{name}'"
                    )));
                }
                found = Some((c.idx, c.col_type));
            }
        }
        found.ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{name}'")))
    }

    fn identity_projection(&self) -> (Vec<BoundExpr>, Vec<OutputCol>) {
        let exprs = self
            .cols
            .iter()
            .map(|c| BoundExpr::Col {
                idx: c.idx,
                col_type: c.col_type,
            })
            .collect();
        let out = self
            .cols
            .iter()
            .map(|c| OutputCol {
                name: c.name.clone(),
                col_type: c.col_type,
            })
            .collect();
        (exprs, out)
    }
}

fn bind_expr(expr: &Expr, scope: &Scope) -> Result<BoundExpr> {
    match expr {
        Expr::Literal(lit) => Ok(BoundExpr::Literal(match lit {
            LiteralAst::Null => Value::Null,
            LiteralAst::Bool(b) => Value::Bool(*b),
            LiteralAst::Int(v) => Value::Int64(*v),
            LiteralAst::Float(v) => Value::Float64(*v),
            LiteralAst::String(s) => Value::Text(s.clone()),
        })),
        Expr::Param(idx) => Ok(BoundExpr::Param {
            idx: ParamIdx(idx.saturating_sub(1)),
            expected_type: None,
        }),
        Expr::Column { table, name } => {
            let (idx, col_type) = scope.resolve(table.as_deref(), name)?;
            Ok(BoundExpr::Col { idx, col_type })
        }
        Expr::Binary { op, left, right } => {
            let mut l = bind_expr(left, scope)?;
            let mut r = bind_expr(right, scope)?;
            if let (BoundExpr::Col { col_type, .. }, BoundExpr::Param { expected_type, .. }) =
                (&l, &mut r)
            {
                *expected_type = Some(*col_type);
            } else if let (
                BoundExpr::Param { expected_type, .. },
                BoundExpr::Col { col_type, .. },
            ) = (&mut l, &r)
            {
                *expected_type = Some(*col_type);
            }
            Ok(BoundExpr::Binary {
                op: *op,
                left: Box::new(l),
                right: Box::new(r),
            })
        }
        Expr::Unary { op, expr } => Ok(BoundExpr::Unary {
            op: *op,
            expr: Box::new(bind_expr(expr, scope)?),
        }),
        Expr::IsNull { expr, negated } => Ok(BoundExpr::IsNull {
            expr: Box::new(bind_expr(expr, scope)?),
            negated: *negated,
        }),
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let bound = bind_expr(expr, scope)?;
            let mut items = Vec::with_capacity(list.len());
            for item in list {
                items.push(bind_expr(item, scope)?);
            }
            Ok(BoundExpr::InList {
                expr: Box::new(bound),
                list: items,
                negated: *negated,
            })
        }
        Expr::Between {
            expr,
            lo,
            hi,
            negated,
        } => Ok(BoundExpr::Between {
            expr: Box::new(bind_expr(expr, scope)?),
            lo: Box::new(bind_expr(lo, scope)?),
            hi: Box::new(bind_expr(hi, scope)?),
            negated: *negated,
        }),
        Expr::Like {
            expr,
            pattern,
            negated,
        } => Ok(BoundExpr::Like {
            expr: Box::new(bind_expr(expr, scope)?),
            pattern: Box::new(bind_expr(pattern, scope)?),
            negated: *negated,
        }),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            let op = match operand {
                Some(e) => Some(Box::new(bind_expr(e, scope)?)),
                None => None,
            };
            let mut branches = Vec::with_capacity(when_then.len());
            for (w, t) in when_then {
                branches.push((bind_expr(w, scope)?, bind_expr(t, scope)?));
            }
            let el = match else_expr {
                Some(e) => Some(Box::new(bind_expr(e, scope)?)),
                None => None,
            };
            Ok(BoundExpr::Case {
                operand: op,
                when_then: branches,
                else_expr: el,
            })
        }
        Expr::Cast { expr, target } => Ok(BoundExpr::Cast {
            expr: Box::new(bind_expr(expr, scope)?),
            target: *target,
        }),
        Expr::Aggregate {
            func,
            arg,
            distinct,
        } => {
            let b_arg = match arg {
                Some(a) => Some(Box::new(bind_expr(a, scope)?)),
                None => None,
            };
            Ok(BoundExpr::Aggregate {
                func: *func,
                arg: b_arg,
                distinct: *distinct,
            })
        }
        Expr::Function { name, args } => {
            let kind = match name.as_str() {
                "coalesce" => ScalarFuncKind::Coalesce,
                "abs" => ScalarFuncKind::Abs,
                "lower" => ScalarFuncKind::Lower,
                "upper" => ScalarFuncKind::Upper,
                "length" | "char_length" => ScalarFuncKind::Length,
                _ => {
                    return Err(ZenonError::InvalidSql(format!(
                        "unsupported function '{name}'"
                    )));
                }
            };
            let mut b_args = Vec::with_capacity(args.len());
            for a in args {
                b_args.push(bind_expr(a, scope)?);
            }
            Ok(BoundExpr::ScalarFunc { kind, args: b_args })
        }
    }
}

fn contains_col(expr: &BoundExpr) -> bool {
    match expr {
        BoundExpr::Col { .. } => true,
        BoundExpr::Literal(_) | BoundExpr::Param { .. } => false,
        BoundExpr::Binary { left, right, .. } => contains_col(left) || contains_col(right),
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => contains_col(expr),
        BoundExpr::InList { expr, list, .. } => contains_col(expr) || list.iter().any(contains_col),
        BoundExpr::Between { expr, lo, hi, .. } => {
            contains_col(expr) || contains_col(lo) || contains_col(hi)
        }
        BoundExpr::Like { expr, pattern, .. } => contains_col(expr) || contains_col(pattern),
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_ref().is_some_and(|e| contains_col(e))
                || when_then
                    .iter()
                    .any(|(w, t)| contains_col(w) || contains_col(t))
                || else_expr.as_ref().is_some_and(|e| contains_col(e))
        }
        BoundExpr::Aggregate { arg, .. } => arg.as_ref().is_some_and(|a| contains_col(a)),
        BoundExpr::ScalarFunc { args, .. } => args.iter().any(contains_col),
    }
}

fn contains_agg_ast(expr: &Expr) -> bool {
    match expr {
        Expr::Aggregate { .. } => true,
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => false,
        Expr::Binary { left, right, .. } => contains_agg_ast(left) || contains_agg_ast(right),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            contains_agg_ast(expr)
        }
        Expr::InList { expr, list, .. } => {
            contains_agg_ast(expr) || list.iter().any(contains_agg_ast)
        }
        Expr::Between { expr, lo, hi, .. } => {
            contains_agg_ast(expr) || contains_agg_ast(lo) || contains_agg_ast(hi)
        }
        Expr::Like { expr, pattern, .. } => contains_agg_ast(expr) || contains_agg_ast(pattern),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_ref().is_some_and(|e| contains_agg_ast(e))
                || when_then
                    .iter()
                    .any(|(w, t)| contains_agg_ast(w) || contains_agg_ast(t))
                || else_expr.as_ref().is_some_and(|e| contains_agg_ast(e))
        }
        Expr::Function { args, .. } => args.iter().any(contains_agg_ast),
    }
}

fn split_conjuncts(expr: BoundExpr, out: &mut Vec<BoundExpr>) {
    if let BoundExpr::Binary {
        op: BinOpAst::And,
        left,
        right,
    } = expr
    {
        split_conjuncts(*left, out);
        split_conjuncts(*right, out);
    } else {
        out.push(expr);
    }
}

fn combine_conjuncts(mut exprs: Vec<BoundExpr>) -> Option<BoundExpr> {
    if exprs.is_empty() {
        return None;
    }
    let mut acc = exprs.remove(0);
    for e in exprs {
        acc = BoundExpr::Binary {
            op: BinOpAst::And,
            left: Box::new(acc),
            right: Box::new(e),
        };
    }
    Some(acc)
}

fn extract_col_eq_const(expr: &BoundExpr) -> Option<(u16, BoundExpr)> {
    let BoundExpr::Binary {
        op: BinOpAst::Eq,
        left,
        right,
    } = expr
    else {
        return None;
    };
    if let BoundExpr::Col { idx, .. } = left.as_ref()
        && !contains_col(right)
    {
        return Some((*idx, (**right).clone()));
    }
    if let BoundExpr::Col { idx, .. } = right.as_ref()
        && !contains_col(left)
    {
        return Some((*idx, (**left).clone()));
    }
    None
}

fn extract_zone_predicate(expr: &BoundExpr) -> Option<ZonePredicate> {
    match expr {
        BoundExpr::Binary { op, left, right } => {
            let (col_idx, col_type, zop, val) = match (left.as_ref(), right.as_ref()) {
                (BoundExpr::Col { idx, col_type }, rhs) if !contains_col(rhs) => {
                    let zop = match op {
                        BinOpAst::Eq => ZoneOp::Eq,
                        BinOpAst::Gt => ZoneOp::Gt,
                        BinOpAst::Ge => ZoneOp::Ge,
                        BinOpAst::Lt => ZoneOp::Lt,
                        BinOpAst::Le => ZoneOp::Le,
                        _ => return None,
                    };
                    (*idx, *col_type, zop, rhs.clone())
                }
                (lhs, BoundExpr::Col { idx, col_type }) if !contains_col(lhs) => {
                    let zop = match op {
                        BinOpAst::Eq => ZoneOp::Eq,
                        BinOpAst::Gt => ZoneOp::Lt,
                        BinOpAst::Ge => ZoneOp::Le,
                        BinOpAst::Lt => ZoneOp::Gt,
                        BinOpAst::Le => ZoneOp::Ge,
                        _ => return None,
                    };
                    (*idx, *col_type, zop, lhs.clone())
                }
                _ => return None,
            };
            if !matches!(
                col_type,
                ColType::Int32 | ColType::Int64 | ColType::Float64 | ColType::Timestamp
            ) {
                return None;
            }
            Some(ZonePredicate {
                col_idx,
                op: zop,
                val,
                hi_val: None,
            })
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated: false,
        } => {
            let BoundExpr::Col { idx, col_type } = expr.as_ref() else {
                return None;
            };
            if !matches!(
                col_type,
                ColType::Int32 | ColType::Int64 | ColType::Float64 | ColType::Timestamp
            ) {
                return None;
            }
            if contains_col(lo) || contains_col(hi) {
                return None;
            }
            Some(ZonePredicate {
                col_idx: *idx,
                op: ZoneOp::Between,
                val: (**lo).clone(),
                hi_val: Some((**hi).clone()),
            })
        }
        _ => None,
    }
}

fn match_key_columns(
    cols: &[u16],
    conjuncts: &[BoundExpr],
) -> Option<(Vec<BoundExpr>, Vec<usize>)> {
    if cols.is_empty() {
        return None;
    }
    let mut exprs = Vec::with_capacity(cols.len());
    let mut used = Vec::with_capacity(cols.len());
    for &target_col in cols {
        let mut matched = None;
        for (ci, c) in conjuncts.iter().enumerate() {
            if let Some((col_idx, rhs)) = extract_col_eq_const(c)
                && col_idx == target_col
            {
                matched = Some((rhs, ci));
                break;
            }
        }
        let (rhs, ci) = matched?;
        exprs.push(rhs);
        used.push(ci);
    }
    Some((exprs, used))
}

fn plan_base_table_access(
    schema: &TableSchema,
    filter: Option<BoundExpr>,
    projection: Vec<BoundExpr>,
    output_cols: Vec<OutputCol>,
) -> PhysicalPlan {
    let mut conjuncts = Vec::new();
    if let Some(f) = filter {
        split_conjuncts(f, &mut conjuncts);
    }

    if let Some((key_exprs, used)) = match_key_columns(&schema.layout.pk_cols, &conjuncts) {
        let residual: Vec<BoundExpr> = conjuncts
            .iter()
            .enumerate()
            .filter(|(i, _)| !used.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        return PhysicalPlan::PkPointLookup {
            table_id: schema.id,
            key_exprs,
            residual_filter: combine_conjuncts(residual),
            projection,
            output_cols,
        };
    }

    let bucket_prune = if !schema.pure_range {
        match_key_columns(&schema.layout.partition_cols, &conjuncts).map(|(k, _)| k)
    } else {
        None
    };

    let mut best_idx: Option<(usize, Vec<BoundExpr>, Vec<usize>, u8)> = None;
    for (i, idx_def) in schema.indexes.iter().enumerate() {
        if let Some((key_exprs, used)) = match_key_columns(&idx_def.cols, &conjuncts) {
            let score = match (idx_def.kind, bucket_prune.is_some(), idx_def.unique) {
                (IndexKind::Local, true, true) => 4,
                (IndexKind::Local, true, false) => 3,
                (_, _, true) => 2,
                _ => 1,
            };
            if best_idx.as_ref().is_none_or(|b| score > b.3) {
                best_idx = Some((i, key_exprs, used, score));
            }
        }
    }

    if let Some((idx_pos, key_exprs, used, _)) = best_idx {
        let idx_def = &schema.indexes[idx_pos];
        let residual: Vec<BoundExpr> = conjuncts
            .iter()
            .enumerate()
            .filter(|(i, _)| !used.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        return PhysicalPlan::IndexLookup {
            table_id: schema.id,
            index_id: idx_def.id,
            is_local: idx_def.kind == IndexKind::Local,
            bucket_prune,
            key_exprs,
            residual_filter: combine_conjuncts(residual),
            projection,
            output_cols,
        };
    }

    let zone_predicates: Vec<ZonePredicate> = conjuncts
        .iter()
        .filter_map(extract_zone_predicate)
        .collect();
    PhysicalPlan::ParallelTableScan {
        table_id: schema.id,
        bucket_prune,
        zone_predicates,
        filter: combine_conjuncts(conjuncts),
        projection,
        output_cols,
    }
}

fn try_pre_aggregate_shortcut(
    schema: &TableSchema,
    scope: &Scope,
    q: &QueryStmt,
) -> Result<Option<PhysicalPlan>> {
    if q.filter.is_some()
        || !q.joins.is_empty()
        || !q.group_by.is_empty()
        || q.having.is_some()
        || q.distinct
    {
        return Ok(None);
    }
    let mut specs = Vec::with_capacity(q.projection.len());
    let mut output_cols = Vec::with_capacity(q.projection.len());

    for (i, item) in q.projection.iter().enumerate() {
        let SelectItem::Expr { expr, alias } = item else {
            return Ok(None);
        };
        let Expr::Aggregate {
            func,
            arg,
            distinct: false,
        } = expr
        else {
            return Ok(None);
        };
        let (col_idx, col_type) = match arg {
            None => {
                if *func != AggFuncAst::Count {
                    return Ok(None);
                }
                (None, ColType::Int64)
            }
            Some(inner) => {
                let Expr::Column { table, name } = inner.as_ref() else {
                    return Ok(None);
                };
                let (idx, ty) = scope.resolve(table.as_deref(), name)?;
                if *func != AggFuncAst::Count
                    && !matches!(
                        ty,
                        ColType::Int32 | ColType::Int64 | ColType::Float64 | ColType::Timestamp
                    )
                {
                    return Ok(None);
                }
                (Some(idx), ty)
            }
        };
        let out_type = match func {
            AggFuncAst::Count => ColType::Int64,
            AggFuncAst::Avg => ColType::Float64,
            AggFuncAst::Sum => {
                if col_type == ColType::Float64 {
                    ColType::Float64
                } else {
                    ColType::Int64
                }
            }
            AggFuncAst::Min | AggFuncAst::Max => col_type,
        };
        let name = alias
            .clone()
            .unwrap_or_else(|| format!("{}_{}", format!("{func:?}").to_ascii_lowercase(), i));
        specs.push(PreAggSpec {
            func: *func,
            col_idx,
            col_type,
        });
        output_cols.push(OutputCol {
            name,
            col_type: out_type,
        });
    }

    if specs.is_empty() {
        return Ok(None);
    }

    Ok(Some(PhysicalPlan::PreAggregateShortcut {
        table_id: schema.id,
        aggs: specs,
        output_cols,
    }))
}

fn expand_select_items(items: &[SelectItem], scope: &Scope) -> Result<Vec<(Expr, Option<String>)>> {
    let mut expanded = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                for c in &scope.cols {
                    expanded.push((
                        Expr::Column {
                            table: Some(c.qualifier.clone()),
                            name: c.name.clone(),
                        },
                        Some(c.name.clone()),
                    ));
                }
            }
            SelectItem::QualifiedWildcard(q) => {
                let mut matched = false;
                for c in &scope.cols {
                    if c.qualifier.eq_ignore_ascii_case(q) {
                        matched = true;
                        expanded.push((
                            Expr::Column {
                                table: Some(c.qualifier.clone()),
                                name: c.name.clone(),
                            },
                            Some(c.name.clone()),
                        ));
                    }
                }
                if !matched {
                    return Err(ZenonError::InvalidSql(format!(
                        "unknown table qualifier '{q}'"
                    )));
                }
            }
            SelectItem::Expr { expr, alias } => {
                expanded.push((expr.clone(), alias.clone()));
            }
        }
    }
    Ok(expanded)
}

fn default_col_name(expr: &Expr, idx: usize) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Aggregate { func, .. } => format!("{func:?}").to_ascii_lowercase(),
        _ => format!("col_{idx}"),
    }
}

fn col_indices_used(expr: &BoundExpr, out: &mut Vec<u16>) {
    match expr {
        BoundExpr::Col { idx, .. } => out.push(*idx),
        BoundExpr::Literal(_) | BoundExpr::Param { .. } => {}
        BoundExpr::Binary { left, right, .. } => {
            col_indices_used(left, out);
            col_indices_used(right, out);
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => col_indices_used(expr, out),
        BoundExpr::InList { expr, list, .. } => {
            col_indices_used(expr, out);
            for e in list {
                col_indices_used(e, out);
            }
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            col_indices_used(expr, out);
            col_indices_used(lo, out);
            col_indices_used(hi, out);
        }
        BoundExpr::Like { expr, pattern, .. } => {
            col_indices_used(expr, out);
            col_indices_used(pattern, out);
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                col_indices_used(o, out);
            }
            for (w, t) in when_then {
                col_indices_used(w, out);
                col_indices_used(t, out);
            }
            if let Some(e) = else_expr {
                col_indices_used(e, out);
            }
        }
        BoundExpr::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                col_indices_used(a, out);
            }
        }
        BoundExpr::ScalarFunc { args, .. } => {
            for a in args {
                col_indices_used(a, out);
            }
        }
    }
}

fn shift_cols(expr: &BoundExpr, delta: u16) -> BoundExpr {
    match expr {
        BoundExpr::Col { idx, col_type } => BoundExpr::Col {
            idx: idx - delta,
            col_type: *col_type,
        },
        BoundExpr::Literal(v) => BoundExpr::Literal(v.clone()),
        BoundExpr::Param { idx, expected_type } => BoundExpr::Param {
            idx: *idx,
            expected_type: *expected_type,
        },
        BoundExpr::Binary { op, left, right } => BoundExpr::Binary {
            op: *op,
            left: Box::new(shift_cols(left, delta)),
            right: Box::new(shift_cols(right, delta)),
        },
        BoundExpr::Unary { op, expr } => BoundExpr::Unary {
            op: *op,
            expr: Box::new(shift_cols(expr, delta)),
        },
        BoundExpr::IsNull { expr, negated } => BoundExpr::IsNull {
            expr: Box::new(shift_cols(expr, delta)),
            negated: *negated,
        },
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => BoundExpr::InList {
            expr: Box::new(shift_cols(expr, delta)),
            list: list.iter().map(|e| shift_cols(e, delta)).collect(),
            negated: *negated,
        },
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => BoundExpr::Between {
            expr: Box::new(shift_cols(expr, delta)),
            lo: Box::new(shift_cols(lo, delta)),
            hi: Box::new(shift_cols(hi, delta)),
            negated: *negated,
        },
        BoundExpr::Like {
            expr,
            pattern,
            negated,
        } => BoundExpr::Like {
            expr: Box::new(shift_cols(expr, delta)),
            pattern: Box::new(shift_cols(pattern, delta)),
            negated: *negated,
        },
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => BoundExpr::Case {
            operand: operand.as_ref().map(|e| Box::new(shift_cols(e, delta))),
            when_then: when_then
                .iter()
                .map(|(w, t)| (shift_cols(w, delta), shift_cols(t, delta)))
                .collect(),
            else_expr: else_expr.as_ref().map(|e| Box::new(shift_cols(e, delta))),
        },
        BoundExpr::Cast { expr, target } => BoundExpr::Cast {
            expr: Box::new(shift_cols(expr, delta)),
            target: *target,
        },
        BoundExpr::Aggregate {
            func,
            arg,
            distinct,
        } => BoundExpr::Aggregate {
            func: *func,
            arg: arg.as_ref().map(|e| Box::new(shift_cols(e, delta))),
            distinct: *distinct,
        },
        BoundExpr::ScalarFunc { kind, args } => BoundExpr::ScalarFunc {
            kind: *kind,
            args: args.iter().map(|e| shift_cols(e, delta)).collect(),
        },
    }
}

fn is_colocated(
    left_schema: Option<&TableSchema>,
    right_schema: Option<&TableSchema>,
    left_keys: &[BoundExpr],
    right_keys: &[BoundExpr],
) -> bool {
    let (Some(ls), Some(rs)) = (left_schema, right_schema) else {
        return false;
    };
    if ls.pure_range
        || rs.pure_range
        || ls.bucket_count != rs.bucket_count
        || ls.layout.partition_cols.is_empty()
        || ls.layout.partition_cols.len() != rs.layout.partition_cols.len()
    {
        return false;
    }
    let part_len = ls.layout.partition_cols.len();
    if left_keys.len() < part_len || right_keys.len() < part_len {
        return false;
    }
    for i in 0..part_len {
        let l_match = matches!(left_keys[i], BoundExpr::Col { idx, .. } if idx == ls.layout.partition_cols[i]);
        let r_match = matches!(right_keys[i], BoundExpr::Col { idx, .. } if idx == rs.layout.partition_cols[i]);
        if !l_match || !r_match {
            return false;
        }
    }
    true
}

fn rewrite_agg_expr(
    expr: &BoundExpr,
    group_exprs: &[BoundExpr],
    aggs: &mut Vec<AggSpec>,
) -> Result<BoundExpr> {
    if let Some(pos) = group_exprs.iter().position(|g| g == expr) {
        return Ok(BoundExpr::Col {
            idx: pos as u16,
            col_type: expr.inferred_type(),
        });
    }
    match expr {
        BoundExpr::Aggregate {
            func,
            arg,
            distinct,
        } => {
            let spec = AggSpec {
                func: *func,
                arg: arg.as_ref().map(|a| (**a).clone()),
                distinct: *distinct,
                col_type: expr.inferred_type(),
            };
            let pos = if let Some(existing) = aggs.iter().position(|a| a == &spec) {
                existing
            } else {
                aggs.push(spec.clone());
                aggs.len() - 1
            };
            Ok(BoundExpr::Col {
                idx: (group_exprs.len() + pos) as u16,
                col_type: spec.col_type,
            })
        }
        BoundExpr::Literal(v) => Ok(BoundExpr::Literal(v.clone())),
        BoundExpr::Param { idx, expected_type } => Ok(BoundExpr::Param {
            idx: *idx,
            expected_type: *expected_type,
        }),
        BoundExpr::Binary { op, left, right } => Ok(BoundExpr::Binary {
            op: *op,
            left: Box::new(rewrite_agg_expr(left, group_exprs, aggs)?),
            right: Box::new(rewrite_agg_expr(right, group_exprs, aggs)?),
        }),
        BoundExpr::Unary { op, expr } => Ok(BoundExpr::Unary {
            op: *op,
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
        }),
        BoundExpr::IsNull { expr, negated } => Ok(BoundExpr::IsNull {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            negated: *negated,
        }),
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => {
            let e = rewrite_agg_expr(expr, group_exprs, aggs)?;
            let mut l = Vec::with_capacity(list.len());
            for item in list {
                l.push(rewrite_agg_expr(item, group_exprs, aggs)?);
            }
            Ok(BoundExpr::InList {
                expr: Box::new(e),
                list: l,
                negated: *negated,
            })
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => Ok(BoundExpr::Between {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            lo: Box::new(rewrite_agg_expr(lo, group_exprs, aggs)?),
            hi: Box::new(rewrite_agg_expr(hi, group_exprs, aggs)?),
            negated: *negated,
        }),
        BoundExpr::Like {
            expr,
            pattern,
            negated,
        } => Ok(BoundExpr::Like {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            pattern: Box::new(rewrite_agg_expr(pattern, group_exprs, aggs)?),
            negated: *negated,
        }),
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            let op = match operand {
                Some(e) => Some(Box::new(rewrite_agg_expr(e, group_exprs, aggs)?)),
                None => None,
            };
            let mut branches = Vec::with_capacity(when_then.len());
            for (w, t) in when_then {
                branches.push((
                    rewrite_agg_expr(w, group_exprs, aggs)?,
                    rewrite_agg_expr(t, group_exprs, aggs)?,
                ));
            }
            let el = match else_expr {
                Some(e) => Some(Box::new(rewrite_agg_expr(e, group_exprs, aggs)?)),
                None => None,
            };
            Ok(BoundExpr::Case {
                operand: op,
                when_then: branches,
                else_expr: el,
            })
        }
        BoundExpr::Cast { expr, target } => Ok(BoundExpr::Cast {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            target: *target,
        }),
        BoundExpr::ScalarFunc { kind, args } => {
            let mut out = Vec::with_capacity(args.len());
            for a in args {
                out.push(rewrite_agg_expr(a, group_exprs, aggs)?);
            }
            Ok(BoundExpr::ScalarFunc {
                kind: *kind,
                args: out,
            })
        }
        BoundExpr::Col { idx, .. } => Err(ZenonError::InvalidSql(format!(
            "column index {idx} must appear in GROUP BY or aggregate function"
        ))),
    }
}

fn plan_query<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    outer_ctes: &[CtePlan],
) -> Result<PhysicalPlan> {
    let mut visible_ctes: Vec<CtePlan> = outer_ctes.to_vec();
    let mut own_ctes: Vec<CtePlan> = Vec::with_capacity(q.ctes.len());

    for cte in &q.ctes {
        let mut cte_plan = plan_query(catalog, &cte.query, &visible_ctes)?;
        let mut out_cols = cte_plan.output_cols().to_vec();
        if !cte.col_aliases.is_empty() {
            if cte.col_aliases.len() != out_cols.len() {
                return Err(ZenonError::InvalidSql(format!(
                    "CTE '{}' column alias count mismatch",
                    cte.name
                )));
            }
            for (c, alias) in out_cols.iter_mut().zip(cte.col_aliases.iter()) {
                c.name = alias.clone();
            }
            let proj_exprs: Vec<BoundExpr> = out_cols
                .iter()
                .enumerate()
                .map(|(i, c)| BoundExpr::Col {
                    idx: i as u16,
                    col_type: c.col_type,
                })
                .collect();
            cte_plan = PhysicalPlan::Project {
                input: Box::new(cte_plan),
                exprs: proj_exprs,
                output_cols: out_cols.clone(),
            };
        }
        let cp = CtePlan {
            name: cte.name.clone(),
            plan: cte_plan,
            output_cols: out_cols,
        };
        visible_ctes.push(cp.clone());
        own_ctes.push(cp);
    }

    let main_plan = plan_query_body(catalog, q, &visible_ctes)?;

    if own_ctes.is_empty() {
        Ok(main_plan)
    } else {
        let output_cols = main_plan.output_cols().to_vec();
        Ok(PhysicalPlan::WithCte {
            ctes: own_ctes,
            main: Box::new(main_plan),
            output_cols,
        })
    }
}

fn plan_query_body<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    visible_ctes: &[CtePlan],
) -> Result<PhysicalPlan> {
    let Some(from_ref) = &q.from else {
        let scope = Scope::default();
        let expanded = expand_select_items(&q.projection, &scope)?;
        let mut row = Vec::with_capacity(expanded.len());
        let mut out_cols = Vec::with_capacity(expanded.len());
        for (i, (expr, alias)) in expanded.iter().enumerate() {
            let b = bind_expr(expr, &scope)?;
            let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
            out_cols.push(OutputCol {
                name,
                col_type: b.inferred_type(),
            });
            row.push(b);
        }
        let mut plan = PhysicalPlan::Values {
            rows: vec![row],
            output_cols: out_cols,
        };
        if let Some(f) = &q.filter {
            let pred = bind_expr(f, &scope)?;
            plan = PhysicalPlan::Filter {
                input: Box::new(plan),
                predicate: pred,
            };
        }
        if q.limit.is_some() || q.offset.is_some() {
            plan = PhysicalPlan::Limit {
                input: Box::new(plan),
                limit: q.limit,
                offset: q.offset.unwrap_or(0),
            };
        }
        return Ok(plan);
    };

    let (mut scope, mut base_plan, mut left_base_schema): (
        Scope,
        PhysicalPlan,
        Option<&TableSchema>,
    ) = if let Some(cte_idx) = visible_ctes
        .iter()
        .rposition(|c| c.name.eq_ignore_ascii_case(&from_ref.name))
    {
        let cte = &visible_ctes[cte_idx];
        let qual = from_ref.alias.as_deref().unwrap_or(&from_ref.name);
        let sc = Scope::from_outputs(&cte.output_cols, qual);
        let (proj, out) = sc.identity_projection();
        let scan = PhysicalPlan::CteScan {
            cte_idx: cte_idx as u16,
            filter: None,
            projection: proj,
            output_cols: out,
        };
        (sc, scan, None)
    } else {
        let schema = catalog
            .table_by_name(&from_ref.name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", from_ref.name)))?;
        let sc = Scope::from_table(schema, from_ref.alias.as_deref());
        if let Some(shortcut) = try_pre_aggregate_shortcut(schema, &sc, q)? {
            let mut p = shortcut;
            if q.limit.is_some() || q.offset.is_some() {
                p = PhysicalPlan::Limit {
                    input: Box::new(p),
                    limit: q.limit,
                    offset: q.offset.unwrap_or(0),
                };
            }
            return Ok(p);
        }
        let (proj, out) = sc.identity_projection();
        let scan = if q.joins.is_empty() {
            let bound_filter = match &q.filter {
                Some(f) => Some(bind_expr(f, &sc)?),
                None => None,
            };
            plan_base_table_access(schema, bound_filter, proj, out)
        } else {
            plan_base_table_access(schema, None, proj, out)
        };
        (sc, scan, Some(schema))
    };

    let pushed_filter_into_scan = q.joins.is_empty() && left_base_schema.is_some();

    for join in &q.joins {
        let left_width = scope.cols.len() as u16;
        let (right_scope, right_plan, right_schema): (Scope, PhysicalPlan, Option<&TableSchema>) =
            if let Some(cte_idx) = visible_ctes
                .iter()
                .rposition(|c| c.name.eq_ignore_ascii_case(&join.table.name))
            {
                let cte = &visible_ctes[cte_idx];
                let qual = join.table.alias.as_deref().unwrap_or(&join.table.name);
                let sc = Scope::from_outputs(&cte.output_cols, qual);
                let (proj, out) = sc.identity_projection();
                (
                    sc,
                    PhysicalPlan::CteScan {
                        cte_idx: cte_idx as u16,
                        filter: None,
                        projection: proj,
                        output_cols: out,
                    },
                    None,
                )
            } else {
                let schema = catalog.table_by_name(&join.table.name).ok_or_else(|| {
                    ZenonError::NotFound(format!("table '{}' not found", join.table.name))
                })?;
                let sc = Scope::from_table(schema, join.table.alias.as_deref());
                let (proj, out) = sc.identity_projection();
                (
                    sc,
                    plan_base_table_access(schema, None, proj, out),
                    Some(schema),
                )
            };

        let mut combined_scope = scope.clone();
        combined_scope.extend(&right_scope);

        let bound_on = bind_expr(&join.on, &combined_scope)?;
        let mut on_conjuncts = Vec::new();
        split_conjuncts(bound_on, &mut on_conjuncts);

        let mut left_keys = Vec::new();
        let mut right_keys = Vec::new();
        let mut residual_on = Vec::new();

        for c in on_conjuncts {
            if let BoundExpr::Binary {
                op: BinOpAst::Eq,
                ref left,
                ref right,
            } = c
            {
                let mut l_cols = Vec::new();
                let mut r_cols = Vec::new();
                col_indices_used(left, &mut l_cols);
                col_indices_used(right, &mut r_cols);
                let l_all_left = !l_cols.is_empty() && l_cols.iter().all(|&i| i < left_width);
                let r_all_right = !r_cols.is_empty() && r_cols.iter().all(|&i| i >= left_width);
                let l_all_right = !l_cols.is_empty() && l_cols.iter().all(|&i| i >= left_width);
                let r_all_left = !r_cols.is_empty() && r_cols.iter().all(|&i| i < left_width);
                if l_all_left && r_all_right {
                    left_keys.push((**left).clone());
                    right_keys.push(shift_cols(right, left_width));
                    continue;
                }
                if l_all_right && r_all_left {
                    left_keys.push((**right).clone());
                    right_keys.push(shift_cols(left, left_width));
                    continue;
                }
            }
            residual_on.push(c);
        }

        let (_, join_out) = combined_scope.identity_projection();
        let on_filter = combine_conjuncts(residual_on);

        base_plan = if is_colocated(left_base_schema, right_schema, &left_keys, &right_keys) {
            PhysicalPlan::CoLocatedJoin {
                left: Box::new(base_plan),
                right: Box::new(right_plan),
                join_type: join.join_type,
                left_keys,
                right_keys,
                on_filter,
                output_cols: join_out,
            }
        } else {
            PhysicalPlan::HashJoin {
                left: Box::new(base_plan),
                right: Box::new(right_plan),
                join_type: join.join_type,
                left_keys,
                right_keys,
                on_filter,
                output_cols: join_out,
            }
        };
        scope = combined_scope;
        left_base_schema = None;
    }

    if !pushed_filter_into_scan && let Some(f) = &q.filter {
        let pred = bind_expr(f, &scope)?;
        if let PhysicalPlan::CteScan {
            cte_idx,
            filter: None,
            projection,
            output_cols,
        } = base_plan
        {
            base_plan = PhysicalPlan::CteScan {
                cte_idx,
                filter: Some(pred),
                projection,
                output_cols,
            };
        } else {
            base_plan = PhysicalPlan::Filter {
                input: Box::new(base_plan),
                predicate: pred,
            };
        }
    }

    let expanded = expand_select_items(&q.projection, &scope)?;
    let is_agg = !q.group_by.is_empty()
        || q.having.is_some()
        || expanded.iter().any(|(e, _)| contains_agg_ast(e));

    let mut plan = if is_agg {
        let mut group_exprs = Vec::with_capacity(q.group_by.len());
        for g in &q.group_by {
            group_exprs.push(bind_expr(g, &scope)?);
        }
        let mut aggs = Vec::new();
        let having = match &q.having {
            Some(h) => {
                let bh = bind_expr(h, &scope)?;
                Some(rewrite_agg_expr(&bh, &group_exprs, &mut aggs)?)
            }
            None => None,
        };
        let mut post_proj = Vec::with_capacity(expanded.len());
        let mut out_cols = Vec::with_capacity(expanded.len());
        for (i, (expr, alias)) in expanded.iter().enumerate() {
            let b = bind_expr(expr, &scope)?;
            let rw = rewrite_agg_expr(&b, &group_exprs, &mut aggs)?;
            let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
            out_cols.push(OutputCol {
                name,
                col_type: rw.inferred_type(),
            });
            post_proj.push(rw);
        }
        PhysicalPlan::HashAggregate {
            input: Box::new(base_plan),
            group_exprs,
            aggs,
            having,
            post_proj,
            output_cols: out_cols,
        }
    } else {
        let mut proj_exprs = Vec::with_capacity(expanded.len());
        let mut out_cols = Vec::with_capacity(expanded.len());
        for (i, (expr, alias)) in expanded.iter().enumerate() {
            let b = bind_expr(expr, &scope)?;
            let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
            out_cols.push(OutputCol {
                name,
                col_type: b.inferred_type(),
            });
            proj_exprs.push(b);
        }
        let can_fold_into_leaf = q.order_by.is_empty();
        if can_fold_into_leaf {
            match base_plan {
                PhysicalPlan::PkPointLookup {
                    table_id,
                    key_exprs,
                    residual_filter,
                    ..
                } => PhysicalPlan::PkPointLookup {
                    table_id,
                    key_exprs,
                    residual_filter,
                    projection: proj_exprs,
                    output_cols: out_cols,
                },
                PhysicalPlan::IndexLookup {
                    table_id,
                    index_id,
                    is_local,
                    bucket_prune,
                    key_exprs,
                    residual_filter,
                    ..
                } => PhysicalPlan::IndexLookup {
                    table_id,
                    index_id,
                    is_local,
                    bucket_prune,
                    key_exprs,
                    residual_filter,
                    projection: proj_exprs,
                    output_cols: out_cols,
                },
                PhysicalPlan::ParallelTableScan {
                    table_id,
                    bucket_prune,
                    zone_predicates,
                    filter,
                    ..
                } => PhysicalPlan::ParallelTableScan {
                    table_id,
                    bucket_prune,
                    zone_predicates,
                    filter,
                    projection: proj_exprs,
                    output_cols: out_cols,
                },
                other => PhysicalPlan::Project {
                    input: Box::new(other),
                    exprs: proj_exprs,
                    output_cols: out_cols,
                },
            }
        } else {
            PhysicalPlan::Project {
                input: Box::new(base_plan),
                exprs: proj_exprs,
                output_cols: out_cols,
            }
        }
    };

    if q.distinct {
        plan = PhysicalPlan::Distinct {
            input: Box::new(plan),
        };
    }

    if !q.order_by.is_empty() {
        let out_scope = Scope::from_outputs(plan.output_cols(), "");
        let mut keys = Vec::with_capacity(q.order_by.len());
        let mut all_in_output = true;
        for ob in &q.order_by {
            if let Ok(b) = bind_expr(&ob.expr, &out_scope) {
                keys.push(SortKey {
                    expr: b,
                    desc: ob.desc,
                    nulls_first: ob.nulls_first,
                });
            } else {
                all_in_output = false;
                break;
            }
        }
        if all_in_output {
            plan = PhysicalPlan::Sort {
                input: Box::new(plan),
                keys,
            };
        } else if let PhysicalPlan::Project {
            input,
            exprs,
            output_cols,
        } = plan
        {
            let mut pre_keys = Vec::with_capacity(q.order_by.len());
            for ob in &q.order_by {
                pre_keys.push(SortKey {
                    expr: bind_expr(&ob.expr, &scope)?,
                    desc: ob.desc,
                    nulls_first: ob.nulls_first,
                });
            }
            let sorted = PhysicalPlan::Sort {
                input,
                keys: pre_keys,
            };
            plan = PhysicalPlan::Project {
                input: Box::new(sorted),
                exprs,
                output_cols,
            };
        } else {
            return Err(ZenonError::InvalidSql(
                "ORDER BY expression not found in output columns".into(),
            ));
        }
    }

    if q.limit.is_some() || q.offset.is_some() {
        plan = PhysicalPlan::Limit {
            input: Box::new(plan),
            limit: q.limit,
            offset: q.offset.unwrap_or(0),
        };
    }

    Ok(plan)
}

fn plan_insert<C: CatalogProvider>(catalog: &C, ins: &InsertStmt) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&ins.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", ins.table)))?;
    let col_indices: Vec<u16> = if ins.columns.is_empty() {
        (0..schema.cols.len() as u16).collect()
    } else {
        let mut idxs = Vec::with_capacity(ins.columns.len());
        for name in &ins.columns {
            let idx = schema.col_index(name).ok_or_else(|| {
                ZenonError::InvalidSql(format!("unknown column '{name}' in table '{}'", ins.table))
            })?;
            idxs.push(idx as u16);
        }
        idxs
    };

    let empty_scope = Scope::default();
    let mut rows = Vec::with_capacity(ins.values.len());
    for raw_row in &ins.values {
        if raw_row.len() != col_indices.len() {
            return Err(ZenonError::InvalidSql(format!(
                "INSERT value count {} does not match column count {}",
                raw_row.len(),
                col_indices.len()
            )));
        }
        let mut b_row = Vec::with_capacity(raw_row.len());
        for (i, expr) in raw_row.iter().enumerate() {
            let mut b = bind_expr(expr, &empty_scope)?;
            if let BoundExpr::Param { expected_type, .. } = &mut b {
                *expected_type = Some(schema.cols[col_indices[i] as usize].col_type);
            }
            b_row.push(b);
        }
        rows.push(b_row);
    }

    let table_scope = Scope::from_table(schema, None);
    let on_conflict = match &ins.on_conflict {
        None => None,
        Some(oc) => match &oc.action {
            OnConflictAction::DoNothing => Some(BoundOnConflict::DoNothing),
            OnConflictAction::DoUpdate { assignments } => {
                let mut upsert_scope = table_scope.clone();
                let excl_scope = Scope::from_table(schema, Some("excluded"));
                upsert_scope.extend(&excl_scope);
                let mut bound_assigns = Vec::with_capacity(assignments.len());
                for (col_name, val_expr) in assignments {
                    let col_idx = schema.col_index(col_name).ok_or_else(|| {
                        ZenonError::InvalidSql(format!("unknown column '{col_name}'"))
                    })?;
                    let b = bind_expr(val_expr, &upsert_scope)?;
                    bound_assigns.push((col_idx as u16, b));
                }
                Some(BoundOnConflict::DoUpdate {
                    assignments: bound_assigns,
                })
            }
        },
    };

    let (returning, output_cols) = bind_returning(&ins.returning, &table_scope)?;

    Ok(PhysicalPlan::DmlInsert {
        table_id: schema.id,
        col_indices,
        rows,
        on_conflict,
        returning,
        output_cols,
    })
}

fn plan_update<C: CatalogProvider>(catalog: &C, upd: &UpdateStmt) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&upd.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", upd.table)))?;
    let scope = Scope::from_table(schema, None);
    let mut assignments = Vec::with_capacity(upd.assignments.len());
    for (col_name, expr) in &upd.assignments {
        let idx = schema
            .col_index(col_name)
            .ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{col_name}'")))?;
        let mut b = bind_expr(expr, &scope)?;
        if let BoundExpr::Param { expected_type, .. } = &mut b {
            *expected_type = Some(schema.cols[idx].col_type);
        }
        assignments.push((idx as u16, b));
    }
    let filter = match &upd.filter {
        Some(f) => Some(bind_expr(f, &scope)?),
        None => None,
    };
    let pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&upd.returning, &scope)?;

    Ok(PhysicalPlan::DmlUpdate {
        table_id: schema.id,
        assignments,
        filter,
        pk_lookup,
        returning,
        output_cols,
    })
}

fn plan_delete<C: CatalogProvider>(catalog: &C, del: &DeleteStmt) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&del.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", del.table)))?;
    let scope = Scope::from_table(schema, None);
    let filter = match &del.filter {
        Some(f) => Some(bind_expr(f, &scope)?),
        None => None,
    };
    let pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&del.returning, &scope)?;

    Ok(PhysicalPlan::DmlDelete {
        table_id: schema.id,
        filter,
        pk_lookup,
        returning,
        output_cols,
    })
}

fn extract_exact_pk_lookup(
    schema: &TableSchema,
    filter: Option<&BoundExpr>,
) -> Option<Vec<BoundExpr>> {
    let f = filter?;
    let mut conjuncts = Vec::new();
    split_conjuncts(f.clone(), &mut conjuncts);
    let (keys, used) = match_key_columns(&schema.layout.pk_cols, &conjuncts)?;
    if used.len() == conjuncts.len() {
        Some(keys)
    } else {
        None
    }
}

fn bind_returning(
    returning: &[SelectItem],
    scope: &Scope,
) -> Result<(Vec<BoundExpr>, Vec<OutputCol>)> {
    if returning.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let expanded = expand_select_items(returning, scope)?;
    let mut exprs = Vec::with_capacity(expanded.len());
    let mut out_cols = Vec::with_capacity(expanded.len());
    for (i, (expr, alias)) in expanded.iter().enumerate() {
        let b = bind_expr(expr, scope)?;
        let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
        out_cols.push(OutputCol {
            name,
            col_type: b.inferred_type(),
        });
        exprs.push(b);
    }
    Ok((exprs, out_cols))
}
