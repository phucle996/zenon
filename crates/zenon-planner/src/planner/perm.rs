use zenon_identity::PermMask;

use crate::ast::{
    AlterNamespaceAction, BoxOpStmt, CteBody, Expr, InsertSource, InsertStmt, OnConflictAction,
    QueryStmt, SelectItem, Statement,
};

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
            match &cte.body {
                CteBody::Query(subq) => collect_query_perms(subq, &owned_visible, out),
                CteBody::Insert(ins) => {
                    push_perm(out, insert_perm_mask(ins), Some(ins.table.as_str()));
                    if let InsertSource::Query(subq) = &ins.source {
                        collect_query_perms(subq, &owned_visible, out);
                    }
                }
                CteBody::Update(upd) => {
                    push_perm(out, PermMask::UPDATE, Some(upd.table.as_str()));
                    if let Some(from) = &upd.from
                        && !owned_visible
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&from.name))
                    {
                        push_perm(out, PermMask::SELECT, Some(from.name.as_str()));
                    }
                    if let Some(f) = &upd.filter {
                        collect_expr_perms(f, &owned_visible, out);
                    }
                }
                CteBody::Delete(del) => {
                    push_perm(out, PermMask::DELETE, Some(del.table.as_str()));
                    if let Some(f) = &del.filter {
                        collect_expr_perms(f, &owned_visible, out);
                    }
                }
                CteBody::BoxPop { .. }
                | CteBody::BoxClaim { .. }
                | CteBody::BoxPushFromCte { .. } => {
                    push_perm(out, PermMask::INSERT | PermMask::SELECT, None);
                }
            }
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
            let (mask, table) = required_permission(stmt);
            if mask != PermMask::NONE {
                out.push((mask, table));
            }
        }
    }
    out
}

pub fn required_permission(stmt: &Statement) -> (PermMask, Option<&str>) {
    match stmt {
        Statement::Query(q) => {
            let mut perms = Vec::new();
            collect_query_perms(q, &[], &mut perms);
            perms.into_iter().next().unwrap_or((PermMask::NONE, None))
        }
        Statement::WithDml { .. } => required_permissions(stmt)
            .into_iter()
            .next()
            .unwrap_or((PermMask::NONE, None)),
        Statement::Insert(s) => (insert_perm_mask(s), Some(s.table.as_str())),
        Statement::Update(s) => (PermMask::UPDATE, Some(s.table.as_str())),
        Statement::Delete(s) => (PermMask::DELETE, Some(s.table.as_str())),
        Statement::CreateTable(s) => (PermMask::CREATE_TABLE, Some(s.name.as_str())),
        Statement::DropTable(s) => (PermMask::DROP_TABLE, Some(s.name.as_str())),
        Statement::CreateIndex(s) => (PermMask::CREATE_INDEX, Some(s.table.as_str())),
        Statement::DropIndex(_) => (PermMask::DROP_INDEX, None),
        Statement::CreateRollup(s) => (PermMask::CREATE_ROLLUP, Some(s.table.as_str())),
        Statement::CreateSnapshot(s) => (PermMask::CREATE_SNAPSHOT, s.table.as_deref()),
        Statement::Copy(s) => (PermMask::COPY, Some(s.table.as_str())),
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
            let (mask, table) = required_permission(stmt);
            (mask | extra, table)
        }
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
        Statement::ShowNamespaces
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
        | Statement::Set { .. }
        | Statement::Show { .. } => (PermMask::NONE, None),
    }
}
