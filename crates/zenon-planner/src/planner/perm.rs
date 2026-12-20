use zenon_identity::PermMask;

use crate::ast::{OnConflictAction, QueryStmt, Statement};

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
