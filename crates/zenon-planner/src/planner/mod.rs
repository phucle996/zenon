mod bind;
mod cache;
pub(crate) mod cost;
mod dml;
pub(crate) mod expr;
pub(crate) mod optimize;
mod perm;
mod wcte;

use zenon_core::{ColType, Result, TableSchema, ZenonError};

use crate::ast::Statement;
use crate::ir::{DdlPlan, OutputCol, PhysicalPlan, TxControlPlan};
use crate::parser::parse_sql;

pub use cache::{PlanCache, plan_sql_cached, plan_sql_cached_arc};
pub use perm::{required_permission, required_permissions};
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
        | Statement::ShowBoxRules
        | Statement::BoxOp(_) => Err(ZenonError::InvalidSql(
            "BOX statements must be executed by the engine coordinator".into(),
        )),
    }
}
