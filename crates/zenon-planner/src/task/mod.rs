pub mod backup;

use std::sync::Arc;

use zenon_core::{
    NamespaceId, Result, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_HIGH_PRIORITY,
    TASK_FLAG_READ_ONLY, wyhash_u64,
};

use crate::ir::PhysicalPlan;
use crate::planner::CatalogProvider;
use crate::program::{CompiledProgram, compile_sql, primary_table_id};

pub use backup::{
    BACKUP_KIND_PAX_SEGMENT, BackupPlanCold, BackupSourceDesc, BackupTaskInput, BaseChunkRef,
    plan_backup,
};

#[derive(Debug, Clone, PartialEq)]
pub enum TaskColdMeta {
    Sql(Box<CompiledProgram>),
    Backup(BackupPlanCold),
    Maintenance,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledTaskPlan {
    pub fingerprint: u64,
    pub schema_epoch: u64,
    pub total_fuel: u64,
    pub sub_tasks: Box<[SubTaskDesc]>,
    pub cold: TaskColdMeta,
}

pub fn compile_sql_task<C: CatalogProvider>(
    catalog: &C,
    ns_id: NamespaceId,
    task_id: u64,
    sql: &str,
) -> Result<CompiledTaskPlan> {
    let prog = compile_sql(catalog, sql)?;
    let (kind, is_high, fuel_cost) = classify_sql_subtask(&prog.plan);
    let mut flags = if is_high { TASK_FLAG_HIGH_PRIORITY } else { 0 };
    if prog.is_read_only {
        flags |= TASK_FLAG_READ_ONLY;
    }
    let table_id = primary_table_id(&prog.plan).map_or(0, |t| t.0 as u64);
    let desc = SubTaskDesc {
        task_id,
        offset: 0,
        arg0: table_id,
        arg1: prog.schema_epoch,
        sub_id: 0,
        ns_id: ns_id.0,
        fuel_cost,
        payload_len: 0,
        source_idx: 0,
        part_index: 0,
        part_count: 1,
        kind: kind as u8,
        flags,
        target_core: TARGET_CORE_ANY,
    };
    Ok(CompiledTaskPlan {
        fingerprint: prog.fingerprint,
        schema_epoch: prog.schema_epoch,
        total_fuel: fuel_cost as u64,
        sub_tasks: Box::new([desc]),
        cold: TaskColdMeta::Sql(Box::new(prog)),
    })
}

#[inline]
fn classify_sql_subtask(plan: &PhysicalPlan) -> (SubTaskKind, bool, u32) {
    match plan {
        PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::PkMultiLookup { .. }
        | PhysicalPlan::Values { .. } => (SubTaskKind::SqlPointLookup, true, 1),
        PhysicalPlan::IndexLookup { .. } | PhysicalPlan::PreAggregateShortcut { .. } => {
            (SubTaskKind::SqlIndexScan, true, 8)
        }
        PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_)
        | PhysicalPlan::BoxOp(_) => (SubTaskKind::SqlDml, true, 4),
        PhysicalPlan::HashJoin { .. }
        | PhysicalPlan::CoLocatedJoin { .. }
        | PhysicalPlan::HashAggregate { .. }
        | PhysicalPlan::WithCte { .. }
        | PhysicalPlan::WriteCtePipeline(_) => (SubTaskKind::SqlBatchPipeline, false, 64),
        _ => (SubTaskKind::SqlTableScan, false, 32),
    }
}

struct TaskCacheEntry {
    fingerprint: u64,
    schema_epoch: u64,
    plan: Option<Arc<CompiledTaskPlan>>,
}

pub struct TaskPlanCache {
    slots: Vec<TaskCacheEntry>,
}

impl TaskPlanCache {
    pub fn with_capacity(cap: usize) -> Self {
        let len = cap.max(16).next_power_of_two();
        let mut slots = Vec::with_capacity(len);
        for _ in 0..len {
            slots.push(TaskCacheEntry {
                fingerprint: 0,
                schema_epoch: 0,
                plan: None,
            });
        }
        Self { slots }
    }

    #[inline]
    pub fn get(&self, fingerprint: u64, schema_epoch: u64) -> Option<Arc<CompiledTaskPlan>> {
        let len = self.slots.len();
        if len == 0 || !len.is_power_of_two() {
            return None;
        }
        let idx = (wyhash_u64(fingerprint ^ schema_epoch) as usize) & (len - 1);
        let slot = &self.slots[idx];
        if slot.fingerprint == fingerprint && slot.schema_epoch == schema_epoch {
            return slot.plan.clone();
        }
        None
    }

    #[inline]
    pub fn insert(&mut self, plan: Arc<CompiledTaskPlan>) {
        let len = self.slots.len();
        if len == 0 || !len.is_power_of_two() {
            return;
        }
        let idx = (wyhash_u64(plan.fingerprint ^ plan.schema_epoch) as usize) & (len - 1);
        self.slots[idx] = TaskCacheEntry {
            fingerprint: plan.fingerprint,
            schema_epoch: plan.schema_epoch,
            plan: Some(plan),
        };
    }
}
