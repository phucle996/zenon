use zenon_core::{ColType, TableId, vocab::fast_hash_u64};

use crate::ir::{OutputCol, PhysicalPlan, WriteCteStepKind};

use super::CatalogProvider;

const L2_WORKING_BUDGET_BYTES: usize = 256 * 1024;
const MIN_PARALLEL_ROWS_FLOOR: u64 = 2_048;
const MAX_PARALLEL_ROWS_CEIL: u64 = 8_192;

pub(crate) fn estimate_row_width_bytes(cols: &[OutputCol]) -> usize {
    let mut sum = 0usize;
    for c in cols {
        sum += match c.col_type {
            ColType::Bool => 2,
            ColType::Int32 => 5,
            ColType::Int64 | ColType::Float64 | ColType::Timestamp | ColType::Decimal64(_) => 9,
            ColType::Uuid | ColType::Ulid | ColType::Decimal128(_) => 17,
            ColType::Text | ColType::Bytes | ColType::Jsonb => 28,
        };
    }
    sum.max(8)
}

pub(crate) fn choose_parallel_min_rows(est_row_bytes: usize, early_stop: bool) -> Option<u64> {
    if early_stop {
        return None;
    }
    let width = est_row_bytes.max(8);
    let rows = (L2_WORKING_BUDGET_BYTES / width) as u64;
    Some(rows.clamp(MIN_PARALLEL_ROWS_FLOOR, MAX_PARALLEL_ROWS_CEIL))
}

pub(super) fn collect_referenced_tables(plan: &PhysicalPlan, out: &mut Vec<TableId>) {
    match plan {
        PhysicalPlan::PreAggregateShortcut { table_id, .. }
        | PhysicalPlan::PkPointLookup { table_id, .. }
        | PhysicalPlan::PkMultiLookup { table_id, .. }
        | PhysicalPlan::IndexLookup { table_id, .. }
        | PhysicalPlan::ParallelTableScan { table_id, .. }
        | PhysicalPlan::DmlInsert { table_id, .. }
        | PhysicalPlan::DmlUpdate { table_id, .. }
        | PhysicalPlan::DmlDelete { table_id, .. } => {
            if !out.contains(table_id) {
                out.push(*table_id);
            }
        }
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => collect_referenced_tables(input, out),
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            collect_referenced_tables(left, out);
            collect_referenced_tables(right, out);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                collect_referenced_tables(&cte.plan, out);
            }
            collect_referenced_tables(main, out);
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            for step in &pipe.steps {
                if let WriteCteStepKind::SelectCte { plan } = &step.kind {
                    collect_referenced_tables(plan, out);
                }
            }
            collect_referenced_tables(&pipe.final_query.plan, out);
        }
        PhysicalPlan::Explain { inner, .. } => collect_referenced_tables(inner, out),
        PhysicalPlan::Values { .. }
        | PhysicalPlan::CteScan { .. }
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => {}
    }
}

#[inline]
fn cardinality_bucket(rows: Option<u64>) -> u64 {
    match rows {
        None => 0,
        Some(0) => 1,
        Some(n) => 2 + ((63 - n.leading_zeros()) as u64 / 2),
    }
}

pub(super) fn compute_tables_stats_epoch<C: CatalogProvider>(
    catalog: &C,
    tables: &[TableId],
) -> u64 {
    let mut h = 0x517C_C1B7_2722_0A95u64;
    for &tid in tables {
        let bucket = cardinality_bucket(catalog.estimated_rows(tid));
        h ^= fast_hash_u64(((tid.0 as u64) << 8) | bucket);
        h = h.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    h
}
