use zenon_core::{
    Result, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_NEEDS_IO_LANE,
    TASK_FLAG_READ_ONLY, ZenonError, wyhash_bytes, wyhash_u64,
};

use super::ir::PhysicalPlan;
use super::primary_table_id;
use zenon_core::TASK_FLAG_HIGH_PRIORITY;

pub const BACKUP_KIND_PAX_SEGMENT: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSourceDesc {
    pub ns_id: u32,
    pub kind_tag: u8,
    pub rel_path: Box<str>,
    pub file_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseChunkRef {
    pub rel_path: Box<str>,
    pub part_index: u32,
    pub part_count: u32,
    pub raw_sha256: [u8; 32],
    pub raw_len: u32,
    pub source_backup_id: u64,
    pub source_chunk_id: u32,
}

#[derive(Debug, Clone)]
pub struct BackupTaskInput {
    pub task_id: u64,
    pub backup_id: u64,
    pub base_backup_id: u64,
    pub chunk_size_bytes: usize,
    pub worker_lanes: u16,
    pub sources: Vec<BackupSourceDesc>,
    pub base_chunks: Vec<BaseChunkRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPlanCold {
    pub backup_id: u64,
    pub base_backup_id: u64,
    pub chunk_size_bytes: u32,
    pub total_raw_bytes: u64,
    pub sources: Box<[BackupSourceDesc]>,
    pub base_candidates: Box<[Option<BaseChunkRef>]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPlan {
    pub fingerprint: u64,
    pub total_fuel: u64,
    pub sub_tasks: Box<[SubTaskDesc]>,
    pub cold: BackupPlanCold,
}

pub fn plan_can_stream(plan: &PhysicalPlan) -> bool {
    match plan {
        PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::PkMultiLookup { .. }
        | PhysicalPlan::IndexLookup { .. }
        | PhysicalPlan::ParallelTableScan { .. }
        | PhysicalPlan::Values { .. } => true,
        PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Limit { input, .. } => plan_can_stream(input),
        PhysicalPlan::HashJoin { sink, .. } | PhysicalPlan::CoLocatedJoin { sink, .. } => {
            *sink == super::ir::JoinSink::StreamChunks
        }
        _ => false,
    }
}

pub fn build_sql_subtask(plan: &PhysicalPlan, ns_id: u32, schema_epoch: u64) -> SubTaskDesc {
    let (kind, is_high, is_read_only, fuel_cost) = match plan {
        PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::PkMultiLookup { .. }
        | PhysicalPlan::Values { .. } => (SubTaskKind::SqlPointLookup, true, true, 1),
        PhysicalPlan::IndexLookup { .. } | PhysicalPlan::PreAggregateShortcut { .. } => {
            (SubTaskKind::SqlIndexScan, true, true, 8)
        }
        PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_)
        | PhysicalPlan::BoxOp(_) => (SubTaskKind::SqlDml, true, false, 4),
        PhysicalPlan::HashJoin { .. }
        | PhysicalPlan::CoLocatedJoin { .. }
        | PhysicalPlan::HashAggregate { .. }
        | PhysicalPlan::WithCte { .. }
        | PhysicalPlan::WriteCtePipeline(_) => (SubTaskKind::SqlBatchPipeline, false, true, 64),
        _ => (SubTaskKind::SqlTableScan, false, true, 32),
    };
    let mut flags = if is_high { TASK_FLAG_HIGH_PRIORITY } else { 0 };
    if is_read_only {
        flags |= TASK_FLAG_READ_ONLY;
    }
    let table_id = primary_table_id(plan).map_or(0, |t| t.0 as u64);
    SubTaskDesc {
        task_id: 0,
        offset: 0,
        arg0: table_id,
        arg1: schema_epoch,
        sub_id: 0,
        ns_id,
        fuel_cost,
        payload_len: 0,
        source_idx: 0,
        part_index: 0,
        part_count: 1,
        kind: kind as u8,
        flags,
        target_core: TARGET_CORE_ANY,
    }
}

pub fn plan_backup(mut input: BackupTaskInput) -> Result<BackupPlan> {
    if input.chunk_size_bytes == 0 || input.chunk_size_bytes > u32::MAX as usize {
        return Err(ZenonError::InvalidArg(
            "backup chunk_size_bytes must be 1..=u32::MAX".into(),
        ));
    }

    input
        .sources
        .sort_unstable_by(|a, b| a.ns_id.cmp(&b.ns_id).then_with(|| a.rel_path.cmp(&b.rel_path)));
    input.base_chunks.sort_unstable_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.part_index.cmp(&b.part_index))
            .then_with(|| a.part_count.cmp(&b.part_count))
    });

    let chunk_size_u64 = input.chunk_size_bytes as u64;
    let lanes = input.worker_lanes.max(1);
    let mut sub_tasks: Vec<SubTaskDesc> = Vec::with_capacity(input.sources.len());
    let mut base_candidates: Vec<Option<BaseChunkRef>> = Vec::with_capacity(input.sources.len());
    let mut total_raw_bytes = 0u64;
    let mut total_fuel = 0u64;
    let mut next_chunk_id = 0u32;
    let mut fp = wyhash_u64(input.base_backup_id ^ (chunk_size_u64 << 1));

    for (src_idx, src) in input.sources.iter().enumerate() {
        total_raw_bytes = total_raw_bytes.saturating_add(src.file_len);
        fp ^= wyhash_bytes(src.rel_path.as_bytes()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        fp = wyhash_u64(fp ^ src.file_len);

        let part_count_u64 = if src.file_len == 0 {
            1
        } else {
            src.file_len.div_ceil(chunk_size_u64)
        };
        let part_count = u32::try_from(part_count_u64)
            .map_err(|_| ZenonError::InvalidArg("file chunk count exceeds u32".into()))?;

        for part_idx in 0..part_count {
            let offset = (part_idx as u64) * chunk_size_u64;
            let rem = src.file_len.saturating_sub(offset);
            let len = rem.min(chunk_size_u64) as u32;
            let fuel_cost = (len.div_ceil(4096)).max(1);
            total_fuel = total_fuel.saturating_add(fuel_cost as u64);

            let candidate = if src.kind_tag == BACKUP_KIND_PAX_SEGMENT && !input.base_chunks.is_empty() {
                input
                    .base_chunks
                    .binary_search_by(|b| {
                        b.rel_path
                            .as_ref()
                            .cmp(src.rel_path.as_ref())
                            .then_with(|| b.part_index.cmp(&part_idx))
                            .then_with(|| b.part_count.cmp(&part_count))
                    })
                    .ok()
                    .map(|idx| input.base_chunks[idx].clone())
            } else {
                None
            };

            let target_core = if lanes <= 1 {
                TARGET_CORE_ANY
            } else {
                (next_chunk_id % (lanes as u32)) as u16
            };

            sub_tasks.push(SubTaskDesc {
                task_id: input.task_id,
                offset,
                arg0: src.kind_tag as u64,
                arg1: input.base_backup_id,
                sub_id: next_chunk_id,
                ns_id: src.ns_id,
                fuel_cost,
                payload_len: len,
                source_idx: src_idx as u32,
                part_index: part_idx,
                part_count,
                kind: SubTaskKind::BackupChunk as u8,
                flags: TASK_FLAG_READ_ONLY | TASK_FLAG_NEEDS_IO_LANE,
                target_core,
            });
            base_candidates.push(candidate);

            next_chunk_id = next_chunk_id
                .checked_add(1)
                .ok_or_else(|| ZenonError::InvalidArg("backup chunk count exceeds u32".into()))?;
        }
    }

    Ok(BackupPlan {
        fingerprint: fp,
        total_fuel,
        sub_tasks: sub_tasks.into_boxed_slice(),
        cold: BackupPlanCold {
            backup_id: input.backup_id,
            base_backup_id: input.base_backup_id,
            chunk_size_bytes: input.chunk_size_bytes as u32,
            total_raw_bytes,
            sources: input.sources.into_boxed_slice(),
            base_candidates: base_candidates.into_boxed_slice(),
        },
    })
}
