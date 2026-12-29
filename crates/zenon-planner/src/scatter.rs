use std::cmp::Ordering;

use ahash::RandomState;
use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColType, CoreId, PreAggregates, Result, TableId, TabletId, Value, ZenonError,
    encode_key_into,
};
use zenon_topology::{TabletRouteEntry, TopologyMode, TopologySnapshot};

use crate::ast::AggFuncAst;
use crate::ir::{AggSpec, BoundExpr, PhysicalPlan, PreAggSpec, SortKey};
use crate::program::CompiledProgram;

pub const CHUNK_MAX_BYTES: usize = 32 * 1024;
pub const DEFAULT_INITIAL_CREDITS: u16 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScatterTask {
    pub req_id: u32,
    pub target_core: CoreId,
    pub tablet_id: TabletId,
    pub program_id: u64,
    pub bucket_id: BucketId,
    pub limit_hint: Option<u64>,
    pub initial_credits: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub enum GatherPlan {
    StreamingPassthrough {
        limit: Option<u64>,
        offset: u64,
    },
    PartialAggMerge {
        is_pre_agg: bool,
        pre_aggs: Vec<PreAggSpec>,
        group_count: usize,
        aggs: Vec<AggSpec>,
        limit: Option<u64>,
        offset: u64,
    },
    MergeSort {
        order_by: Vec<SortKey>,
        limit: Option<u64>,
        offset: u64,
    },
}

pub fn plan_gather(program: &CompiledProgram) -> GatherPlan {
    let (inner, limit, offset) = match &program.plan {
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => (input.as_ref(), limit.map(|l| l as u64), *offset as u64),
        other => (other, None, 0),
    };

    match inner {
        PhysicalPlan::PreAggregateShortcut { aggs, .. } => GatherPlan::PartialAggMerge {
            is_pre_agg: true,
            pre_aggs: aggs.clone(),
            group_count: 0,
            aggs: Vec::new(),
            limit,
            offset,
        },
        PhysicalPlan::HashAggregate {
            group_exprs, aggs, ..
        } => GatherPlan::PartialAggMerge {
            is_pre_agg: false,
            pre_aggs: Vec::new(),
            group_count: group_exprs.len(),
            aggs: aggs.clone(),
            limit,
            offset,
        },
        PhysicalPlan::Sort { keys, .. } => GatherPlan::MergeSort {
            order_by: keys.clone(),
            limit,
            offset,
        },
        PhysicalPlan::Project { input, .. } => match input.as_ref() {
            PhysicalPlan::Sort { keys, .. } => GatherPlan::MergeSort {
                order_by: keys.clone(),
                limit,
                offset,
            },
            _ => GatherPlan::StreamingPassthrough { limit, offset },
        },
        _ => GatherPlan::StreamingPassthrough { limit, offset },
    }
}

fn scatter_limit_and_credits(program: &CompiledProgram) -> (Option<u64>, u16) {
    match &program.plan {
        PhysicalPlan::PkPointLookup { .. } | PhysicalPlan::PreAggregateShortcut { .. } => {
            (Some(1), 1)
        }
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            let need = limit.map(|l| (l + *offset) as u64);
            match input.as_ref() {
                PhysicalPlan::HashAggregate { .. } | PhysicalPlan::Distinct { .. } => {
                    (None, DEFAULT_INITIAL_CREDITS)
                }
                PhysicalPlan::PreAggregateShortcut { .. } => (Some(1), 1),
                PhysicalPlan::PkPointLookup { .. } => (Some(1), 1),
                _ => {
                    let credits = if need == Some(1) {
                        1
                    } else {
                        DEFAULT_INITIAL_CREDITS
                    };
                    (need, credits)
                }
            }
        }
        _ => (None, DEFAULT_INITIAL_CREDITS),
    }
}

fn select_target_core(
    topology: &TopologySnapshot,
    entry: &TabletRouteEntry,
    is_read_only: bool,
    cores: u16,
) -> CoreId {
    if topology.mode != TopologyMode::Standalone
        && is_read_only
        && entry.mode == TopologyMode::LocalAsync
        && entry.leader != Some(topology.local_node)
        && let Some(local_rep) = topology
            .tablet(entry.tablet_id)
            .and_then(|t| t.replica(topology.local_node))
    {
        return CoreId(local_rep.core_id.0 % cores);
    }
    CoreId(entry.leader_core.0 % cores)
}

pub fn plan_scatter_tasks(
    req_id: u32,
    program: &CompiledProgram,
    topology: &TopologySnapshot,
    table_id: TableId,
    bucket_prune: Option<BucketId>,
    core_count: u16,
) -> Vec<ScatterTask> {
    let cores = core_count.max(1);
    let (limit_hint, initial_credits) = scatter_limit_and_credits(program);

    let mut matched: Vec<(BucketId, &TabletRouteEntry)> = Vec::new();
    if let Some(bucket) = bucket_prune {
        if let Some(entries) = topology.bucket_routes.get(&(table_id, bucket)) {
            for entry in entries {
                matched.push((bucket, entry));
            }
        }
    } else {
        for ((tid, bid), entries) in &topology.bucket_routes {
            if *tid != table_id {
                continue;
            }
            for entry in entries {
                matched.push((*bid, entry));
            }
        }
    }

    if !matched.is_empty() {
        matched.sort_unstable_by_key(|(b, e)| (*b, e.tablet_id));
        return matched
            .into_iter()
            .map(|(bucket_id, entry)| ScatterTask {
                req_id,
                target_core: select_target_core(topology, entry, program.is_read_only, cores),
                tablet_id: entry.tablet_id,
                program_id: program.fingerprint,
                bucket_id,
                limit_hint,
                initial_credits,
            })
            .collect();
    }

    if let Some(bucket) = bucket_prune {
        return vec![ScatterTask {
            req_id,
            target_core: CoreId(bucket.0 % cores),
            tablet_id: TabletId(((table_id.0 as u64) << 16) | (bucket.0 as u64)),
            program_id: program.fingerprint,
            bucket_id: bucket,
            limit_hint,
            initial_credits,
        }];
    }

    (0..cores)
        .map(|c| ScatterTask {
            req_id,
            target_core: CoreId(c),
            tablet_id: TabletId(((table_id.0 as u64) << 16) | (c as u64)),
            program_id: program.fingerprint,
            bucket_id: BucketId(c),
            limit_hint,
            initial_credits,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub enum PartialAggState {
    Count(u64),
    SumInt { sum: i128, has_val: bool },
    SumFloat { sum: f64, has_val: bool },
    Min(Option<Value>),
    Max(Option<Value>),
    Avg { sum: f64, count: u64 },
}

impl PartialAggState {
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        match (self, other) {
            (Self::Count(a), Self::Count(b)) => {
                *a += *b;
                Ok(())
            }
            (
                Self::SumInt {
                    sum: sa,
                    has_val: ha,
                },
                Self::SumInt {
                    sum: sb,
                    has_val: hb,
                },
            ) => {
                *sa += *sb;
                *ha |= *hb;
                Ok(())
            }
            (
                Self::SumFloat {
                    sum: sa,
                    has_val: ha,
                },
                Self::SumFloat {
                    sum: sb,
                    has_val: hb,
                },
            ) => {
                *sa += *sb;
                *ha |= *hb;
                Ok(())
            }
            (Self::Min(a), Self::Min(b)) => {
                if let Some(bv) = b {
                    match a {
                        None => *a = Some(bv.clone()),
                        Some(av) if bv.cmp_sql(av) == Ordering::Less => *a = Some(bv.clone()),
                        Some(_) => {}
                    }
                }
                Ok(())
            }
            (Self::Max(a), Self::Max(b)) => {
                if let Some(bv) = b {
                    match a {
                        None => *a = Some(bv.clone()),
                        Some(av) if bv.cmp_sql(av) == Ordering::Greater => *a = Some(bv.clone()),
                        Some(_) => {}
                    }
                }
                Ok(())
            }
            (Self::Avg { sum: sa, count: ca }, Self::Avg { sum: sb, count: cb }) => {
                *sa += *sb;
                *ca += *cb;
                Ok(())
            }
            _ => Err(ZenonError::InvalidArg(
                "mismatched partial aggregate state variants".into(),
            )),
        }
    }

    pub fn finalize(&self) -> Value {
        match self {
            Self::Count(n) => Value::Int64(*n as i64),
            Self::SumInt { sum, has_val } => {
                if *has_val {
                    Value::Int64(*sum as i64)
                } else {
                    Value::Null
                }
            }
            Self::SumFloat { sum, has_val } => {
                if *has_val {
                    Value::Float64(*sum)
                } else {
                    Value::Null
                }
            }
            Self::Min(v) | Self::Max(v) => v.clone().unwrap_or(Value::Null),
            Self::Avg { sum, count } => {
                if *count == 0 {
                    Value::Null
                } else {
                    Value::Float64(*sum / (*count as f64))
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PartialGroupEntry {
    pub group_keys: Vec<Value>,
    pub states: Vec<PartialAggState>,
}

struct GroupAccumulator {
    keys: Vec<Value>,
    states: Vec<PartialAggState>,
}

enum MergerState {
    Passthrough {
        limit: Option<u64>,
        offset: u64,
        skipped: u64,
        emitted: u64,
        rows: Vec<Vec<Value>>,
    },
    PreAgg {
        specs: Vec<PreAggSpec>,
        acc: Vec<PreAggregates>,
    },
    HashAgg {
        agg_count: usize,
        limit: Option<u64>,
        offset: u64,
        key_buf: Vec<u8>,
        order: Vec<Vec<u8>>,
        groups: HashMap<Vec<u8>, GroupAccumulator, RandomState>,
    },
    MergeSort {
        order_by: Vec<SortKey>,
        limit: Option<u64>,
        offset: u64,
        rows: Vec<Vec<Value>>,
    },
}

pub struct GatherMerger {
    state: MergerState,
}

impl GatherMerger {
    pub fn from_plan(plan: &GatherPlan) -> Self {
        match plan {
            GatherPlan::StreamingPassthrough { limit, offset } => {
                Self::new_passthrough(*limit, *offset)
            }
            GatherPlan::PartialAggMerge {
                is_pre_agg: true,
                pre_aggs,
                ..
            } => Self::new_pre_agg(pre_aggs.clone()),
            GatherPlan::PartialAggMerge {
                is_pre_agg: false,
                aggs,
                limit,
                offset,
                ..
            } => Self::new_hash_agg(aggs.len(), *limit, *offset),
            GatherPlan::MergeSort {
                order_by,
                limit,
                offset,
            } => Self::new_merge_sort(order_by.clone(), *limit, *offset),
        }
    }

    pub fn new_passthrough(limit: Option<u64>, offset: u64) -> Self {
        Self {
            state: MergerState::Passthrough {
                limit,
                offset,
                skipped: 0,
                emitted: 0,
                rows: Vec::new(),
            },
        }
    }

    pub fn new_pre_agg(specs: Vec<PreAggSpec>) -> Self {
        let acc = vec![PreAggregates::default(); specs.len()];
        Self {
            state: MergerState::PreAgg { specs, acc },
        }
    }

    pub fn new_hash_agg(agg_count: usize, limit: Option<u64>, offset: u64) -> Self {
        Self {
            state: MergerState::HashAgg {
                agg_count,
                limit,
                offset,
                key_buf: Vec::with_capacity(64),
                order: Vec::new(),
                groups: HashMap::with_hasher(RandomState::default()),
            },
        }
    }

    pub fn new_merge_sort(order_by: Vec<SortKey>, limit: Option<u64>, offset: u64) -> Self {
        Self {
            state: MergerState::MergeSort {
                order_by,
                limit,
                offset,
                rows: Vec::new(),
            },
        }
    }

    pub fn push_passthrough_rows(
        &mut self,
        rows: Vec<Vec<Value>>,
    ) -> Result<(Vec<Vec<Value>>, bool)> {
        let MergerState::Passthrough {
            limit,
            offset,
            skipped,
            emitted,
            ..
        } = &mut self.state
        else {
            return Err(ZenonError::InvalidArg(
                "gather merger is not in passthrough mode".into(),
            ));
        };

        let mut accepted = Vec::new();
        for row in rows {
            if let Some(lim) = *limit
                && *emitted >= lim
            {
                return Ok((accepted, true));
            }
            if *skipped < *offset {
                *skipped += 1;
                continue;
            }
            accepted.push(row);
            *emitted += 1;
            if let Some(lim) = *limit
                && *emitted >= lim
            {
                return Ok((accepted, true));
            }
        }
        let done = limit.is_some_and(|lim| *emitted >= lim);
        Ok((accepted, done))
    }

    pub fn merge_pre_agg(&mut self, worker_partials: &[PreAggregates]) -> Result<()> {
        let MergerState::PreAgg { acc, .. } = &mut self.state else {
            return Err(ZenonError::InvalidArg(
                "gather merger is not in pre-agg mode".into(),
            ));
        };
        if worker_partials.len() != acc.len() {
            return Err(ZenonError::InvalidArg(format!(
                "pre-agg partial length {} does not match expected {}",
                worker_partials.len(),
                acc.len()
            )));
        }
        for (dst, src) in acc.iter_mut().zip(worker_partials.iter()) {
            dst.merge(src);
        }
        Ok(())
    }

    pub fn merge_group_partials(&mut self, partials: Vec<PartialGroupEntry>) -> Result<()> {
        let MergerState::HashAgg {
            agg_count,
            key_buf,
            order,
            groups,
            ..
        } = &mut self.state
        else {
            return Err(ZenonError::InvalidArg(
                "gather merger is not in hash-agg mode".into(),
            ));
        };

        for entry in partials {
            if entry.states.len() != *agg_count {
                return Err(ZenonError::InvalidArg(format!(
                    "partial group state count {} does not match expected {}",
                    entry.states.len(),
                    *agg_count
                )));
            }
            key_buf.clear();
            encode_key_into(&entry.group_keys, key_buf);
            if let Some(existing) = groups.get_mut(key_buf.as_slice()) {
                for (dst, src) in existing.states.iter_mut().zip(entry.states.iter()) {
                    dst.merge(src)?;
                }
            } else {
                let key = key_buf.clone();
                order.push(key.clone());
                groups.insert(
                    key,
                    GroupAccumulator {
                        keys: entry.group_keys,
                        states: entry.states,
                    },
                );
            }
        }
        Ok(())
    }

    pub fn push_sorted_rows(&mut self, mut rows: Vec<Vec<Value>>) -> Result<()> {
        let MergerState::MergeSort { rows: dst_rows, .. } = &mut self.state else {
            return Err(ZenonError::InvalidArg(
                "gather merger is not in merge-sort mode".into(),
            ));
        };
        dst_rows.append(&mut rows);
        Ok(())
    }

    pub fn finalize_rows(&mut self) -> Result<Vec<Vec<Value>>> {
        match &mut self.state {
            MergerState::Passthrough { rows, .. } => Ok(std::mem::take(rows)),
            MergerState::PreAgg { specs, acc } => {
                let mut row = Vec::with_capacity(specs.len());
                for (spec, pa) in specs.iter().zip(acc.iter()) {
                    row.push(eval_pre_agg_spec(spec, pa));
                }
                Ok(vec![row])
            }
            MergerState::HashAgg {
                limit,
                offset,
                order,
                groups,
                ..
            } => {
                let mut out = Vec::with_capacity(order.len());
                for key in order.iter() {
                    if let Some(acc) = groups.get(key) {
                        let mut row = Vec::with_capacity(acc.keys.len() + acc.states.len());
                        row.extend(acc.keys.iter().cloned());
                        for st in &acc.states {
                            row.push(st.finalize());
                        }
                        out.push(row);
                    }
                }
                apply_offset_limit(&mut out, *offset, *limit);
                Ok(out)
            }
            MergerState::MergeSort {
                order_by,
                limit,
                offset,
                rows,
            } => {
                let keys = order_by.clone();
                rows.sort_by(|a, b| cmp_sort_rows(a, b, &keys));
                let mut out = std::mem::take(rows);
                apply_offset_limit(&mut out, *offset, *limit);
                Ok(out)
            }
        }
    }

    pub fn finalize_chunks(&mut self) -> Result<Vec<Vec<Vec<Value>>>> {
        let rows = self.finalize_rows()?;
        Ok(chunk_rows(rows, CHUNK_MAX_BYTES))
    }
}

fn eval_pre_agg_spec(spec: &PreAggSpec, pa: &PreAggregates) -> Value {
    match spec.func {
        AggFuncAst::Count => {
            if spec.col_idx.is_none() {
                Value::Int64(pa.row_count as i64)
            } else {
                Value::Int64(pa.row_count.saturating_sub(pa.null_count) as i64)
            }
        }
        AggFuncAst::Sum => {
            if pa.has_f64 {
                Value::Float64(pa.sum_f64)
            } else if pa.has_i64 {
                Value::Int64(pa.sum_i128 as i64)
            } else {
                Value::Null
            }
        }
        AggFuncAst::Min => {
            if pa.has_f64 {
                Value::Float64(pa.min_f64)
            } else if pa.has_i64 {
                match spec.col_type {
                    ColType::Int32 => Value::Int32(pa.min_i64 as i32),
                    ColType::Timestamp => Value::Timestamp(pa.min_i64),
                    _ => Value::Int64(pa.min_i64),
                }
            } else {
                Value::Null
            }
        }
        AggFuncAst::Max => {
            if pa.has_f64 {
                Value::Float64(pa.max_f64)
            } else if pa.has_i64 {
                match spec.col_type {
                    ColType::Int32 => Value::Int32(pa.max_i64 as i32),
                    ColType::Timestamp => Value::Timestamp(pa.max_i64),
                    _ => Value::Int64(pa.max_i64),
                }
            } else {
                Value::Null
            }
        }
        AggFuncAst::Avg => {
            let non_null = pa.row_count.saturating_sub(pa.null_count);
            if non_null == 0 {
                Value::Null
            } else if pa.has_f64 {
                Value::Float64(pa.sum_f64 / (non_null as f64))
            } else if pa.has_i64 {
                Value::Float64((pa.sum_i128 as f64) / (non_null as f64))
            } else {
                Value::Null
            }
        }
    }
}

fn cmp_sort_rows(a: &[Value], b: &[Value], keys: &[SortKey]) -> Ordering {
    for key in keys {
        let BoundExpr::Col { idx, .. } = key.expr else {
            continue;
        };
        let va = a.get(idx as usize).unwrap_or(&Value::Null);
        let vb = b.get(idx as usize).unwrap_or(&Value::Null);
        let ord = match (va.is_null(), vb.is_null()) {
            (true, true) => Ordering::Equal,
            (true, false) => {
                let nulls_first = key.nulls_first.unwrap_or(key.desc);
                if nulls_first {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (false, true) => {
                let nulls_first = key.nulls_first.unwrap_or(key.desc);
                if nulls_first {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (false, false) => {
                let base = va.cmp_sql(vb);
                if key.desc { base.reverse() } else { base }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn apply_offset_limit(rows: &mut Vec<Vec<Value>>, offset: u64, limit: Option<u64>) {
    let off = (offset as usize).min(rows.len());
    if off > 0 {
        rows.drain(..off);
    }
    if let Some(lim) = limit {
        rows.truncate(lim as usize);
    }
}

#[inline]
pub fn estimate_row_bytes(row: &[Value]) -> usize {
    let mut total = 4usize;
    for v in row {
        total += match v {
            Value::Null => 1,
            Value::Bool(_) => 2,
            Value::Int32(_) => 5,
            Value::Int64(_)
            | Value::Float64(_)
            | Value::Timestamp(_)
            | Value::Decimal64 { .. } => 9,
            Value::Uuid(_) | Value::Ulid(_) | Value::Decimal128 { .. } => 17,
            Value::Text(s) => 5 + s.len(),
            Value::Bytes(b) | Value::Jsonb(b) => 5 + b.len(),
        };
    }
    total
}

pub fn chunk_rows(rows: Vec<Vec<Value>>, max_bytes: usize) -> Vec<Vec<Vec<Value>>> {
    if rows.is_empty() {
        return Vec::new();
    }
    let cap = max_bytes.max(1);
    let mut chunks = Vec::new();
    let mut cur = Vec::new();
    let mut cur_bytes = 0usize;

    for row in rows {
        let row_bytes = estimate_row_bytes(&row);
        if !cur.is_empty() && cur_bytes + row_bytes > cap {
            chunks.push(cur);
            cur = Vec::new();
            cur_bytes = 0;
        }
        cur_bytes += row_bytes;
        cur.push(row);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}
