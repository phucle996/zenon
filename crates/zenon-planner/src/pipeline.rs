use zenon_core::{ColType, TableId};

use crate::ast::{AggFuncAst, BinOpAst, JoinType};
use crate::ir::{AggSpec, BoundExpr, JoinBuildSide, OutputCol, PhysicalPlan, ZonePredicate};
use crate::planner::cost::{choose_parallel_min_rows, estimate_row_width_bytes};
use crate::planner::optimize::is_identity_proj;

pub const PROBE_OP_MATCH_ONLY: u8 = 0;
pub const PROBE_OP_PRESERVE_PROBE: u8 = 1;
pub const PROBE_OP_EXISTS: u8 = 2;
pub const PROBE_OP_NOT_EXISTS: u8 = 3;

const MAX_TOPK_CAP: usize = 1_024;

#[derive(Debug, Clone, PartialEq)]
pub struct ScanTaskSpec {
    pub table_id: TableId,
    pub zone_predicates: Vec<ZonePredicate>,
    pub filter: Option<BoundExpr>,
    pub needed_cols: Option<Vec<u16>>,
    pub output_cols: Vec<OutputCol>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BuildTableSpec {
    pub plan: PhysicalPlan,
    pub key_col: Option<u16>,
    pub keys: Vec<BoundExpr>,
    pub track_matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatAggOp {
    CountStar,
    CountCol { col: u16 },
    SumLinearI64 { terms: Vec<(u16, i8)> },
    MinCol { col: u16 },
    MaxCol { col: u16 },
    AvgCol { col: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatGroupAggSpec {
    pub group_col: u16,
    pub ops: Vec<FlatAggOp>,
    pub col_types: Vec<ColType>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WorkerBatchOp {
    ProbeTable {
        arena_idx: u16,
        mode: u8,
        probe_key_col: Option<u16>,
        probe_keys: Vec<BoundExpr>,
        output_swapped: bool,
        semi_only: bool,
        out_types: Vec<ColType>,
        is_i64_probe_col: bool,
    },
    FilterChunk {
        predicate: BoundExpr,
    },
    LocalGroupAgg(FlatGroupAggSpec),
    LocalTopK {
        key_col: u16,
        desc: bool,
        nulls_first: bool,
        cap: usize,
        proj_cols: Option<Vec<u16>>,
    },
    TakeFirst {
        max_rows: usize,
        proj_cols: Option<Vec<u16>>,
    },
    EmitRows {
        proj_cols: Option<Vec<u16>>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum FinalizeOp {
    MergeGroupAgg {
        agg: FlatGroupAggSpec,
        unmatched_arena: Option<(u16, usize)>,
        having: Option<BoundExpr>,
        post_proj: Vec<BoundExpr>,
    },
    MergeTopK {
        desc: bool,
        nulls_first: bool,
        offset: usize,
        limit: usize,
    },
    CollectRows {
        offset: usize,
        limit: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchPipelinePlan {
    pub leaf: ScanTaskSpec,
    pub build_tables: Vec<BuildTableSpec>,
    pub worker_ops: Vec<WorkerBatchOp>,
    pub finalize: FinalizeOp,
    pub parallel_min_rows: Option<u64>,
    pub output_cols: Vec<OutputCol>,
}

struct ExtractedChain {
    leaf: ScanTaskSpec,
    build_tables: Vec<BuildTableSpec>,
    probe_ops: Vec<WorkerBatchOp>,
    last_out_types: Vec<ColType>,
    right_join_count: usize,
    has_semi_or_anti: bool,
}

#[inline]
fn is_int_col_type(ty: ColType) -> bool {
    matches!(ty, ColType::Int64 | ColType::Int32 | ColType::Timestamp)
}

#[inline]
fn join_type_to_probe_op(jt: JoinType) -> u8 {
    match jt {
        JoinType::Inner | JoinType::Right => PROBE_OP_MATCH_ONLY,
        JoinType::Left => PROBE_OP_PRESERVE_PROBE,
        JoinType::Semi => PROBE_OP_EXISTS,
        JoinType::Anti => PROBE_OP_NOT_EXISTS,
    }
}

fn extract_col_indices(exprs: &[BoundExpr]) -> Option<Vec<u16>> {
    let mut cols = Vec::with_capacity(exprs.len());
    for e in exprs {
        let BoundExpr::Col { idx, .. } = e else {
            return None;
        };
        cols.push(*idx);
    }
    Some(cols)
}

fn extract_linear_join_chain(plan: &PhysicalPlan) -> Option<ExtractedChain> {
    struct RawStage<'a> {
        join_type: JoinType,
        left_keys: &'a [BoundExpr],
        right_keys: &'a [BoundExpr],
        output_swapped: bool,
        build_plan: &'a PhysicalPlan,
    }

    let mut stages_rev = Vec::new();
    let mut cur = plan;
    let leaf = loop {
        match cur {
            PhysicalPlan::HashJoin {
                left,
                right,
                join_type,
                build_side,
                left_keys,
                right_keys,
                on_filter,
                output_swapped,
                ..
            }
            | PhysicalPlan::CoLocatedJoin {
                left,
                right,
                join_type,
                build_side,
                left_keys,
                right_keys,
                on_filter,
                output_swapped,
                ..
            } => {
                if left_keys.is_empty()
                    || *build_side != JoinBuildSide::Right
                    || on_filter.is_some()
                {
                    return None;
                }
                stages_rev.push(RawStage {
                    join_type: *join_type,
                    left_keys,
                    right_keys,
                    output_swapped: *output_swapped,
                    build_plan: right,
                });
                cur = left;
            }
            PhysicalPlan::ParallelTableScan {
                table_id,
                bucket_prune,
                zone_predicates,
                filter,
                projection,
                needed_cols,
                output_cols,
            } => {
                if stages_rev.is_empty() || bucket_prune.is_some() || !is_identity_proj(projection)
                {
                    return None;
                }
                break ScanTaskSpec {
                    table_id: *table_id,
                    zone_predicates: zone_predicates.clone(),
                    filter: filter.clone(),
                    needed_cols: needed_cols.clone(),
                    output_cols: output_cols.clone(),
                };
            }
            _ => return None,
        }
    };

    stages_rev.reverse();
    let mut build_tables = Vec::with_capacity(stages_rev.len());
    let mut probe_ops = Vec::with_capacity(stages_rev.len());
    let mut cur_types: Vec<ColType> = leaf.output_cols.iter().map(|c| c.col_type).collect();
    let mut right_join_count = 0usize;
    let mut has_semi_or_anti = false;

    for (idx, st) in stages_rev.into_iter().enumerate() {
        let track_matched = st.join_type == JoinType::Right;
        if track_matched {
            right_join_count += 1;
        }
        if matches!(st.join_type, JoinType::Semi | JoinType::Anti) {
            has_semi_or_anti = true;
        }
        let build_key_col = if st.right_keys.len() == 1
            && let BoundExpr::Col { idx: c, .. } = st.right_keys[0]
        {
            Some(c)
        } else {
            None
        };
        let build_types: Vec<ColType> = st
            .build_plan
            .output_cols()
            .iter()
            .map(|c| c.col_type)
            .collect();
        build_tables.push(BuildTableSpec {
            plan: st.build_plan.clone(),
            key_col: build_key_col,
            keys: st.right_keys.to_vec(),
            track_matched,
        });

        let mode = join_type_to_probe_op(st.join_type);
        let semi_only = mode == PROBE_OP_EXISTS || mode == PROBE_OP_NOT_EXISTS;
        let probe_key_col = if st.left_keys.len() == 1
            && let BoundExpr::Col { idx: c, .. } = st.left_keys[0]
        {
            Some(c)
        } else {
            None
        };
        let is_i64_probe_col = probe_key_col
            .and_then(|c| cur_types.get(c as usize))
            .is_some_and(|&ty| is_int_col_type(ty));
        let out_types = if semi_only {
            cur_types.clone()
        } else if st.output_swapped {
            let mut t = build_types;
            t.extend_from_slice(&cur_types);
            t
        } else {
            let mut t = cur_types.clone();
            t.extend_from_slice(&build_types);
            t
        };
        cur_types = out_types.clone();
        probe_ops.push(WorkerBatchOp::ProbeTable {
            arena_idx: idx as u16,
            mode,
            probe_key_col,
            probe_keys: st.left_keys.to_vec(),
            output_swapped: st.output_swapped,
            semi_only,
            out_types,
            is_i64_probe_col,
        });
    }

    Some(ExtractedChain {
        leaf,
        build_tables,
        probe_ops,
        last_out_types: cur_types,
        right_join_count,
        has_semi_or_anti,
    })
}

fn unwrap_optional_filter(plan: &PhysicalPlan) -> (&PhysicalPlan, Option<BoundExpr>) {
    match plan {
        PhysicalPlan::Filter { input, predicate } => (input.as_ref(), Some(predicate.clone())),
        other => (other, None),
    }
}

fn collect_linear_i64_terms(
    expr: &BoundExpr,
    sign: i8,
    input_types: &[ColType],
    out: &mut Vec<(u16, i8)>,
) -> bool {
    match expr {
        BoundExpr::Col { idx, .. } => {
            if !input_types
                .get(*idx as usize)
                .is_some_and(|&ty| is_int_col_type(ty))
            {
                return false;
            }
            out.push((*idx, sign));
            true
        }
        BoundExpr::Binary {
            op: BinOpAst::Add,
            left,
            right,
        } => {
            collect_linear_i64_terms(left, sign, input_types, out)
                && collect_linear_i64_terms(right, sign, input_types, out)
        }
        BoundExpr::Binary {
            op: BinOpAst::Sub,
            left,
            right,
        } => {
            collect_linear_i64_terms(left, sign, input_types, out)
                && collect_linear_i64_terms(right, -sign, input_types, out)
        }
        _ => false,
    }
}

fn try_compile_flat_group_agg(
    group_exprs: &[BoundExpr],
    aggs: &[AggSpec],
    input_types: &[ColType],
) -> Option<FlatGroupAggSpec> {
    if group_exprs.len() != 1 {
        return None;
    }
    let BoundExpr::Col { idx: gcol, .. } = group_exprs[0] else {
        return None;
    };
    if !input_types
        .get(gcol as usize)
        .is_some_and(|&ty| is_int_col_type(ty))
    {
        return None;
    }
    let mut ops = Vec::with_capacity(aggs.len());
    let mut col_types = Vec::with_capacity(aggs.len());
    for spec in aggs {
        if spec.distinct {
            return None;
        }
        let op = match (spec.func, &spec.arg) {
            (AggFuncAst::Count, None) => FlatAggOp::CountStar,
            (AggFuncAst::Count, Some(BoundExpr::Col { idx: c, .. })) => {
                if (*c as usize) >= input_types.len() {
                    return None;
                }
                FlatAggOp::CountCol { col: *c }
            }
            (AggFuncAst::Sum, Some(expr)) => {
                if spec.col_type == ColType::Float64 {
                    return None;
                }
                let mut terms = Vec::new();
                if !collect_linear_i64_terms(expr, 1, input_types, &mut terms) || terms.is_empty() {
                    return None;
                }
                FlatAggOp::SumLinearI64 { terms }
            }
            (AggFuncAst::Min, Some(BoundExpr::Col { idx: c, .. })) => {
                if !input_types
                    .get(*c as usize)
                    .is_some_and(|&ty| is_int_col_type(ty))
                {
                    return None;
                }
                FlatAggOp::MinCol { col: *c }
            }
            (AggFuncAst::Max, Some(BoundExpr::Col { idx: c, .. })) => {
                if !input_types
                    .get(*c as usize)
                    .is_some_and(|&ty| is_int_col_type(ty))
                {
                    return None;
                }
                FlatAggOp::MaxCol { col: *c }
            }
            (AggFuncAst::Avg, Some(BoundExpr::Col { idx: c, .. })) => {
                if !input_types
                    .get(*c as usize)
                    .is_some_and(|&ty| is_int_col_type(ty))
                {
                    return None;
                }
                FlatAggOp::AvgCol { col: *c }
            }
            _ => return None,
        };
        ops.push(op);
        col_types.push(spec.col_type);
    }
    Some(FlatGroupAggSpec {
        group_col: gcol,
        ops,
        col_types,
    })
}

pub fn compile_batch_pipeline(plan: &PhysicalPlan) -> Option<BatchPipelinePlan> {
    match plan {
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            post_proj,
            output_cols,
        } => {
            let (join_root, post_filter) = unwrap_optional_filter(input);
            let mut chain = extract_linear_join_chain(join_root)?;
            if chain.right_join_count > 1
                || (chain.right_join_count == 1
                    && (chain.probe_ops.len() > 1 || post_filter.is_some()))
                || chain.has_semi_or_anti
            {
                return None;
            }
            let agg_spec = try_compile_flat_group_agg(group_exprs, aggs, &chain.last_out_types)?;
            let unmatched_arena = if chain.right_join_count == 1 {
                Some((0u16, chain.leaf.output_cols.len()))
            } else {
                None
            };
            let parallel_min_rows =
                choose_parallel_min_rows(estimate_row_width_bytes(&chain.leaf.output_cols), false);
            if let Some(pred) = post_filter {
                chain
                    .probe_ops
                    .push(WorkerBatchOp::FilterChunk { predicate: pred });
            }
            chain
                .probe_ops
                .push(WorkerBatchOp::LocalGroupAgg(agg_spec.clone()));
            Some(BatchPipelinePlan {
                leaf: chain.leaf,
                build_tables: chain.build_tables,
                worker_ops: chain.probe_ops,
                finalize: FinalizeOp::MergeGroupAgg {
                    agg: agg_spec,
                    unmatched_arena,
                    having: having.clone(),
                    post_proj: post_proj.clone(),
                },
                parallel_min_rows,
                output_cols: output_cols.clone(),
            })
        }
        PhysicalPlan::Limit {
            input,
            limit: Some(limit),
            offset,
        } => compile_limit_pipeline(input, *limit, *offset, plan.output_cols()),
        PhysicalPlan::Project {
            input,
            exprs,
            output_cols,
        } => {
            let proj_cols = extract_col_indices(exprs)?;
            let (join_root, post_filter) = unwrap_optional_filter(input);
            let mut chain = extract_linear_join_chain(join_root)?;
            if chain.right_join_count > 0 || chain.probe_ops.len() < 2 {
                return None;
            }
            if let Some(pred) = post_filter {
                chain
                    .probe_ops
                    .push(WorkerBatchOp::FilterChunk { predicate: pred });
            }
            chain.probe_ops.push(WorkerBatchOp::EmitRows {
                proj_cols: Some(proj_cols),
            });
            Some(BatchPipelinePlan {
                leaf: chain.leaf,
                build_tables: chain.build_tables,
                worker_ops: chain.probe_ops,
                finalize: FinalizeOp::CollectRows {
                    offset: 0,
                    limit: None,
                },
                parallel_min_rows: None,
                output_cols: output_cols.clone(),
            })
        }
        PhysicalPlan::HashJoin { .. } | PhysicalPlan::CoLocatedJoin { .. } => {
            let mut chain = extract_linear_join_chain(plan)?;
            if chain.right_join_count > 0 || chain.probe_ops.len() < 2 {
                return None;
            }
            chain
                .probe_ops
                .push(WorkerBatchOp::EmitRows { proj_cols: None });
            Some(BatchPipelinePlan {
                leaf: chain.leaf,
                build_tables: chain.build_tables,
                worker_ops: chain.probe_ops,
                finalize: FinalizeOp::CollectRows {
                    offset: 0,
                    limit: None,
                },
                parallel_min_rows: None,
                output_cols: plan.output_cols().to_vec(),
            })
        }
        _ => None,
    }
}

fn compile_limit_pipeline(
    input: &PhysicalPlan,
    limit: usize,
    offset: usize,
    output_cols: &[OutputCol],
) -> Option<BatchPipelinePlan> {
    match input {
        PhysicalPlan::Project {
            input: proj_in,
            exprs,
            ..
        } => {
            let proj_cols = extract_col_indices(exprs)?;
            if let PhysicalPlan::Sort {
                input: sort_in,
                keys,
            } = proj_in.as_ref()
            {
                return compile_topk_pipeline(
                    sort_in,
                    keys,
                    Some(proj_cols),
                    false,
                    limit,
                    offset,
                    output_cols,
                );
            }
            compile_take_first_pipeline(proj_in, Some(proj_cols), limit, offset, output_cols)
        }
        PhysicalPlan::Sort {
            input: sort_in,
            keys,
        } => match sort_in.as_ref() {
            PhysicalPlan::Project {
                input: join_in,
                exprs,
                ..
            } => {
                let proj_cols = extract_col_indices(exprs)?;
                compile_topk_pipeline(
                    join_in,
                    keys,
                    Some(proj_cols),
                    true,
                    limit,
                    offset,
                    output_cols,
                )
            }
            other => compile_topk_pipeline(other, keys, None, false, limit, offset, output_cols),
        },
        other => compile_take_first_pipeline(other, None, limit, offset, output_cols),
    }
}

fn compile_topk_pipeline(
    join_candidate: &PhysicalPlan,
    keys: &[crate::ir::SortKey],
    proj_cols: Option<Vec<u16>>,
    remap_key_through_proj: bool,
    limit: usize,
    offset: usize,
    output_cols: &[OutputCol],
) -> Option<BatchPipelinePlan> {
    if keys.len() != 1 {
        return None;
    }
    let BoundExpr::Col { idx: sort_col, .. } = keys[0].expr else {
        return None;
    };
    let (join_root, post_filter) = unwrap_optional_filter(join_candidate);
    let mut chain = extract_linear_join_chain(join_root)?;
    if chain.right_join_count > 0 {
        return None;
    }
    if limit == 0 {
        chain.probe_ops.push(WorkerBatchOp::TakeFirst {
            max_rows: 0,
            proj_cols,
        });
        return Some(BatchPipelinePlan {
            leaf: chain.leaf,
            build_tables: chain.build_tables,
            worker_ops: chain.probe_ops,
            finalize: FinalizeOp::CollectRows {
                offset: 0,
                limit: Some(0),
            },
            parallel_min_rows: None,
            output_cols: output_cols.to_vec(),
        });
    }
    let top_k = limit.saturating_add(offset);
    if top_k == 0 || top_k > MAX_TOPK_CAP {
        return None;
    }
    let key_col = if remap_key_through_proj {
        *proj_cols.as_ref()?.get(sort_col as usize)?
    } else {
        sort_col
    };
    if !chain
        .last_out_types
        .get(key_col as usize)
        .is_some_and(|&ty| is_int_col_type(ty))
    {
        return None;
    }
    let desc = keys[0].desc;
    let nulls_first = keys[0].nulls_first.unwrap_or(desc);
    let parallel_min_rows =
        choose_parallel_min_rows(estimate_row_width_bytes(&chain.leaf.output_cols), false);
    if let Some(pred) = post_filter {
        chain
            .probe_ops
            .push(WorkerBatchOp::FilterChunk { predicate: pred });
    }
    chain.probe_ops.push(WorkerBatchOp::LocalTopK {
        key_col,
        desc,
        nulls_first,
        cap: top_k,
        proj_cols,
    });
    Some(BatchPipelinePlan {
        leaf: chain.leaf,
        build_tables: chain.build_tables,
        worker_ops: chain.probe_ops,
        finalize: FinalizeOp::MergeTopK {
            desc,
            nulls_first,
            offset,
            limit,
        },
        parallel_min_rows,
        output_cols: output_cols.to_vec(),
    })
}

fn compile_take_first_pipeline(
    join_candidate: &PhysicalPlan,
    proj_cols: Option<Vec<u16>>,
    limit: usize,
    offset: usize,
    output_cols: &[OutputCol],
) -> Option<BatchPipelinePlan> {
    let (join_root, post_filter) = unwrap_optional_filter(join_candidate);
    let mut chain = extract_linear_join_chain(join_root)?;
    if chain.right_join_count > 0 {
        return None;
    }
    let max_rows = if limit == 0 {
        0
    } else {
        limit.saturating_add(offset)
    };
    if let Some(pred) = post_filter {
        chain
            .probe_ops
            .push(WorkerBatchOp::FilterChunk { predicate: pred });
    }
    chain.probe_ops.push(WorkerBatchOp::TakeFirst {
        max_rows,
        proj_cols,
    });
    let parallel_min_rows =
        choose_parallel_min_rows(estimate_row_width_bytes(&chain.leaf.output_cols), true);
    Some(BatchPipelinePlan {
        leaf: chain.leaf,
        build_tables: chain.build_tables,
        worker_ops: chain.probe_ops,
        finalize: FinalizeOp::CollectRows {
            offset,
            limit: Some(limit),
        },
        parallel_min_rows,
        output_cols: output_cols.to_vec(),
    })
}
