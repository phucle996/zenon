use zenon_core::{AutoIdKind, ColType, TableId, Value};

use crate::ast::{BinOpAst, JoinType, UnaryOpAst};
use crate::ir::{
    AggSpec, BoundExpr, JoinBuildSide, JoinSink, OutputCol, ParamIdx, PhysicalPlan, ScalarFuncKind,
    SortKey, ZonePredicate,
};
use crate::planner::CatalogProvider;
use crate::planner::expr::col_indices_used;

pub type ExprId = u16;
pub type PlanId = u16;

#[derive(Debug, Clone, PartialEq)]
pub enum FlatExprNode {
    Col {
        idx: u16,
        col_type: ColType,
    },
    Literal(Value),
    Param {
        idx: ParamIdx,
        expected_type: Option<ColType>,
    },
    AutoId(AutoIdKind),
    Binary {
        op: BinOpAst,
        left: ExprId,
        right: ExprId,
    },
    Unary {
        op: UnaryOpAst,
        expr: ExprId,
    },
    IsNull {
        expr: ExprId,
        negated: bool,
    },
    Cast {
        expr: ExprId,
        target: ColType,
    },
    InList {
        expr: ExprId,
        args_start: u16,
        args_len: u16,
        negated: bool,
    },
    Between {
        expr: ExprId,
        lo: ExprId,
        hi: ExprId,
        negated: bool,
    },
    Like {
        expr: ExprId,
        pattern: ExprId,
        negated: bool,
    },
    ScalarFunc {
        kind: ScalarFuncKind,
        args_start: u16,
        args_len: u16,
    },
    Opaque(BoundExpr),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlatExprArena {
    pub nodes: Vec<FlatExprNode>,
    pub arg_ids: Vec<ExprId>,
}

impl FlatExprArena {
    pub fn intern(&mut self, expr: &BoundExpr) -> ExprId {
        let node = match expr {
            BoundExpr::Col { idx, col_type } => FlatExprNode::Col {
                idx: *idx,
                col_type: *col_type,
            },
            BoundExpr::Literal(v) => FlatExprNode::Literal(v.clone()),
            BoundExpr::Param { idx, expected_type } => FlatExprNode::Param {
                idx: *idx,
                expected_type: *expected_type,
            },
            BoundExpr::AutoId(k) => FlatExprNode::AutoId(*k),
            BoundExpr::Binary { op, left, right } => {
                let l = self.intern(left);
                let r = self.intern(right);
                FlatExprNode::Binary {
                    op: *op,
                    left: l,
                    right: r,
                }
            }
            BoundExpr::Unary { op, expr } => {
                let e = self.intern(expr);
                FlatExprNode::Unary { op: *op, expr: e }
            }
            BoundExpr::IsNull { expr, negated } => {
                let e = self.intern(expr);
                FlatExprNode::IsNull {
                    expr: e,
                    negated: *negated,
                }
            }
            BoundExpr::Cast { expr, target } => {
                let e = self.intern(expr);
                FlatExprNode::Cast {
                    expr: e,
                    target: *target,
                }
            }
            BoundExpr::InList {
                expr,
                list,
                negated,
            } => {
                let e = self.intern(expr);
                let ids: Vec<ExprId> = list.iter().map(|it| self.intern(it)).collect();
                let start = self.arg_ids.len() as u16;
                self.arg_ids.extend_from_slice(&ids);
                FlatExprNode::InList {
                    expr: e,
                    args_start: start,
                    args_len: ids.len() as u16,
                    negated: *negated,
                }
            }
            BoundExpr::Between {
                expr,
                lo,
                hi,
                negated,
            } => {
                let e = self.intern(expr);
                let l = self.intern(lo);
                let h = self.intern(hi);
                FlatExprNode::Between {
                    expr: e,
                    lo: l,
                    hi: h,
                    negated: *negated,
                }
            }
            BoundExpr::Like {
                expr,
                pattern,
                negated,
            } => {
                let e = self.intern(expr);
                let p = self.intern(pattern);
                FlatExprNode::Like {
                    expr: e,
                    pattern: p,
                    negated: *negated,
                }
            }
            BoundExpr::ScalarFunc { kind, args } => {
                let ids: Vec<ExprId> = args.iter().map(|a| self.intern(a)).collect();
                let start = self.arg_ids.len() as u16;
                self.arg_ids.extend_from_slice(&ids);
                FlatExprNode::ScalarFunc {
                    kind: *kind,
                    args_start: start,
                    args_len: ids.len() as u16,
                }
            }
            other => FlatExprNode::Opaque(other.clone()),
        };
        let id = self.nodes.len() as ExprId;
        self.nodes.push(node);
        id
    }

    pub fn collect_cols(&self, root: ExprId, out: &mut Vec<u16>) {
        let mut stack = Vec::with_capacity(8);
        stack.push(root);
        while let Some(id) = stack.pop() {
            match &self.nodes[id as usize] {
                FlatExprNode::Col { idx, .. } => out.push(*idx),
                FlatExprNode::Literal(_) | FlatExprNode::Param { .. } | FlatExprNode::AutoId(_) => {
                }
                FlatExprNode::Binary { left, right, .. } => {
                    stack.push(*right);
                    stack.push(*left);
                }
                FlatExprNode::Unary { expr, .. }
                | FlatExprNode::IsNull { expr, .. }
                | FlatExprNode::Cast { expr, .. } => stack.push(*expr),
                FlatExprNode::InList {
                    expr,
                    args_start,
                    args_len,
                    ..
                } => {
                    stack.push(*expr);
                    let s = *args_start as usize;
                    for &arg in &self.arg_ids[s..s + *args_len as usize] {
                        stack.push(arg);
                    }
                }
                FlatExprNode::Between { expr, lo, hi, .. } => {
                    stack.push(*hi);
                    stack.push(*lo);
                    stack.push(*expr);
                }
                FlatExprNode::Like { expr, pattern, .. } => {
                    stack.push(*pattern);
                    stack.push(*expr);
                }
                FlatExprNode::ScalarFunc {
                    args_start,
                    args_len,
                    ..
                } => {
                    let s = *args_start as usize;
                    for &arg in &self.arg_ids[s..s + *args_len as usize] {
                        stack.push(arg);
                    }
                }
                FlatExprNode::Opaque(e) => col_indices_used(e, out),
            }
        }
    }

    pub fn to_bound(&self, root: ExprId) -> BoundExpr {
        match &self.nodes[root as usize] {
            FlatExprNode::Col { idx, col_type } => BoundExpr::Col {
                idx: *idx,
                col_type: *col_type,
            },
            FlatExprNode::Literal(v) => BoundExpr::Literal(v.clone()),
            FlatExprNode::Param { idx, expected_type } => BoundExpr::Param {
                idx: *idx,
                expected_type: *expected_type,
            },
            FlatExprNode::AutoId(k) => BoundExpr::AutoId(*k),
            FlatExprNode::Binary { op, left, right } => BoundExpr::Binary {
                op: *op,
                left: Box::new(self.to_bound(*left)),
                right: Box::new(self.to_bound(*right)),
            },
            FlatExprNode::Unary { op, expr } => BoundExpr::Unary {
                op: *op,
                expr: Box::new(self.to_bound(*expr)),
            },
            FlatExprNode::IsNull { expr, negated } => BoundExpr::IsNull {
                expr: Box::new(self.to_bound(*expr)),
                negated: *negated,
            },
            FlatExprNode::Cast { expr, target } => BoundExpr::Cast {
                expr: Box::new(self.to_bound(*expr)),
                target: *target,
            },
            FlatExprNode::InList {
                expr,
                args_start,
                args_len,
                negated,
            } => {
                let s = *args_start as usize;
                let list = self.arg_ids[s..s + *args_len as usize]
                    .iter()
                    .map(|&id| self.to_bound(id))
                    .collect();
                BoundExpr::InList {
                    expr: Box::new(self.to_bound(*expr)),
                    list,
                    negated: *negated,
                }
            }
            FlatExprNode::Between {
                expr,
                lo,
                hi,
                negated,
            } => BoundExpr::Between {
                expr: Box::new(self.to_bound(*expr)),
                lo: Box::new(self.to_bound(*lo)),
                hi: Box::new(self.to_bound(*hi)),
                negated: *negated,
            },
            FlatExprNode::Like {
                expr,
                pattern,
                negated,
            } => BoundExpr::Like {
                expr: Box::new(self.to_bound(*expr)),
                pattern: Box::new(self.to_bound(*pattern)),
                negated: *negated,
            },
            FlatExprNode::ScalarFunc {
                kind,
                args_start,
                args_len,
            } => {
                let s = *args_start as usize;
                let args = self.arg_ids[s..s + *args_len as usize]
                    .iter()
                    .map(|&id| self.to_bound(id))
                    .collect();
                BoundExpr::ScalarFunc { kind: *kind, args }
            }
            FlatExprNode::Opaque(e) => e.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum FlatPlanOp {
    Scan {
        table_id: TableId,
        bucket_prune: Option<Vec<ExprId>>,
        zone_predicates: Vec<ZonePredicate>,
        filter: Option<ExprId>,
        projection: Vec<ExprId>,
        needed_cols: Option<Vec<u16>>,
        output_cols: Vec<OutputCol>,
    },
    Join {
        left: PlanId,
        right: PlanId,
        colocated: bool,
        join_type: JoinType,
        left_keys: Vec<ExprId>,
        right_keys: Vec<ExprId>,
        on_filter: Option<ExprId>,
        build_side: JoinBuildSide,
        sink: JoinSink,
        output_swapped: bool,
        limit_hint: Option<usize>,
        output_cols: Vec<OutputCol>,
    },
    HashAggregate {
        input: PlanId,
        group_exprs: Vec<ExprId>,
        aggs: Vec<AggSpec>,
        having: Option<ExprId>,
        post_proj: Vec<ExprId>,
        output_cols: Vec<OutputCol>,
    },
    Filter {
        input: PlanId,
        predicate: ExprId,
    },
    Project {
        input: PlanId,
        exprs: Vec<ExprId>,
        output_cols: Vec<OutputCol>,
    },
    Distinct {
        input: PlanId,
    },
    Sort {
        input: PlanId,
        keys: Vec<SortKey>,
    },
    Limit {
        input: PlanId,
        limit: Option<usize>,
        offset: usize,
    },
    Opaque(PhysicalPlan),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlatPlanArena {
    pub ops: Vec<FlatPlanOp>,
    pub exprs: FlatExprArena,
    pub root: PlanId,
    pub est_rows: Vec<Option<u64>>,
}

impl FlatPlanArena {
    pub fn from_physical(plan: &PhysicalPlan) -> Self {
        let mut arena = Self {
            ops: Vec::with_capacity(8),
            exprs: FlatExprArena::default(),
            root: 0,
            est_rows: Vec::new(),
        };
        arena.root = arena.intern_plan(plan);
        arena.est_rows.resize(arena.ops.len(), None);
        arena
    }

    fn intern_plan(&mut self, plan: &PhysicalPlan) -> PlanId {
        let op = match plan {
            PhysicalPlan::ParallelTableScan {
                table_id,
                bucket_prune,
                zone_predicates,
                filter,
                projection,
                needed_cols,
                output_cols,
            } => FlatPlanOp::Scan {
                table_id: *table_id,
                bucket_prune: bucket_prune
                    .as_ref()
                    .map(|bp| bp.iter().map(|e| self.exprs.intern(e)).collect()),
                zone_predicates: zone_predicates.clone(),
                filter: filter.as_ref().map(|e| self.exprs.intern(e)),
                projection: projection.iter().map(|e| self.exprs.intern(e)).collect(),
                needed_cols: needed_cols.clone(),
                output_cols: output_cols.clone(),
            },
            PhysicalPlan::HashJoin {
                left,
                right,
                join_type,
                left_keys,
                right_keys,
                on_filter,
                build_side,
                sink,
                output_swapped,
                limit_hint,
                output_cols,
            } => {
                let l = self.intern_plan(left);
                let r = self.intern_plan(right);
                FlatPlanOp::Join {
                    left: l,
                    right: r,
                    colocated: false,
                    join_type: *join_type,
                    left_keys: left_keys.iter().map(|e| self.exprs.intern(e)).collect(),
                    right_keys: right_keys.iter().map(|e| self.exprs.intern(e)).collect(),
                    on_filter: on_filter.as_ref().map(|e| self.exprs.intern(e)),
                    build_side: *build_side,
                    sink: *sink,
                    output_swapped: *output_swapped,
                    limit_hint: *limit_hint,
                    output_cols: output_cols.clone(),
                }
            }
            PhysicalPlan::CoLocatedJoin {
                left,
                right,
                join_type,
                left_keys,
                right_keys,
                on_filter,
                build_side,
                sink,
                output_swapped,
                limit_hint,
                output_cols,
            } => {
                let l = self.intern_plan(left);
                let r = self.intern_plan(right);
                FlatPlanOp::Join {
                    left: l,
                    right: r,
                    colocated: true,
                    join_type: *join_type,
                    left_keys: left_keys.iter().map(|e| self.exprs.intern(e)).collect(),
                    right_keys: right_keys.iter().map(|e| self.exprs.intern(e)).collect(),
                    on_filter: on_filter.as_ref().map(|e| self.exprs.intern(e)),
                    build_side: *build_side,
                    sink: *sink,
                    output_swapped: *output_swapped,
                    limit_hint: *limit_hint,
                    output_cols: output_cols.clone(),
                }
            }
            PhysicalPlan::HashAggregate {
                input,
                group_exprs,
                aggs,
                having,
                post_proj,
                output_cols,
            } => {
                let inp = self.intern_plan(input);
                FlatPlanOp::HashAggregate {
                    input: inp,
                    group_exprs: group_exprs.iter().map(|e| self.exprs.intern(e)).collect(),
                    aggs: aggs.clone(),
                    having: having.as_ref().map(|e| self.exprs.intern(e)),
                    post_proj: post_proj.iter().map(|e| self.exprs.intern(e)).collect(),
                    output_cols: output_cols.clone(),
                }
            }
            PhysicalPlan::Filter { input, predicate } => {
                let inp = self.intern_plan(input);
                let pred = self.exprs.intern(predicate);
                FlatPlanOp::Filter {
                    input: inp,
                    predicate: pred,
                }
            }
            PhysicalPlan::Project {
                input,
                exprs,
                output_cols,
            } => {
                let inp = self.intern_plan(input);
                FlatPlanOp::Project {
                    input: inp,
                    exprs: exprs.iter().map(|e| self.exprs.intern(e)).collect(),
                    output_cols: output_cols.clone(),
                }
            }
            PhysicalPlan::Distinct { input } => {
                let inp = self.intern_plan(input);
                FlatPlanOp::Distinct { input: inp }
            }
            PhysicalPlan::Sort { input, keys } => {
                let inp = self.intern_plan(input);
                FlatPlanOp::Sort {
                    input: inp,
                    keys: keys.clone(),
                }
            }
            PhysicalPlan::Limit {
                input,
                limit,
                offset,
            } => {
                let inp = self.intern_plan(input);
                FlatPlanOp::Limit {
                    input: inp,
                    limit: *limit,
                    offset: *offset,
                }
            }
            other => FlatPlanOp::Opaque(other.clone()),
        };
        let id = self.ops.len() as PlanId;
        self.ops.push(op);
        id
    }

    pub fn output_col_count(&self, id: PlanId) -> usize {
        let mut cur = id;
        loop {
            match &self.ops[cur as usize] {
                FlatPlanOp::Scan { output_cols, .. }
                | FlatPlanOp::Join { output_cols, .. }
                | FlatPlanOp::HashAggregate { output_cols, .. }
                | FlatPlanOp::Project { output_cols, .. } => return output_cols.len(),
                FlatPlanOp::Filter { input, .. }
                | FlatPlanOp::Distinct { input }
                | FlatPlanOp::Sort { input, .. }
                | FlatPlanOp::Limit { input, .. } => cur = *input,
                FlatPlanOp::Opaque(p) => return p.output_cols().len(),
            }
        }
    }

    pub fn orient_joins_by_cost<C: CatalogProvider>(&mut self, catalog: &C) {
        self.est_rows.resize(self.ops.len(), None);
        for i in 0..self.ops.len() {
            let est = match &mut self.ops[i] {
                FlatPlanOp::Scan {
                    table_id,
                    zone_predicates,
                    filter,
                    ..
                } => catalog.estimated_rows(*table_id).map(|base| {
                    if !zone_predicates.is_empty() {
                        (base / 4).max(1)
                    } else if filter.is_some() {
                        (base / 2).max(1)
                    } else {
                        base
                    }
                }),
                FlatPlanOp::Opaque(p) => match p {
                    PhysicalPlan::PkPointLookup { .. } => Some(1),
                    PhysicalPlan::IndexLookup { table_id, .. } => {
                        catalog.estimated_rows(*table_id).map(|b| (b / 16).max(1))
                    }
                    PhysicalPlan::Values { rows, .. } => Some(rows.len() as u64),
                    _ => None,
                },
                FlatPlanOp::Filter { input, .. } => {
                    self.est_rows[*input as usize].map(|b| (b / 2).max(1))
                }
                FlatPlanOp::Project { input, .. }
                | FlatPlanOp::Sort { input, .. }
                | FlatPlanOp::Distinct { input } => self.est_rows[*input as usize],
                FlatPlanOp::Limit {
                    input,
                    limit: Some(l),
                    ..
                } => Some(self.est_rows[*input as usize].map_or(*l as u64, |n| n.min(*l as u64))),
                FlatPlanOp::Limit { input, .. } => self.est_rows[*input as usize],
                FlatPlanOp::HashAggregate { input, .. } => self.est_rows[*input as usize],
                FlatPlanOp::Join {
                    left,
                    right,
                    join_type,
                    left_keys,
                    right_keys,
                    on_filter,
                    build_side,
                    output_swapped,
                    ..
                } => {
                    let l_est = self.est_rows[*left as usize];
                    let r_est = self.est_rows[*right as usize];
                    match *join_type {
                        JoinType::Right => {
                            if matches!((l_est, r_est), (Some(l), Some(r)) if r <= l) {
                                *build_side = JoinBuildSide::Right;
                            } else {
                                std::mem::swap(left, right);
                                std::mem::swap(left_keys, right_keys);
                                *join_type = JoinType::Left;
                                *build_side = JoinBuildSide::Right;
                                *output_swapped = !*output_swapped;
                            }
                        }
                        JoinType::Inner => {
                            if matches!((l_est, r_est), (Some(l), Some(r)) if l < r)
                                && on_filter.is_none()
                            {
                                std::mem::swap(left, right);
                                std::mem::swap(left_keys, right_keys);
                                *build_side = JoinBuildSide::Right;
                                *output_swapped = !*output_swapped;
                            } else if matches!((l_est, r_est), (Some(l), Some(r)) if l < r) {
                                *build_side = JoinBuildSide::Left;
                            } else {
                                *build_side = JoinBuildSide::Right;
                            }
                        }
                        _ => *build_side = JoinBuildSide::Right,
                    }
                    match (l_est, r_est) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    }
                }
            };
            self.est_rows[i] = est;
        }
    }

    pub fn propagate_sinks(&mut self) {
        let n = self.ops.len();
        let mut sinks = vec![JoinSink::OrderedMaterialize; n];
        let mut limits: Vec<Option<usize>> = vec![None; n];
        if n == 0 {
            return;
        }
        sinks[self.root as usize] = JoinSink::StreamChunks;

        for i in (0..n).rev() {
            let parent_sink = sinks[i];
            let parent_limit = limits[i];
            match &mut self.ops[i] {
                FlatPlanOp::Limit {
                    input,
                    limit,
                    offset,
                } => {
                    let inp = *input as usize;
                    if *offset > 0 {
                        sinks[inp] = JoinSink::OrderedMaterialize;
                        limits[inp] = None;
                    } else {
                        sinks[inp] = parent_sink;
                        limits[inp] = *limit;
                    }
                }
                FlatPlanOp::Sort { input, .. } | FlatPlanOp::Distinct { input } => {
                    let inp = *input as usize;
                    sinks[inp] = JoinSink::OrderedMaterialize;
                    limits[inp] = None;
                }
                FlatPlanOp::HashAggregate { input, .. } => {
                    let inp = *input as usize;
                    sinks[inp] = JoinSink::Aggregate;
                    limits[inp] = None;
                }
                FlatPlanOp::Filter { input, .. } => {
                    let inp = *input as usize;
                    sinks[inp] = parent_sink;
                    limits[inp] = None;
                }
                FlatPlanOp::Project { input, .. } => {
                    let inp = *input as usize;
                    sinks[inp] = parent_sink;
                    limits[inp] = parent_limit;
                }
                FlatPlanOp::Join {
                    left,
                    right,
                    on_filter,
                    sink,
                    limit_hint,
                    ..
                } => {
                    *sink = parent_sink;
                    *limit_hint = if on_filter.is_none() && parent_sink == JoinSink::StreamChunks {
                        parent_limit
                    } else {
                        None
                    };
                    sinks[*left as usize] = JoinSink::OrderedMaterialize;
                    limits[*left as usize] = None;
                    sinks[*right as usize] = JoinSink::OrderedMaterialize;
                    limits[*right as usize] = None;
                }
                FlatPlanOp::Scan { .. } | FlatPlanOp::Opaque(_) => {}
            }
        }
    }

    pub fn prune_scan_columns(&mut self) {
        let n = self.ops.len();
        if n == 0 {
            return;
        }
        let mut used: Vec<Option<Vec<u16>>> = vec![None; n];

        for i in (0..n).rev() {
            let cur_used = used[i].take();
            match &self.ops[i] {
                FlatPlanOp::Project { input, exprs, .. } => {
                    let mut needed = Vec::new();
                    match cur_used.as_deref() {
                        Some(cols) => {
                            for &u in cols {
                                if let Some(&eid) = exprs.get(u as usize) {
                                    self.exprs.collect_cols(eid, &mut needed);
                                }
                            }
                        }
                        None => {
                            for &eid in exprs {
                                self.exprs.collect_cols(eid, &mut needed);
                            }
                        }
                    }
                    used[*input as usize] = Some(needed);
                }
                FlatPlanOp::HashAggregate {
                    input,
                    group_exprs,
                    aggs,
                    ..
                } => {
                    let mut needed = Vec::new();
                    for &g in group_exprs {
                        self.exprs.collect_cols(g, &mut needed);
                    }
                    for a in aggs {
                        if let Some(arg) = &a.arg {
                            col_indices_used(arg, &mut needed);
                        }
                    }
                    used[*input as usize] = Some(needed);
                }
                FlatPlanOp::Filter { input, predicate } => {
                    let mut needed = match cur_used {
                        Some(cols) => cols,
                        None => (0..self.output_col_count(*input) as u16).collect(),
                    };
                    self.exprs.collect_cols(*predicate, &mut needed);
                    used[*input as usize] = Some(needed);
                }
                FlatPlanOp::Sort { input, keys } => {
                    let mut needed = match cur_used {
                        Some(cols) => cols,
                        None => (0..self.output_col_count(*input) as u16).collect(),
                    };
                    for k in keys {
                        col_indices_used(&k.expr, &mut needed);
                    }
                    used[*input as usize] = Some(needed);
                }
                FlatPlanOp::Limit { input, .. } => {
                    used[*input as usize] = cur_used;
                }
                FlatPlanOp::Distinct { input } => {
                    used[*input as usize] = None;
                }
                FlatPlanOp::Join {
                    left,
                    right,
                    left_keys,
                    right_keys,
                    on_filter,
                    output_swapped,
                    output_cols,
                    ..
                } => {
                    let left_w = self.output_col_count(*left) as u16;
                    let right_w = self.output_col_count(*right) as u16;
                    let orig_left_w = if *output_swapped { right_w } else { left_w };
                    let mut l_used = Vec::new();
                    let mut r_used = Vec::new();
                    for &k in left_keys {
                        self.exprs.collect_cols(k, &mut l_used);
                    }
                    for &k in right_keys {
                        self.exprs.collect_cols(k, &mut r_used);
                    }
                    let mut map_out_col = |idx: u16| {
                        if !*output_swapped {
                            if idx < left_w {
                                l_used.push(idx);
                            } else {
                                r_used.push(idx - left_w);
                            }
                        } else if idx < orig_left_w {
                            r_used.push(idx);
                        } else {
                            l_used.push(idx - orig_left_w);
                        }
                    };
                    if let Some(f) = *on_filter {
                        let mut f_cols = Vec::new();
                        self.exprs.collect_cols(f, &mut f_cols);
                        for c in f_cols {
                            map_out_col(c);
                        }
                    }
                    match cur_used.as_deref() {
                        Some(cols) => {
                            for &c in cols {
                                map_out_col(c);
                            }
                        }
                        None => {
                            for c in 0..output_cols.len() as u16 {
                                map_out_col(c);
                            }
                        }
                    }
                    used[*left as usize] = Some(l_used);
                    used[*right as usize] = Some(r_used);
                }
                FlatPlanOp::Scan {
                    filter, projection, ..
                } => {
                    let mut cols = Vec::new();
                    if let Some(f) = *filter {
                        self.exprs.collect_cols(f, &mut cols);
                    }
                    match cur_used.as_deref() {
                        Some(u_cols) => {
                            for &u in u_cols {
                                if let Some(&eid) = projection.get(u as usize) {
                                    self.exprs.collect_cols(eid, &mut cols);
                                }
                            }
                        }
                        None => {
                            for &eid in projection {
                                self.exprs.collect_cols(eid, &mut cols);
                            }
                        }
                    }
                    cols.sort_unstable();
                    cols.dedup();
                    if cols.is_empty() {
                        cols.push(0);
                    }
                    if let FlatPlanOp::Scan { needed_cols, .. } = &mut self.ops[i] {
                        *needed_cols = Some(cols);
                    }
                }
                FlatPlanOp::Opaque(_) => {}
            }
        }
    }

    pub fn into_physical(self) -> PhysicalPlan {
        let mut built: Vec<Option<PhysicalPlan>> = vec![None; self.ops.len()];
        for (i, op) in self.ops.iter().enumerate() {
            let p = match op {
                FlatPlanOp::Scan {
                    table_id,
                    bucket_prune,
                    zone_predicates,
                    filter,
                    projection,
                    needed_cols,
                    output_cols,
                } => PhysicalPlan::ParallelTableScan {
                    table_id: *table_id,
                    bucket_prune: bucket_prune
                        .as_ref()
                        .map(|bp| bp.iter().map(|&id| self.exprs.to_bound(id)).collect()),
                    zone_predicates: zone_predicates.clone(),
                    filter: filter.map(|id| self.exprs.to_bound(id)),
                    projection: projection
                        .iter()
                        .map(|&id| self.exprs.to_bound(id))
                        .collect(),
                    needed_cols: needed_cols.clone(),
                    output_cols: output_cols.clone(),
                },
                FlatPlanOp::Join {
                    left,
                    right,
                    colocated,
                    join_type,
                    left_keys,
                    right_keys,
                    on_filter,
                    build_side,
                    sink,
                    output_swapped,
                    limit_hint,
                    output_cols,
                } => {
                    let l = Box::new(built[*left as usize].take().unwrap());
                    let r = Box::new(built[*right as usize].take().unwrap());
                    let lk = left_keys
                        .iter()
                        .map(|&id| self.exprs.to_bound(id))
                        .collect();
                    let rk = right_keys
                        .iter()
                        .map(|&id| self.exprs.to_bound(id))
                        .collect();
                    let of = on_filter.map(|id| self.exprs.to_bound(id));
                    if *colocated {
                        PhysicalPlan::CoLocatedJoin {
                            left: l,
                            right: r,
                            join_type: *join_type,
                            left_keys: lk,
                            right_keys: rk,
                            on_filter: of,
                            build_side: *build_side,
                            sink: *sink,
                            output_swapped: *output_swapped,
                            limit_hint: *limit_hint,
                            output_cols: output_cols.clone(),
                        }
                    } else {
                        PhysicalPlan::HashJoin {
                            left: l,
                            right: r,
                            join_type: *join_type,
                            left_keys: lk,
                            right_keys: rk,
                            on_filter: of,
                            build_side: *build_side,
                            sink: *sink,
                            output_swapped: *output_swapped,
                            limit_hint: *limit_hint,
                            output_cols: output_cols.clone(),
                        }
                    }
                }
                FlatPlanOp::HashAggregate {
                    input,
                    group_exprs,
                    aggs,
                    having,
                    post_proj,
                    output_cols,
                } => PhysicalPlan::HashAggregate {
                    input: Box::new(built[*input as usize].take().unwrap()),
                    group_exprs: group_exprs
                        .iter()
                        .map(|&id| self.exprs.to_bound(id))
                        .collect(),
                    aggs: aggs.clone(),
                    having: having.map(|id| self.exprs.to_bound(id)),
                    post_proj: post_proj
                        .iter()
                        .map(|&id| self.exprs.to_bound(id))
                        .collect(),
                    output_cols: output_cols.clone(),
                },
                FlatPlanOp::Filter { input, predicate } => PhysicalPlan::Filter {
                    input: Box::new(built[*input as usize].take().unwrap()),
                    predicate: self.exprs.to_bound(*predicate),
                },
                FlatPlanOp::Project {
                    input,
                    exprs,
                    output_cols,
                } => PhysicalPlan::Project {
                    input: Box::new(built[*input as usize].take().unwrap()),
                    exprs: exprs.iter().map(|&id| self.exprs.to_bound(id)).collect(),
                    output_cols: output_cols.clone(),
                },
                FlatPlanOp::Distinct { input } => PhysicalPlan::Distinct {
                    input: Box::new(built[*input as usize].take().unwrap()),
                },
                FlatPlanOp::Sort { input, keys } => PhysicalPlan::Sort {
                    input: Box::new(built[*input as usize].take().unwrap()),
                    keys: keys.clone(),
                },
                FlatPlanOp::Limit {
                    input,
                    limit,
                    offset,
                } => PhysicalPlan::Limit {
                    input: Box::new(built[*input as usize].take().unwrap()),
                    limit: *limit,
                    offset: *offset,
                },
                FlatPlanOp::Opaque(p) => p.clone(),
            };
            built[i] = Some(p);
        }
        built[self.root as usize].take().unwrap()
    }
}
