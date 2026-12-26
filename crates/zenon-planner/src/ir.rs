use std::fmt::Write as _;

use zenon_core::vocab::{fast_hash_bytes_asm, keyword_str};
use zenon_core::{AutoIdKind, ColType, IndexId, RowLockClause, TableId, Value};
use zenon_identity::PermMask;

use crate::ast::{
    AggFuncAst, BinOpAst, CopyStmt, CreateIndexStmt, CreateRollupStmt, CreateSnapshotStmt,
    CreateTableStmt, DropIndexStmt, DropTableStmt, IsolationLevel, JoinType, UnaryOpAst,
};
use crate::lexer::{TokenKind, tokenize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParamIdx(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarFuncKind {
    Coalesce,
    Abs,
    Lower,
    Upper,
    Length,
    Snowflake,
    Uuid7,
    Uuid4,
    Ulid,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoundExpr {
    Col {
        idx: u16,
        col_type: ColType,
    },
    Literal(Value),
    Param {
        idx: ParamIdx,
        expected_type: Option<ColType>,
    },
    Binary {
        op: BinOpAst,
        left: Box<BoundExpr>,
        right: Box<BoundExpr>,
    },
    Unary {
        op: UnaryOpAst,
        expr: Box<BoundExpr>,
    },
    IsNull {
        expr: Box<BoundExpr>,
        negated: bool,
    },
    InList {
        expr: Box<BoundExpr>,
        list: Vec<BoundExpr>,
        negated: bool,
    },
    Between {
        expr: Box<BoundExpr>,
        lo: Box<BoundExpr>,
        hi: Box<BoundExpr>,
        negated: bool,
    },
    Like {
        expr: Box<BoundExpr>,
        pattern: Box<BoundExpr>,
        negated: bool,
    },
    Case {
        operand: Option<Box<BoundExpr>>,
        when_then: Vec<(BoundExpr, BoundExpr)>,
        else_expr: Option<Box<BoundExpr>>,
    },
    Cast {
        expr: Box<BoundExpr>,
        target: ColType,
    },
    Aggregate {
        func: AggFuncAst,
        arg: Option<Box<BoundExpr>>,
        distinct: bool,
    },
    ScalarFunc {
        kind: ScalarFuncKind,
        args: Vec<BoundExpr>,
    },
    AutoId(AutoIdKind),
    CteExists {
        cte_idx: u16,
        filter: Option<Box<BoundExpr>>,
        negated: bool,
    },
    CteScalarCount {
        cte_idx: u16,
        filter: Option<Box<BoundExpr>>,
    },
    CteScalarSubquery {
        cte_idx: u16,
        filter: Option<Box<BoundExpr>>,
        proj: Box<BoundExpr>,
        col_type: ColType,
    },
}

impl BoundExpr {
    pub fn inferred_type(&self) -> ColType {
        match self {
            Self::Col { col_type, .. } => *col_type,
            Self::Literal(v) => value_col_type(v),
            Self::Param { expected_type, .. } => expected_type.unwrap_or(ColType::Int64),
            Self::Binary { op, left, right } => match op {
                BinOpAst::Eq
                | BinOpAst::Neq
                | BinOpAst::Lt
                | BinOpAst::Le
                | BinOpAst::Gt
                | BinOpAst::Ge
                | BinOpAst::And
                | BinOpAst::Or => ColType::Bool,
                BinOpAst::Concat => ColType::Text,
                BinOpAst::Add | BinOpAst::Sub | BinOpAst::Mul | BinOpAst::Div | BinOpAst::Mod => {
                    let lt = left.inferred_type();
                    let rt = right.inferred_type();
                    if lt == ColType::Float64 || rt == ColType::Float64 {
                        ColType::Float64
                    } else {
                        ColType::Int64
                    }
                }
            },
            Self::Unary { op, expr } => match op {
                UnaryOpAst::Not => ColType::Bool,
                UnaryOpAst::Neg => expr.inferred_type(),
            },
            Self::IsNull { .. }
            | Self::InList { .. }
            | Self::Between { .. }
            | Self::Like { .. } => ColType::Bool,
            Self::Case {
                when_then,
                else_expr,
                ..
            } => when_then
                .first()
                .map(|(_, r)| r.inferred_type())
                .or_else(|| else_expr.as_ref().map(|e| e.inferred_type()))
                .unwrap_or(ColType::Text),
            Self::Cast { target, .. } => *target,
            Self::Aggregate { func, arg, .. } => match func {
                AggFuncAst::Count => ColType::Int64,
                AggFuncAst::Avg => ColType::Float64,
                AggFuncAst::Sum => match arg.as_ref().map(|a| a.inferred_type()) {
                    Some(ColType::Float64) => ColType::Float64,
                    _ => ColType::Int64,
                },
                AggFuncAst::Min | AggFuncAst::Max => arg
                    .as_ref()
                    .map(|a| a.inferred_type())
                    .unwrap_or(ColType::Int64),
            },
            Self::ScalarFunc { kind, args } => match kind {
                ScalarFuncKind::Coalesce => args
                    .first()
                    .map(Self::inferred_type)
                    .unwrap_or(ColType::Text),
                ScalarFuncKind::Abs => args
                    .first()
                    .map(Self::inferred_type)
                    .unwrap_or(ColType::Int64),
                ScalarFuncKind::Lower | ScalarFuncKind::Upper => ColType::Text,
                ScalarFuncKind::Length | ScalarFuncKind::Snowflake => ColType::Int64,
                ScalarFuncKind::Uuid7 | ScalarFuncKind::Uuid4 => ColType::Uuid,
                ScalarFuncKind::Ulid => ColType::Ulid,
            },
            Self::AutoId(kind) => match kind {
                AutoIdKind::None | AutoIdKind::BigSerial | AutoIdKind::Snowflake => ColType::Int64,
                AutoIdKind::Uuid7 | AutoIdKind::Uuid4 => ColType::Uuid,
                AutoIdKind::Ulid => ColType::Ulid,
            },
            Self::CteExists { .. } => ColType::Bool,
            Self::CteScalarCount { .. } => ColType::Int64,
            Self::CteScalarSubquery { col_type, .. } => *col_type,
        }
    }
}

#[inline]
pub fn value_col_type(v: &Value) -> ColType {
    match v {
        Value::Bool(_) => ColType::Bool,
        Value::Int32(_) => ColType::Int32,
        Value::Int64(_) | Value::Null => ColType::Int64,
        Value::Float64(_) => ColType::Float64,
        Value::Text(_) => ColType::Text,
        Value::Bytes(_) => ColType::Bytes,
        Value::Timestamp(_) => ColType::Timestamp,
        Value::Uuid(_) => ColType::Uuid,
        Value::Jsonb(_) => ColType::Jsonb,
        Value::Ulid(_) => ColType::Ulid,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCol {
    pub name: String,
    pub col_type: ColType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneOp {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
    Between,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ZonePredicate {
    pub col_idx: u16,
    pub op: ZoneOp,
    pub val: BoundExpr,
    pub hi_val: Option<BoundExpr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PreAggSpec {
    pub func: AggFuncAst,
    pub col_idx: Option<u16>,
    pub col_type: ColType,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AggSpec {
    pub func: AggFuncAst,
    pub arg: Option<BoundExpr>,
    pub distinct: bool,
    pub col_type: ColType,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SortKey {
    pub expr: BoundExpr,
    pub desc: bool,
    pub nulls_first: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CtePlan {
    pub name: String,
    pub plan: PhysicalPlan,
    pub output_cols: Vec<OutputCol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CteGuard {
    Always,
    RequiresNonEmpty(u16),
    RequiresEmpty(u16),
}

#[derive(Debug, Clone, PartialEq)]
pub enum WriteCteStepKind {
    InsertValues {
        table_id: TableId,
        col_indices: Vec<u16>,
        rows: Vec<Vec<BoundExpr>>,
        on_conflict: Option<BoundOnConflict>,
        returning: Vec<BoundExpr>,
    },
    InsertFromCte {
        table_id: TableId,
        src_cte_idx: u16,
        col_indices: Vec<u16>,
        select_exprs: Vec<BoundExpr>,
        filter: Option<BoundExpr>,
        auto_cols: Vec<(u16, AutoIdKind)>,
        on_conflict: Option<BoundOnConflict>,
        returning: Vec<BoundExpr>,
    },
    InsertSelectConst {
        table_id: TableId,
        col_indices: Vec<u16>,
        row_exprs: Vec<BoundExpr>,
        filter: Option<BoundExpr>,
        on_conflict: Option<BoundOnConflict>,
        returning: Vec<BoundExpr>,
    },
    InsertFromQuery {
        table_id: TableId,
        col_indices: Vec<u16>,
        auto_cols: Vec<(u16, AutoIdKind)>,
        input: Box<PhysicalPlan>,
        on_conflict: Option<BoundOnConflict>,
        returning: Vec<BoundExpr>,
    },
    Update {
        table_id: TableId,
        from_cte_idx: Option<u16>,
        assignments: Vec<(u16, BoundExpr)>,
        filter: Option<BoundExpr>,
        pk_lookup: Option<Vec<BoundExpr>>,
        returning: Vec<BoundExpr>,
    },
    Delete {
        table_id: TableId,
        filter: Option<BoundExpr>,
        pk_lookup: Option<Vec<BoundExpr>>,
        returning: Vec<BoundExpr>,
    },
    SelectCte {
        plan: Box<PhysicalPlan>,
    },
    BoxPop {
        box_name: String,
        limit: usize,
    },
    BoxClaim {
        box_name: String,
        limit: usize,
        lease_ms: u64,
    },
    BoxPushFromCte {
        box_name: String,
        src_cte_idx: u16,
        key_expr: BoundExpr,
        payload_expr: BoundExpr,
    },
}

pub fn box_record_output_cols() -> Vec<OutputCol> {
    vec![
        OutputCol {
            name: "seq".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "key".into(),
            col_type: ColType::Bytes,
        },
        OutputCol {
            name: "payload".into(),
            col_type: ColType::Bytes,
        },
        OutputCol {
            name: "source_table".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "op".into(),
            col_type: ColType::Text,
        },
        OutputCol {
            name: "created_at".into(),
            col_type: ColType::Timestamp,
        },
    ]
}

pub fn box_record_json_output_cols() -> Vec<OutputCol> {
    vec![
        OutputCol {
            name: "seq".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "key".into(),
            col_type: ColType::Text,
        },
        OutputCol {
            name: "payload_json".into(),
            col_type: ColType::Text,
        },
        OutputCol {
            name: "source_table".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "op".into(),
            col_type: ColType::Text,
        },
        OutputCol {
            name: "created_at".into(),
            col_type: ColType::Timestamp,
        },
    ]
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoxOpPlan {
    Push {
        box_name: String,
        key_expr: BoundExpr,
        payload_expr: BoundExpr,
        output_cols: Vec<OutputCol>,
    },
    Claim {
        box_name: String,
        limit: usize,
        lease_ms: u64,
        output_cols: Vec<OutputCol>,
    },
    Ack {
        box_name: String,
        seqs: Vec<u64>,
    },
    Pop {
        box_name: String,
        limit: usize,
        output_cols: Vec<OutputCol>,
    },
    Peek {
        box_name: String,
        limit: usize,
        as_json: bool,
        output_cols: Vec<OutputCol>,
    },
}

impl BoxOpPlan {
    #[inline]
    pub fn output_cols(&self) -> &[OutputCol] {
        match self {
            Self::Push { output_cols, .. }
            | Self::Claim { output_cols, .. }
            | Self::Pop { output_cols, .. }
            | Self::Peek { output_cols, .. } => output_cols,
            Self::Ack { .. } => &[],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuterDmlKind {
    Insert,
    Update,
    Delete,
    BoxOp,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteCteStep {
    pub cte_idx: u16,
    pub cte_name: String,
    pub guard: CteGuard,
    pub micro_hash: u64,
    pub kind: WriteCteStepKind,
    pub output_cols: Vec<OutputCol>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteCteFinal {
    pub plan: Box<PhysicalPlan>,
    pub output_cols: Vec<OutputCol>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteCtePipeline {
    pub steps: Vec<WriteCteStep>,
    pub final_query: WriteCteFinal,
    pub required_perms: Vec<(TableId, PermMask)>,
    pub output_cols: Vec<OutputCol>,
    pub micro_cache_hits: u32,
    pub outer_dml: Option<OuterDmlKind>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoundOnConflict {
    DoNothing,
    DoUpdate { assignments: Vec<(u16, BoundExpr)> },
}

#[derive(Debug, Clone, PartialEq)]
pub enum DdlPlan {
    CreateTable(CreateTableStmt),
    DropTable(DropTableStmt),
    CreateIndex(CreateIndexStmt),
    DropIndex(DropIndexStmt),
    CreateRollup(CreateRollupStmt),
    CreateSnapshot(CreateSnapshotStmt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxControlPlan {
    Begin { isolation: Option<IsolationLevel> },
    Commit,
    Rollback,
    Set { key: String, value: String },
    Show { key: String },
    Copy(CopyStmt),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinBuildSide {
    Right,
    Left,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinSink {
    StreamChunks,
    Aggregate,
    OrderedMaterialize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PhysicalPlan {
    Values {
        rows: Vec<Vec<BoundExpr>>,
        output_cols: Vec<OutputCol>,
    },
    PreAggregateShortcut {
        table_id: TableId,
        aggs: Vec<PreAggSpec>,
        output_cols: Vec<OutputCol>,
    },
    PkPointLookup {
        table_id: TableId,
        key_exprs: Vec<BoundExpr>,
        residual_filter: Option<BoundExpr>,
        projection: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    IndexLookup {
        table_id: TableId,
        index_id: IndexId,
        is_local: bool,
        bucket_prune: Option<Vec<BoundExpr>>,
        key_exprs: Vec<BoundExpr>,
        residual_filter: Option<BoundExpr>,
        projection: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    ParallelTableScan {
        table_id: TableId,
        bucket_prune: Option<Vec<BoundExpr>>,
        zone_predicates: Vec<ZonePredicate>,
        filter: Option<BoundExpr>,
        projection: Vec<BoundExpr>,
        needed_cols: Option<Vec<u16>>,
        output_cols: Vec<OutputCol>,
    },
    WithCte {
        ctes: Vec<CtePlan>,
        main: Box<PhysicalPlan>,
        output_cols: Vec<OutputCol>,
    },
    CteScan {
        cte_idx: u16,
        filter: Option<BoundExpr>,
        projection: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    HashJoin {
        left: Box<PhysicalPlan>,
        right: Box<PhysicalPlan>,
        join_type: JoinType,
        left_keys: Vec<BoundExpr>,
        right_keys: Vec<BoundExpr>,
        on_filter: Option<BoundExpr>,
        build_side: JoinBuildSide,
        sink: JoinSink,
        output_swapped: bool,
        limit_hint: Option<usize>,
        output_cols: Vec<OutputCol>,
    },
    CoLocatedJoin {
        left: Box<PhysicalPlan>,
        right: Box<PhysicalPlan>,
        join_type: JoinType,
        left_keys: Vec<BoundExpr>,
        right_keys: Vec<BoundExpr>,
        on_filter: Option<BoundExpr>,
        build_side: JoinBuildSide,
        sink: JoinSink,
        output_swapped: bool,
        limit_hint: Option<usize>,
        output_cols: Vec<OutputCol>,
    },
    HashAggregate {
        input: Box<PhysicalPlan>,
        group_exprs: Vec<BoundExpr>,
        aggs: Vec<AggSpec>,
        having: Option<BoundExpr>,
        post_proj: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    Filter {
        input: Box<PhysicalPlan>,
        predicate: BoundExpr,
    },
    Project {
        input: Box<PhysicalPlan>,
        exprs: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    Distinct {
        input: Box<PhysicalPlan>,
    },
    Sort {
        input: Box<PhysicalPlan>,
        keys: Vec<SortKey>,
    },
    Limit {
        input: Box<PhysicalPlan>,
        limit: Option<usize>,
        offset: usize,
    },
    RowLock {
        input: Box<PhysicalPlan>,
        table_id: TableId,
        lock: RowLockClause,
        pk_offset: usize,
        pk_len: usize,
        limit: Option<usize>,
        offset: usize,
        output_cols: Vec<OutputCol>,
    },
    DmlInsert {
        table_id: TableId,
        col_indices: Vec<u16>,
        rows: Vec<Vec<BoundExpr>>,
        on_conflict: Option<BoundOnConflict>,
        returning: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    DmlUpdate {
        table_id: TableId,
        assignments: Vec<(u16, BoundExpr)>,
        filter: Option<BoundExpr>,
        pk_lookup: Option<Vec<BoundExpr>>,
        returning: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    DmlDelete {
        table_id: TableId,
        filter: Option<BoundExpr>,
        pk_lookup: Option<Vec<BoundExpr>>,
        returning: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    WriteCtePipeline(WriteCtePipeline),
    BoxOp(BoxOpPlan),
    Ddl(DdlPlan),
    TxControl(TxControlPlan),
    Explain {
        analyze: bool,
        perf: bool,
        inner: Box<PhysicalPlan>,
        output_cols: Vec<OutputCol>,
    },
}

impl PhysicalPlan {
    pub fn output_cols(&self) -> &[OutputCol] {
        match self {
            Self::Values { output_cols, .. }
            | Self::PreAggregateShortcut { output_cols, .. }
            | Self::PkPointLookup { output_cols, .. }
            | Self::IndexLookup { output_cols, .. }
            | Self::ParallelTableScan { output_cols, .. }
            | Self::WithCte { output_cols, .. }
            | Self::CteScan { output_cols, .. }
            | Self::HashJoin { output_cols, .. }
            | Self::CoLocatedJoin { output_cols, .. }
            | Self::HashAggregate { output_cols, .. }
            | Self::Project { output_cols, .. }
            | Self::RowLock { output_cols, .. }
            | Self::DmlInsert { output_cols, .. }
            | Self::DmlUpdate { output_cols, .. }
            | Self::DmlDelete { output_cols, .. }
            | Self::Explain { output_cols, .. } => output_cols,
            Self::WriteCtePipeline(pipe) => &pipe.output_cols,
            Self::BoxOp(op) => op.output_cols(),
            Self::Filter { input, .. }
            | Self::Distinct { input }
            | Self::Sort { input, .. }
            | Self::Limit { input, .. } => input.output_cols(),
            Self::Ddl(_) | Self::TxControl(_) => &[],
        }
    }
}

pub fn format_explain(plan: &PhysicalPlan) -> Vec<String> {
    let mut lines = Vec::new();
    fmt_plan_node(plan, 0, &mut lines);
    lines
}

fn fmt_plan_node(plan: &PhysicalPlan, depth: usize, out: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match plan {
        PhysicalPlan::Values { rows, .. } => {
            out.push(format!("{indent}Values (rows={})", rows.len()));
        }
        PhysicalPlan::PreAggregateShortcut { table_id, aggs, .. } => {
            out.push(format!(
                "{indent}PreAggregateShortcut [O(1) Cold-PAX] (table_id={}, aggs={})",
                table_id.0,
                aggs.len()
            ));
        }
        PhysicalPlan::PkPointLookup {
            table_id,
            residual_filter,
            ..
        } => {
            out.push(format!(
                "{indent}PkPointLookup [Single-Tablet Fast Path] (table_id={}, residual={})",
                table_id.0,
                residual_filter.is_some()
            ));
        }
        PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            residual_filter,
            ..
        } => {
            let kind = if *is_local { "LOCAL" } else { "GLOBAL" };
            out.push(format!(
                "{indent}IndexLookup [{kind}] (table_id={}, index_id={}, bucket_prune={}, residual={})",
                table_id.0,
                index_id.0,
                bucket_prune.is_some(),
                residual_filter.is_some()
            ));
        }
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            needed_cols,
            ..
        } => {
            let mut line = format!(
                "{indent}ParallelTableScan [Morsel+AVX2] (table_id={}, bucket_prune={}, zone_preds={}, filter={}",
                table_id.0,
                bucket_prune.is_some(),
                zone_predicates.len(),
                filter.is_some()
            );
            if let Some(cols) = needed_cols {
                let _ = write!(line, ", cols={}", cols.len());
            }
            line.push(')');
            out.push(line);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            out.push(format!("{indent}WithCte (count={})", ctes.len()));
            for cte in ctes {
                out.push(format!("{indent}  CTE {}", cte.name));
                fmt_plan_node(&cte.plan, depth + 2, out);
            }
            fmt_plan_node(main, depth + 1, out);
        }
        PhysicalPlan::CteScan {
            cte_idx, filter, ..
        } => {
            out.push(format!(
                "{indent}CteScan (cte_idx={}, filter={})",
                cte_idx,
                filter.is_some()
            ));
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            join_type,
            left_keys,
            build_side,
            sink,
            output_swapped,
            limit_hint,
            ..
        } => {
            let mut line = format!(
                "{indent}HashJoin ({join_type:?}, keys={}, build={build_side:?}, sink={sink:?}",
                left_keys.len()
            );
            if *output_swapped {
                line.push_str(", swapped=true");
            }
            if let Some(n) = limit_hint {
                let _ = write!(line, ", limit={n}");
            }
            line.push(')');
            out.push(line);
            fmt_plan_node(left, depth + 1, out);
            fmt_plan_node(right, depth + 1, out);
        }
        PhysicalPlan::CoLocatedJoin {
            left,
            right,
            join_type,
            left_keys,
            build_side,
            sink,
            output_swapped,
            limit_hint,
            ..
        } => {
            let mut line = format!(
                "{indent}CoLocatedJoin [Partition-Aligned] ({join_type:?}, keys={}, build={build_side:?}, sink={sink:?}",
                left_keys.len()
            );
            if *output_swapped {
                line.push_str(", swapped=true");
            }
            if let Some(n) = limit_hint {
                let _ = write!(line, ", limit={n}");
            }
            line.push(')');
            out.push(line);
            fmt_plan_node(left, depth + 1, out);
            fmt_plan_node(right, depth + 1, out);
        }
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            ..
        } => {
            out.push(format!(
                "{indent}HashAggregate (groups={}, aggs={}, having={})",
                group_exprs.len(),
                aggs.len(),
                having.is_some()
            ));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Filter { input, .. } => {
            out.push(format!("{indent}Filter"));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            out.push(format!("{indent}Project (cols={})", exprs.len()));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Distinct { input } => {
            out.push(format!("{indent}Distinct"));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Sort { input, keys } => {
            out.push(format!("{indent}Sort (keys={})", keys.len()));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            out.push(format!("{indent}Limit (limit={limit:?}, offset={offset})"));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::RowLock {
            input,
            table_id,
            lock,
            limit,
            offset,
            ..
        } => {
            out.push(format!(
                "{indent}RowLock (table_id={}, mode={:?}, policy={:?}, limit={limit:?}, offset={offset})",
                table_id.0, lock.mode, lock.policy
            ));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::DmlInsert {
            table_id,
            rows,
            on_conflict,
            ..
        } => {
            out.push(format!(
                "{indent}DmlInsert (table_id={}, rows={}, on_conflict={})",
                table_id.0,
                rows.len(),
                on_conflict.is_some()
            ));
        }
        PhysicalPlan::DmlUpdate {
            table_id,
            pk_lookup,
            ..
        } => {
            out.push(format!(
                "{indent}DmlUpdate (table_id={}, pk_fast_path={})",
                table_id.0,
                pk_lookup.is_some()
            ));
        }
        PhysicalPlan::DmlDelete {
            table_id,
            pk_lookup,
            ..
        } => {
            out.push(format!(
                "{indent}DmlDelete (table_id={}, pk_fast_path={})",
                table_id.0,
                pk_lookup.is_some()
            ));
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            out.push(format!(
                "{indent}WriteCtePipeline (steps={}, perms={}, micro_cache_hits={})",
                pipe.steps.len(),
                pipe.required_perms.len(),
                pipe.micro_cache_hits
            ));
            for step in &pipe.steps {
                out.push(format!(
                    "{indent}  Step[{}] {} guard={:?} hash={:#018x}",
                    step.cte_idx, step.cte_name, step.guard, step.micro_hash
                ));
            }
            fmt_plan_node(&pipe.final_query.plan, depth + 1, out);
        }
        PhysicalPlan::BoxOp(op) => match op {
            BoxOpPlan::Push { box_name, .. } => {
                out.push(format!("{indent}BoxOp::Push (box={box_name})"));
            }
            BoxOpPlan::Claim {
                box_name,
                limit,
                lease_ms,
                ..
            } => {
                out.push(format!(
                    "{indent}BoxOp::Claim (box={box_name}, limit={limit}, lease_ms={lease_ms})"
                ));
            }
            BoxOpPlan::Ack { box_name, seqs } => {
                out.push(format!(
                    "{indent}BoxOp::Ack (box={box_name}, seqs={})",
                    seqs.len()
                ));
            }
            BoxOpPlan::Pop {
                box_name, limit, ..
            } => {
                out.push(format!(
                    "{indent}BoxOp::Pop (box={box_name}, limit={limit})"
                ));
            }
            BoxOpPlan::Peek {
                box_name,
                limit,
                as_json,
                ..
            } => {
                out.push(format!(
                    "{indent}BoxOp::Peek (box={box_name}, limit={limit}, as_json={as_json})"
                ));
            }
        },
        PhysicalPlan::Ddl(d) => out.push(format!("{indent}Ddl ({d:?})")),
        PhysicalPlan::TxControl(t) => out.push(format!("{indent}TxControl ({t:?})")),
        PhysicalPlan::Explain {
            analyze,
            perf,
            inner,
            ..
        } => {
            out.push(format!("{indent}Explain (analyze={analyze}, perf={perf})"));
            fmt_plan_node(inner, depth + 1, out);
        }
    }
}

pub fn normalize_sql_fingerprint(sql: &str) -> String {
    let Ok(tokens) = tokenize(sql) else {
        return sql.trim().to_ascii_lowercase();
    };
    let mut out = String::with_capacity(sql.len());
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok.kind, TokenKind::Eof | TokenKind::Semicolon) {
            break;
        }
        if idx > 0 {
            out.push(' ');
        }
        match &tok.kind {
            TokenKind::Keyword(kw) => out.push_str(keyword_str(*kw)),
            TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => out.push_str(s),
            TokenKind::IntLit(_) | TokenKind::FloatLit(_) | TokenKind::StringLit(_) => {
                out.push('?');
            }
            TokenKind::Param(p) => {
                let _ = write!(out, "${p}");
            }
            TokenKind::Eq => out.push('='),
            TokenKind::Neq => out.push_str("!="),
            TokenKind::Lt => out.push('<'),
            TokenKind::Le => out.push_str("<="),
            TokenKind::Gt => out.push('>'),
            TokenKind::Ge => out.push_str(">="),
            TokenKind::Plus => out.push('+'),
            TokenKind::Minus => out.push('-'),
            TokenKind::Star => out.push('*'),
            TokenKind::Slash => out.push('/'),
            TokenKind::Percent => out.push('%'),
            TokenKind::Concat => out.push_str("||"),
            TokenKind::DoubleColon => out.push_str("::"),
            TokenKind::LParen => out.push('('),
            TokenKind::RParen => out.push(')'),
            TokenKind::Comma => out.push(','),
            TokenKind::Dot => out.push('.'),
            TokenKind::Semicolon | TokenKind::Eof => {}
        }
    }
    out
}

pub fn sql_fingerprint_hash(sql: &str) -> u64 {
    let fp = normalize_sql_fingerprint(sql);
    fast_hash_bytes_asm(fp.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardRoutingHint {
    FixedHash(u64),
    ParamSingleI64(u16),
    ParamSingleBytes(u16),
    MultiShard,
}

impl PhysicalPlan {
    pub fn shard_routing_hint(&self) -> ShardRoutingHint {
        match self {
            Self::PkPointLookup { key_exprs, .. } if key_exprs.len() == 1 => {
                extract_single_expr_hint(&key_exprs[0])
            }
            Self::IndexLookup {
                bucket_prune: Some(exprs),
                ..
            }
            | Self::ParallelTableScan {
                bucket_prune: Some(exprs),
                ..
            } if exprs.len() == 1 => extract_single_expr_hint(&exprs[0]),
            Self::DmlInsert { rows, .. } if rows.len() == 1 && !rows[0].is_empty() => {
                extract_single_expr_hint(&rows[0][0])
            }
            Self::Project { input, .. }
            | Self::Filter { input, .. }
            | Self::Limit { input, .. }
            | Self::Sort { input, .. }
            | Self::RowLock { input, .. } => input.shard_routing_hint(),
            _ => ShardRoutingHint::MultiShard,
        }
    }
}

fn extract_single_expr_hint(expr: &BoundExpr) -> ShardRoutingHint {
    match expr {
        BoundExpr::Literal(Value::Int64(v)) | BoundExpr::Literal(Value::Timestamp(v)) => {
            ShardRoutingHint::FixedHash(zenon_core::wyhash_u64(*v as u64))
        }
        BoundExpr::Literal(Value::Int32(v)) => {
            ShardRoutingHint::FixedHash(zenon_core::wyhash_u64(*v as i64 as u64))
        }
        BoundExpr::Literal(Value::Text(s)) => {
            ShardRoutingHint::FixedHash(zenon_core::wyhash_bytes(s.as_bytes()))
        }
        BoundExpr::Literal(Value::Bytes(b)) => {
            ShardRoutingHint::FixedHash(zenon_core::wyhash_bytes(b))
        }
        BoundExpr::Literal(Value::Uuid(u)) | BoundExpr::Literal(Value::Ulid(u)) => {
            ShardRoutingHint::FixedHash(zenon_core::wyhash_bytes(u))
        }
        BoundExpr::Param {
            idx,
            expected_type: Some(ColType::Int64 | ColType::Int32 | ColType::Timestamp),
        } => ShardRoutingHint::ParamSingleI64(idx.0),
        BoundExpr::Param { idx, .. } => ShardRoutingHint::ParamSingleBytes(idx.0),
        _ => ShardRoutingHint::MultiShard,
    }
}

#[inline]
pub fn resolve_shard_hint(
    hint: ShardRoutingHint,
    params: &[Value],
    ns_shards: u16,
) -> Option<u16> {
    if ns_shards <= 1 {
        return Some(0);
    }
    match hint {
        ShardRoutingHint::FixedHash(h) => Some(zenon_core::fast_range_u16(h, ns_shards)),
        ShardRoutingHint::ParamSingleI64(idx) => {
            let v = params.get(idx as usize)?.as_i64()?;
            Some(zenon_core::shard_for_u64(v as u64, ns_shards))
        }
        ShardRoutingHint::ParamSingleBytes(idx) => match params.get(idx as usize)? {
            Value::Int64(v) | Value::Timestamp(v) => {
                Some(zenon_core::shard_for_u64(*v as u64, ns_shards))
            }
            Value::Int32(v) => Some(zenon_core::shard_for_u64(*v as i64 as u64, ns_shards)),
            Value::Text(s) => Some(zenon_core::shard_for_bytes(s.as_bytes(), ns_shards)),
            Value::Bytes(b) => Some(zenon_core::shard_for_bytes(b, ns_shards)),
            Value::Uuid(u) | Value::Ulid(u) => Some(zenon_core::shard_for_bytes(u, ns_shards)),
            _ => None,
        },
        ShardRoutingHint::MultiShard => None,
    }
}

#[inline(never)]
pub fn resolve_shard_hint_asm(
    hint: ShardRoutingHint,
    params: &[Value],
    ns_shards: u16,
) -> Option<u16> {
    resolve_shard_hint(hint, params, ns_shards)
}

#[derive(Debug, Clone)]
pub struct CompiledPlan {
    pub fingerprint: String,
    pub plan: PhysicalPlan,
    pub output_cols: Vec<OutputCol>,
    pub batch_pipeline: Option<crate::pipeline::BatchPipelinePlan>,
}

pub use crate::planner::PlanCache;
