use zenon_core::{AutoIdKind, ColType, IndexId, RowLockClause, TableId, Value};
use zenon_identity::PermMask;

use crate::sql::ast::{
    AggFuncAst, AlterTableStmt, BinOpAst, CopyStmt, CreateIndexStmt, CreateRollupStmt,
    CreateSnapshotStmt, CreateTableStmt, DropIndexStmt, DropTableStmt, IsolationLevel, JoinType,
    UnaryOpAst,
};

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
            Self::Literal(v) => v.col_type().unwrap_or(ColType::Int64),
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
                    match (lt, rt) {
                        (ColType::Decimal128(sa), ColType::Decimal128(sb))
                        | (ColType::Decimal128(sa), ColType::Decimal64(sb))
                        | (ColType::Decimal64(sa), ColType::Decimal128(sb)) => {
                            ColType::Decimal128(sa.max(sb))
                        }
                        (ColType::Decimal128(s), _) | (_, ColType::Decimal128(s)) => {
                            ColType::Decimal128(s)
                        }
                        (ColType::Decimal64(sa), ColType::Decimal64(sb)) => {
                            ColType::Decimal64(sa.max(sb))
                        }
                        (ColType::Decimal64(s), ColType::Float64)
                        | (ColType::Float64, ColType::Decimal64(s)) => ColType::Decimal64(s),
                        (ColType::Decimal64(s), _) | (_, ColType::Decimal64(s)) => {
                            ColType::Decimal64(s)
                        }
                        (ColType::Float64, _) | (_, ColType::Float64) => ColType::Float64,
                        _ => ColType::Int64,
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
                    Some(ColType::Decimal64(s) | ColType::Decimal128(s)) => ColType::Decimal128(s),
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
        access: DmlAccessPath,
        returning: Vec<BoundExpr>,
    },
    Delete {
        table_id: TableId,
        filter: Option<BoundExpr>,
        access: DmlAccessPath,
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
pub struct BoundRangeBound {
    pub expr: BoundExpr,
    pub inclusive: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IndexRangePlan {
    pub col_idx: u16,
    pub col_type: ColType,
    pub lower: Option<BoundRangeBound>,
    pub upper: Option<BoundRangeBound>,
    pub like_prefix: Option<String>,
    pub in_list: Vec<BoundExpr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PkMultiKey {
    pub prefix_exprs: Vec<BoundExpr>,
    pub in_exprs: Vec<BoundExpr>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DmlAccessPath {
    FullScan,
    PkPoint(Vec<BoundExpr>),
    PkMulti(Box<PkMultiKey>),
    Index(Box<DmlIndexScan>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct DmlIndexScan {
    pub index_id: IndexId,
    pub is_local: bool,
    pub bucket_prune: Option<Vec<BoundExpr>>,
    pub key_exprs: Vec<BoundExpr>,
    pub range: Option<IndexRangePlan>,
    pub residual_filter: Option<BoundExpr>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BoundOnConflict {
    DoNothing {
        target_cols: Vec<u16>,
    },
    DoUpdate {
        target_cols: Vec<u16>,
        assignments: Vec<(u16, BoundExpr)>,
        filter: Option<BoundExpr>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum DdlPlan {
    CreateTable(CreateTableStmt),
    AlterTable(AlterTableStmt),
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
    Savepoint(String),
    RollbackToSavepoint(String),
    ReleaseSavepoint(String),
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
        col_mask: u64,
        output_cols: Vec<OutputCol>,
    },
    PkMultiLookup {
        table_id: TableId,
        prefix_exprs: Vec<BoundExpr>,
        in_exprs: Vec<BoundExpr>,
        residual_filter: Option<BoundExpr>,
        projection: Vec<BoundExpr>,
        col_mask: u64,
        output_cols: Vec<OutputCol>,
    },
    IndexLookup {
        table_id: TableId,
        index_id: IndexId,
        is_local: bool,
        bucket_prune: Option<Vec<BoundExpr>>,
        key_exprs: Vec<BoundExpr>,
        range: Option<IndexRangePlan>,
        reverse: bool,
        limit_hint: Option<usize>,
        residual_filter: Option<BoundExpr>,
        projection: Vec<BoundExpr>,
        col_mask: u64,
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
        access: DmlAccessPath,
        returning: Vec<BoundExpr>,
        output_cols: Vec<OutputCol>,
    },
    DmlDelete {
        table_id: TableId,
        filter: Option<BoundExpr>,
        access: DmlAccessPath,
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
            | Self::PkMultiLookup { output_cols, .. }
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

#[derive(Debug, Clone)]
pub struct CompiledPlan {
    pub fingerprint: String,
    pub schema_epoch: u64,
    pub plan: PhysicalPlan,
    pub output_cols: Vec<OutputCol>,
    pub batch_pipeline: Option<super::pipeline::BatchPipelinePlan>,
    pub jit_filter: Option<std::sync::Arc<crate::jit::CompiledFilterJit>>,
    pub sub_task: zenon_core::SubTaskDesc,
    pub can_stream_chunks: bool,
}
