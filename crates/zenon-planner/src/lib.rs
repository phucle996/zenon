pub mod ast;
pub mod flat_ir;
pub mod ir;
pub mod lexer;
pub mod parser;
pub mod pipeline;
pub mod planner;
pub mod program;
pub mod scatter;

pub use ast::{
    AggFuncAst, AlterNamespaceAction, BinOpAst, BoxOpStmt, BoxRuleActionAst, BoxRuleTriggerAst,
    ColumnDefAst, CopyDirection, CopyStmt, CreateBoxRuleStmt, CreateBoxStmt, CreateIndexStmt,
    CreateNamespaceStmt, CreateRoleStmt, CreateRollupStmt, CreateSnapshotStmt, CreateTableStmt,
    CreateUserStmt, CteBody, CteDef, DeleteStmt, DropIndexStmt, DropRoleStmt, DropTableStmt, Expr,
    GrantRevokeStmt, InsertSource, InsertStmt, IsolationLevel, JoinClause, JoinType, LiteralAst,
    OnConflictAction, OnConflictClause, OrderByItem, PartitionSpec, QueryStmt, RollupAggAst,
    SelectItem, Statement, TableRef, UnaryOpAst, UpdateStmt,
};
pub use flat_ir::{ExprId, FlatExprArena, FlatExprNode, FlatPlanArena, FlatPlanOp, PlanId};
pub use ir::{
    AggSpec, BoundExpr, BoundOnConflict, BoxOpPlan, CompiledPlan, CteGuard, CtePlan, DdlPlan,
    JoinBuildSide, JoinSink, OuterDmlKind, OutputCol, ParamIdx, PhysicalPlan, PlanCache,
    PreAggSpec, ScalarFuncKind, ShardRoutingHint, SortKey, TxControlPlan, WriteCteFinal,
    WriteCtePipeline, WriteCteStep, WriteCteStepKind, ZoneOp, ZonePredicate,
    box_record_json_output_cols, box_record_output_cols, format_explain, normalize_sql_fingerprint,
    resolve_shard_hint, resolve_shard_hint_asm, sql_fingerprint_hash, value_col_type,
};
pub use lexer::{Keyword, Token, TokenKind, lookup_keyword, tokenize};
pub use parser::{parse_multi, parse_sql};
pub use pipeline::{
    BatchPipelinePlan, BuildTableSpec, FinalizeOp, FlatAggOp, FlatGroupAggSpec, PROBE_OP_EXISTS,
    PROBE_OP_MATCH_ONLY, PROBE_OP_NOT_EXISTS, PROBE_OP_PRESERVE_PROBE, ScanTaskSpec, WorkerBatchOp,
    compile_batch_pipeline,
};
pub use planner::{
    CatalogProvider, DEFAULT_MICRO_CACHE_CAP, MicroPlanCache, MicroPlanCacheStats,
    compute_micro_query_hash, plan_sql, plan_sql_cached, plan_sql_cached_arc, plan_statement,
    plan_statement_with_micro_cache, required_permission, required_permissions,
};
pub use program::{
    CompiledProgram, DmlWriteKind, OpCode, TxPlanKind, compile_plan, compile_sql, primary_table_id,
};
pub use scatter::{
    CHUNK_MAX_BYTES, DEFAULT_INITIAL_CREDITS, GatherMerger, GatherPlan, PartialAggState,
    PartialGroupEntry, ScatterTask, chunk_rows, estimate_row_bytes, plan_gather,
    plan_scatter_tasks,
};

#[cfg(test)]
mod tests;
