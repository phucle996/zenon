pub mod ast;
pub mod explain;
pub mod fingerprint;
pub mod ir;
pub mod jit;
pub mod lexer;
pub mod parser;
pub mod pipeline;
pub mod planner;
pub mod program;
pub mod scatter;
pub mod task;

pub use ast::{
    AggFuncAst, AlterNamespaceAction, AlterTableAction, AlterTableStmt, BinOpAst, BoxOpStmt,
    BoxRuleActionAst, BoxRuleTriggerAst, ColumnDefAst, CopyDirection, CopyStmt, CreateBoxRuleStmt,
    CreateBoxStmt, CreateIndexStmt, CreateNamespaceStmt, CreateRoleStmt, CreateRollupStmt,
    CreateSnapshotStmt, CreateTableStmt, CreateUserStmt, CteBody, CteDef, DeleteStmt,
    DropIndexStmt, DropRoleStmt, DropTableStmt, Expr, GrantRevokeStmt, IndexColumnAst,
    InsertSource, InsertStmt, IsolationLevel, JoinClause, JoinType, LiteralAst, OnConflictAction,
    OnConflictClause, OrderByItem, PartitionSpec, QueryStmt, RollupAggAst, SelectItem, Statement,
    TableRef, UnaryOpAst, UpdateStmt,
};
pub use explain::format_explain;
pub use fingerprint::{normalize_sql_fingerprint, sql_fingerprint_hash};
pub use ir::{
    AggSpec, BoundExpr, BoundOnConflict, BoundRangeBound, BoxOpPlan, CompiledPlan, CteGuard,
    CtePlan, DdlPlan, DmlAccessPath, DmlIndexScan, IndexRangePlan, JoinBuildSide, JoinSink,
    OuterDmlKind, OutputCol, ParamIdx, PhysicalPlan, PkMultiKey, PlanCache, PreAggSpec,
    ScalarFuncKind, SortKey, TxControlPlan, WriteCteFinal, WriteCtePipeline, WriteCteStep,
    WriteCteStepKind, ZoneOp, ZonePredicate, box_record_json_output_cols, box_record_output_cols,
};
pub use jit::{
    CompiledFilterJit, JitFilterFn, JitPlanMeta, MAX_JIT_COLS, MAX_JIT_PARAMS, compile_filter_jit,
    compile_plan_filter_jit,
};
pub use lexer::{
    Keyword, SqlFirstKeyword, Token, TokenKind, classify_first_keyword, is_control_or_meta_sql,
    lookup_keyword, tokenize,
};
pub use parser::{parse_multi, parse_sql};
pub use pipeline::{
    BatchPipelinePlan, BuildTableSpec, FinalizeOp, FlatAggOp, FlatGroupAggSpec, PROBE_OP_EXISTS,
    PROBE_OP_MATCH_ONLY, PROBE_OP_NOT_EXISTS, PROBE_OP_PRESERVE_PROBE, ScanTaskSpec, WorkerBatchOp,
    compile_batch_pipeline,
};
pub use planner::{
    CatalogProvider, DEFAULT_MICRO_CACHE_CAP, MicroPlanCache, MicroPlanCacheStats,
    compile_check_constraint, compile_default_literal, compile_index_predicate,
    compute_micro_query_hash, plan_sql, plan_sql_cached, plan_sql_cached_arc, plan_statement,
    plan_statement_with_micro_cache, required_permissions,
};
pub use program::{
    CompiledProgram, DmlWriteKind, OpCode, TxPlanKind, compile_plan, compile_sql, primary_table_id,
};
pub use scatter::{
    CHUNK_MAX_BYTES, DEFAULT_INITIAL_CREDITS, GatherMerger, GatherPlan, PartialAggState,
    PartialGroupEntry, ScatterTask, chunk_rows, estimate_row_bytes, plan_gather,
    plan_scatter_tasks,
};
pub use task::{
    BACKUP_KIND_PAX_SEGMENT, BackupPlanCold, BackupSourceDesc, BackupTaskInput, BaseChunkRef,
    CompiledTaskPlan, TaskColdMeta, TaskPlanCache, compile_sql_task, plan_backup,
};

#[cfg(test)]
mod tests;
