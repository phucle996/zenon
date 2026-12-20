pub mod ast;
pub mod batch;
pub mod exec;
pub mod ir;
pub mod lexer;
pub mod parser;
pub mod planner;
pub mod simd;

pub use ast::{
    AggFuncAst, BinOpAst, ColumnDefAst, CopyDirection, CopyStmt, CreateIndexStmt, CreateRollupStmt,
    CreateSnapshotStmt, CreateTableStmt, CteDef, DeleteStmt, DropIndexStmt, DropTableStmt, Expr,
    InsertStmt, IsolationLevel, JoinClause, JoinType, LiteralAst, OnConflictAction,
    OnConflictClause, OrderByItem, PartitionSpec, QueryStmt, RollupAggAst, SelectItem, Statement,
    TableRef, UnaryOpAst, UpdateStmt,
};
pub use batch::{ColumnVector, NullMask, VectorBatch};
pub use exec::{
    BatchCursor, EvaluatedZonePred, ExecResult, InsertOutcome, QueryBackend, TxExecResult,
    eval_expr, execute_plan,
};
pub use ir::{
    AggSpec, BoundExpr, BoundOnConflict, CompiledPlan, CtePlan, DdlPlan, OutputCol, ParamIdx,
    PhysicalPlan, PlanCache, PreAggSpec, ScalarFuncKind, SortKey, TxControlPlan, ZoneOp,
    ZonePredicate, format_explain, normalize_sql_fingerprint,
};
pub use lexer::{Keyword, Token, TokenKind, tokenize};
pub use parser::{parse_multi, parse_sql};
pub use planner::{CatalogProvider, plan_sql, plan_sql_cached, plan_statement};
pub use simd::{
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64, simd_min_max_i64, simd_sum_f64, simd_sum_i64,
};

#[cfg(test)]
mod tests;
