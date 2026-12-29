use zenon_core::{
    BucketId, ColType, IndexId, IndexKind, Result, TableId, TableSchema, Value, encode_key_into,
    hash_partition_bucket,
};

use crate::ast::JoinType;
use crate::fingerprint::sql_fingerprint_hash;
use crate::ir::{
    BoundExpr, JoinSink, PhysicalPlan, WriteCteStepKind, ZoneOp,
};
use crate::pipeline::{BatchPipelinePlan, compile_batch_pipeline};
use crate::planner::{CatalogProvider, plan_sql};
use crate::scatter::CHUNK_MAX_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxPlanKind {
    ReadOnly,
    SingleTabletFastPath {
        table_id: TableId,
        bucket_hint: Option<BucketId>,
    },
    ParallelCommits2Pc {
        tables: Vec<TableId>,
        global_indexes: Vec<IndexId>,
    },
    Ddl,
    TxControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmlWriteKind {
    Insert,
    Update,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpCode {
    BeginImplicitTx,
    PreAggShortcut {
        table_id: TableId,
    },
    PkPointLookup {
        table_id: TableId,
    },
    IndexLookup {
        table_id: TableId,
        index_id: IndexId,
        is_local: bool,
    },
    ScanPaxFilterI64 {
        col_idx: u16,
        cmp_op: ZoneOp,
        rhs: i64,
    },
    ScanTable {
        table_id: TableId,
    },
    FilterExpr,
    HashAggregate {
        group_count: u16,
        agg_count: u16,
    },
    CoLocatedJoin {
        join_type: JoinType,
        key_count: u16,
        sink: JoinSink,
        output_swapped: bool,
    },
    HashJoin {
        join_type: JoinType,
        key_count: u16,
        sink: JoinSink,
        output_swapped: bool,
    },
    Sort {
        key_count: u16,
    },
    Limit {
        limit: Option<u64>,
        offset: u64,
    },
    Project {
        col_count: u16,
    },
    DmlWrite {
        table_id: TableId,
        kind: DmlWriteKind,
    },
    EmitChunk {
        max_bytes: u32,
    },
    CommitFastPath {
        table_id: TableId,
    },
    CommitParallel2Pc,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledProgram {
    pub fingerprint: u64,
    pub schema_epoch: u64,
    pub tx_kind: TxPlanKind,
    pub plan: PhysicalPlan,
    pub batch_pipeline: Option<BatchPipelinePlan>,
    pub jit_filter: Option<std::sync::Arc<crate::jit::CompiledFilterJit>>,
    pub ops: Vec<OpCode>,
    pub output_cols: Vec<(String, ColType)>,
    pub is_read_only: bool,
    pub can_stream_chunks: bool,
}

pub fn compile_sql<C: CatalogProvider>(catalog: &C, sql: &str) -> Result<CompiledProgram> {
    let plan = plan_sql(catalog, sql)?;
    let schema = primary_table_id(&plan).and_then(|tid| catalog.table_by_id(tid));
    let fingerprint = sql_fingerprint_hash(sql);
    let schema_epoch = catalog.schema_epoch();
    Ok(compile_plan(plan, schema, fingerprint, schema_epoch))
}

pub fn compile_plan(
    plan: PhysicalPlan,
    schema: Option<&TableSchema>,
    fingerprint: u64,
    schema_epoch: u64,
) -> CompiledProgram {
    let tx_kind = classify_tx_kind(&plan, schema);
    let is_read_only = matches!(tx_kind, TxPlanKind::ReadOnly);
    let can_stream_chunks = is_read_only && plan_can_stream(&plan);
    let output_cols: Vec<(String, ColType)> = plan
        .output_cols()
        .iter()
        .map(|c| (c.name.clone(), c.col_type))
        .collect();

    let mut ops = Vec::with_capacity(8);
    emit_plan_ops(&plan, &tx_kind, &mut ops);
    let batch_pipeline = compile_batch_pipeline(&plan);
    let jit_filter = crate::jit::compile_plan_filter_jit(&plan);

    CompiledProgram {
        fingerprint,
        schema_epoch,
        tx_kind,
        plan,
        batch_pipeline,
        jit_filter,
        ops,
        output_cols,
        is_read_only,
        can_stream_chunks,
    }
}

pub fn primary_table_id(plan: &PhysicalPlan) -> Option<TableId> {
    match plan {
        PhysicalPlan::PreAggregateShortcut { table_id, .. }
        | PhysicalPlan::PkPointLookup { table_id, .. }
        | PhysicalPlan::PkMultiLookup { table_id, .. }
        | PhysicalPlan::IndexLookup { table_id, .. }
        | PhysicalPlan::ParallelTableScan { table_id, .. }
        | PhysicalPlan::DmlInsert { table_id, .. }
        | PhysicalPlan::DmlUpdate { table_id, .. }
        | PhysicalPlan::DmlDelete { table_id, .. } => Some(*table_id),
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => primary_table_id(input),
        PhysicalPlan::HashJoin { left, .. } | PhysicalPlan::CoLocatedJoin { left, .. } => {
            primary_table_id(left)
        }
        PhysicalPlan::WithCte { main, .. } => primary_table_id(main),
        PhysicalPlan::WriteCtePipeline(pipe) => pipe
            .steps
            .iter()
            .find_map(|s| match &s.kind {
                WriteCteStepKind::InsertValues { table_id, .. }
                | WriteCteStepKind::InsertFromCte { table_id, .. }
                | WriteCteStepKind::InsertSelectConst { table_id, .. }
                | WriteCteStepKind::InsertFromQuery { table_id, .. }
                | WriteCteStepKind::Update { table_id, .. }
                | WriteCteStepKind::Delete { table_id, .. } => Some(*table_id),
                WriteCteStepKind::SelectCte { plan } => primary_table_id(plan),
                WriteCteStepKind::BoxPop { .. }
                | WriteCteStepKind::BoxClaim { .. }
                | WriteCteStepKind::BoxPushFromCte { .. } => None,
            })
            .or_else(|| primary_table_id(&pipe.final_query.plan)),
        PhysicalPlan::Explain { inner, .. } => primary_table_id(inner),
        PhysicalPlan::Values { .. }
        | PhysicalPlan::CteScan { .. }
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => None,
    }
}

fn global_index_ids(schema: Option<&TableSchema>) -> Vec<IndexId> {
    let Some(s) = schema else {
        return Vec::new();
    };
    s.indexes
        .iter()
        .filter(|idx| idx.kind == IndexKind::Global)
        .map(|idx| idx.id)
        .collect()
}

fn bucket_hint_from_insert(
    schema: Option<&TableSchema>,
    col_indices: &[u16],
    row: &[BoundExpr],
) -> Option<BucketId> {
    let s = schema?;
    if s.pure_range || s.bucket_count <= 1 {
        return Some(BucketId(0));
    }
    let mut part_vals = Vec::with_capacity(s.layout.partition_cols.len());
    for &pcol in &s.layout.partition_cols {
        let pos = col_indices.iter().position(|&c| c == pcol)?;
        match row.get(pos)? {
            BoundExpr::Literal(v) => part_vals.push(v.clone()),
            _ => return None,
        }
    }
    let mut key_buf = Vec::new();
    encode_key_into(&part_vals, &mut key_buf);
    Some(hash_partition_bucket(&key_buf, s.bucket_count))
}

fn bucket_hint_from_pk(schema: Option<&TableSchema>, pk_exprs: &[BoundExpr]) -> Option<BucketId> {
    let s = schema?;
    if s.pure_range || s.bucket_count <= 1 {
        return Some(BucketId(0));
    }
    let mut part_vals = Vec::with_capacity(s.layout.partition_cols.len());
    for &pcol in &s.layout.partition_cols {
        let pos = s.layout.pk_cols.iter().position(|&c| c == pcol)?;
        match pk_exprs.get(pos)? {
            BoundExpr::Literal(v) => part_vals.push(v.clone()),
            _ => return None,
        }
    }
    let mut key_buf = Vec::new();
    encode_key_into(&part_vals, &mut key_buf);
    Some(hash_partition_bucket(&key_buf, s.bucket_count))
}

fn classify_tx_kind(plan: &PhysicalPlan, schema: Option<&TableSchema>) -> TxPlanKind {
    match plan {
        PhysicalPlan::Ddl(_) => TxPlanKind::Ddl,
        PhysicalPlan::TxControl(_) => TxPlanKind::TxControl,
        PhysicalPlan::DmlInsert {
            table_id,
            col_indices,
            rows,
            ..
        } => {
            let global_indexes = global_index_ids(schema);
            if !global_indexes.is_empty() || rows.len() != 1 {
                return TxPlanKind::ParallelCommits2Pc {
                    tables: vec![*table_id],
                    global_indexes,
                };
            }
            let bucket_hint = bucket_hint_from_insert(schema, col_indices, &rows[0]);
            TxPlanKind::SingleTabletFastPath {
                table_id: *table_id,
                bucket_hint,
            }
        }
        PhysicalPlan::DmlUpdate {
            table_id, access, ..
        }
        | PhysicalPlan::DmlDelete {
            table_id, access, ..
        } => {
            let global_indexes = global_index_ids(schema);
            if !global_indexes.is_empty() {
                return TxPlanKind::ParallelCommits2Pc {
                    tables: vec![*table_id],
                    global_indexes,
                };
            }
            let crate::ir::DmlAccessPath::PkPoint(pk_exprs) = access else {
                return TxPlanKind::ParallelCommits2Pc {
                    tables: vec![*table_id],
                    global_indexes,
                };
            };
            let bucket_hint = bucket_hint_from_pk(schema, pk_exprs);
            TxPlanKind::SingleTabletFastPath {
                table_id: *table_id,
                bucket_hint,
            }
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            let mut tables: Vec<TableId> =
                pipe.required_perms.iter().map(|(tid, _)| *tid).collect();
            tables.sort_by_key(|t| t.0);
            tables.dedup();
            if tables.is_empty() {
                TxPlanKind::ReadOnly
            } else {
                TxPlanKind::ParallelCommits2Pc {
                    tables,
                    global_indexes: Vec::new(),
                }
            }
        }
        PhysicalPlan::BoxOp(op) => match op {
            crate::ir::BoxOpPlan::Peek { .. } => TxPlanKind::ReadOnly,
            _ => TxPlanKind::ParallelCommits2Pc {
                tables: Vec::new(),
                global_indexes: Vec::new(),
            },
        },
        _ => TxPlanKind::ReadOnly,
    }
}

fn plan_can_stream(plan: &PhysicalPlan) -> bool {
    match plan {
        PhysicalPlan::Values { .. }
        | PhysicalPlan::PreAggregateShortcut { .. }
        | PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::PkMultiLookup { .. }
        | PhysicalPlan::IndexLookup { .. }
        | PhysicalPlan::ParallelTableScan { .. }
        | PhysicalPlan::CteScan { .. }
        | PhysicalPlan::Explain { .. } => true,
        PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Limit { input, .. } => plan_can_stream(input),
        PhysicalPlan::HashJoin { sink, .. } | PhysicalPlan::CoLocatedJoin { sink, .. } => {
            *sink == JoinSink::StreamChunks
        }
        PhysicalPlan::HashAggregate { .. }
        | PhysicalPlan::Sort { .. }
        | PhysicalPlan::Distinct { .. }
        | PhysicalPlan::WithCte { .. }
        | PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::WriteCtePipeline(_)
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::RowLock { .. }
        | PhysicalPlan::TxControl(_) => false,
    }
}

fn literal_i64(expr: &BoundExpr) -> Option<i64> {
    match expr {
        BoundExpr::Literal(Value::Int64(v) | Value::Timestamp(v)) => Some(*v),
        BoundExpr::Literal(Value::Int32(v)) => Some(*v as i64),
        _ => None,
    }
}

fn emit_plan_ops(plan: &PhysicalPlan, tx_kind: &TxPlanKind, ops: &mut Vec<OpCode>) {
    match plan {
        PhysicalPlan::Ddl(_) | PhysicalPlan::TxControl(_) | PhysicalPlan::BoxOp(_) => {}
        PhysicalPlan::DmlInsert {
            table_id,
            returning,
            ..
        } => {
            ops.push(OpCode::BeginImplicitTx);
            ops.push(OpCode::DmlWrite {
                table_id: *table_id,
                kind: DmlWriteKind::Insert,
            });
            if !returning.is_empty() {
                ops.push(OpCode::Project {
                    col_count: returning.len() as u16,
                });
                ops.push(OpCode::EmitChunk {
                    max_bytes: CHUNK_MAX_BYTES as u32,
                });
            }
            emit_commit_op(tx_kind, ops);
        }
        PhysicalPlan::DmlUpdate {
            table_id,
            filter,
            access,
            returning,
            ..
        } => {
            ops.push(OpCode::BeginImplicitTx);
            match access {
                crate::ir::DmlAccessPath::PkPoint(_) | crate::ir::DmlAccessPath::PkMulti(_) => {
                    ops.push(OpCode::PkPointLookup {
                        table_id: *table_id,
                    });
                }
                crate::ir::DmlAccessPath::Index(idx) => {
                    ops.push(OpCode::IndexLookup {
                        table_id: *table_id,
                        index_id: idx.index_id,
                        is_local: idx.is_local,
                    });
                }
                crate::ir::DmlAccessPath::FullScan => {
                    ops.push(OpCode::ScanTable {
                        table_id: *table_id,
                    });
                    if filter.is_some() {
                        ops.push(OpCode::FilterExpr);
                    }
                }
            }
            ops.push(OpCode::DmlWrite {
                table_id: *table_id,
                kind: DmlWriteKind::Update,
            });
            if !returning.is_empty() {
                ops.push(OpCode::Project {
                    col_count: returning.len() as u16,
                });
                ops.push(OpCode::EmitChunk {
                    max_bytes: CHUNK_MAX_BYTES as u32,
                });
            }
            emit_commit_op(tx_kind, ops);
        }
        PhysicalPlan::DmlDelete {
            table_id,
            filter,
            access,
            returning,
            ..
        } => {
            ops.push(OpCode::BeginImplicitTx);
            match access {
                crate::ir::DmlAccessPath::PkPoint(_) | crate::ir::DmlAccessPath::PkMulti(_) => {
                    ops.push(OpCode::PkPointLookup {
                        table_id: *table_id,
                    });
                }
                crate::ir::DmlAccessPath::Index(idx) => {
                    ops.push(OpCode::IndexLookup {
                        table_id: *table_id,
                        index_id: idx.index_id,
                        is_local: idx.is_local,
                    });
                }
                crate::ir::DmlAccessPath::FullScan => {
                    ops.push(OpCode::ScanTable {
                        table_id: *table_id,
                    });
                    if filter.is_some() {
                        ops.push(OpCode::FilterExpr);
                    }
                }
            }
            ops.push(OpCode::DmlWrite {
                table_id: *table_id,
                kind: DmlWriteKind::Delete,
            });
            if !returning.is_empty() {
                ops.push(OpCode::Project {
                    col_count: returning.len() as u16,
                });
                ops.push(OpCode::EmitChunk {
                    max_bytes: CHUNK_MAX_BYTES as u32,
                });
            }
            emit_commit_op(tx_kind, ops);
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            ops.push(OpCode::BeginImplicitTx);
            for step in &pipe.steps {
                match &step.kind {
                    WriteCteStepKind::InsertValues { table_id, .. }
                    | WriteCteStepKind::InsertFromCte { table_id, .. }
                    | WriteCteStepKind::InsertSelectConst { table_id, .. }
                    | WriteCteStepKind::InsertFromQuery { table_id, .. } => {
                        ops.push(OpCode::DmlWrite {
                            table_id: *table_id,
                            kind: DmlWriteKind::Insert,
                        });
                    }
                    WriteCteStepKind::Update { table_id, .. } => {
                        ops.push(OpCode::DmlWrite {
                            table_id: *table_id,
                            kind: DmlWriteKind::Update,
                        });
                    }
                    WriteCteStepKind::Delete { table_id, .. } => {
                        ops.push(OpCode::DmlWrite {
                            table_id: *table_id,
                            kind: DmlWriteKind::Delete,
                        });
                    }
                    WriteCteStepKind::SelectCte { plan } => emit_query_ops(plan, ops),
                    WriteCteStepKind::BoxPop { .. }
                    | WriteCteStepKind::BoxClaim { .. }
                    | WriteCteStepKind::BoxPushFromCte { .. } => {}
                }
            }
            emit_query_ops(&pipe.final_query.plan, ops);
            ops.push(OpCode::EmitChunk {
                max_bytes: CHUNK_MAX_BYTES as u32,
            });
            emit_commit_op(tx_kind, ops);
        }
        _ => {
            emit_query_ops(plan, ops);
            ops.push(OpCode::EmitChunk {
                max_bytes: CHUNK_MAX_BYTES as u32,
            });
        }
    }
}

fn emit_commit_op(tx_kind: &TxPlanKind, ops: &mut Vec<OpCode>) {
    match tx_kind {
        TxPlanKind::SingleTabletFastPath { table_id, .. } => {
            ops.push(OpCode::CommitFastPath {
                table_id: *table_id,
            });
        }
        TxPlanKind::ParallelCommits2Pc { .. } => {
            ops.push(OpCode::CommitParallel2Pc);
        }
        TxPlanKind::ReadOnly | TxPlanKind::Ddl | TxPlanKind::TxControl => {}
    }
}

fn emit_query_ops(plan: &PhysicalPlan, ops: &mut Vec<OpCode>) {
    match plan {
        PhysicalPlan::Values { output_cols, .. } => {
            ops.push(OpCode::Project {
                col_count: output_cols.len() as u16,
            });
        }
        PhysicalPlan::PreAggregateShortcut { table_id, .. } => {
            ops.push(OpCode::PreAggShortcut {
                table_id: *table_id,
            });
        }
        PhysicalPlan::PkPointLookup {
            table_id,
            residual_filter,
            projection,
            ..
        }
        | PhysicalPlan::PkMultiLookup {
            table_id,
            residual_filter,
            projection,
            ..
        } => {
            ops.push(OpCode::PkPointLookup {
                table_id: *table_id,
            });
            if residual_filter.is_some() {
                ops.push(OpCode::FilterExpr);
            }
            if !projection.is_empty() {
                ops.push(OpCode::Project {
                    col_count: projection.len() as u16,
                });
            }
        }
        PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            residual_filter,
            projection,
            ..
        } => {
            ops.push(OpCode::IndexLookup {
                table_id: *table_id,
                index_id: *index_id,
                is_local: *is_local,
            });
            if residual_filter.is_some() {
                ops.push(OpCode::FilterExpr);
            }
            if !projection.is_empty() {
                ops.push(OpCode::Project {
                    col_count: projection.len() as u16,
                });
            }
        }
        PhysicalPlan::ParallelTableScan {
            table_id,
            zone_predicates,
            filter,
            projection,
            ..
        } => {
            ops.push(OpCode::ScanTable {
                table_id: *table_id,
            });
            for zp in zone_predicates {
                if zp.op == ZoneOp::Between {
                    if let Some(lo) = literal_i64(&zp.val) {
                        ops.push(OpCode::ScanPaxFilterI64 {
                            col_idx: zp.col_idx,
                            cmp_op: ZoneOp::Ge,
                            rhs: lo,
                        });
                    }
                    if let Some(hi) = zp.hi_val.as_ref().and_then(literal_i64) {
                        ops.push(OpCode::ScanPaxFilterI64 {
                            col_idx: zp.col_idx,
                            cmp_op: ZoneOp::Le,
                            rhs: hi,
                        });
                    }
                } else if let Some(rhs) = literal_i64(&zp.val) {
                    ops.push(OpCode::ScanPaxFilterI64 {
                        col_idx: zp.col_idx,
                        cmp_op: zp.op,
                        rhs,
                    });
                }
            }
            if filter.is_some() {
                ops.push(OpCode::FilterExpr);
            }
            if !projection.is_empty() {
                ops.push(OpCode::Project {
                    col_count: projection.len() as u16,
                });
            }
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                emit_query_ops(&cte.plan, ops);
            }
            emit_query_ops(main, ops);
        }
        PhysicalPlan::CteScan {
            filter, projection, ..
        } => {
            if filter.is_some() {
                ops.push(OpCode::FilterExpr);
            }
            if !projection.is_empty() {
                ops.push(OpCode::Project {
                    col_count: projection.len() as u16,
                });
            }
        }
        PhysicalPlan::CoLocatedJoin {
            left,
            right,
            join_type,
            left_keys,
            on_filter,
            sink,
            output_swapped,
            ..
        } => {
            emit_query_ops(left, ops);
            emit_query_ops(right, ops);
            ops.push(OpCode::CoLocatedJoin {
                join_type: *join_type,
                key_count: left_keys.len() as u16,
                sink: *sink,
                output_swapped: *output_swapped,
            });
            if on_filter.is_some() {
                ops.push(OpCode::FilterExpr);
            }
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            join_type,
            left_keys,
            on_filter,
            sink,
            output_swapped,
            ..
        } => {
            emit_query_ops(left, ops);
            emit_query_ops(right, ops);
            ops.push(OpCode::HashJoin {
                join_type: *join_type,
                key_count: left_keys.len() as u16,
                sink: *sink,
                output_swapped: *output_swapped,
            });
            if on_filter.is_some() {
                ops.push(OpCode::FilterExpr);
            }
        }
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            post_proj,
            ..
        } => {
            emit_query_ops(input, ops);
            ops.push(OpCode::HashAggregate {
                group_count: group_exprs.len() as u16,
                agg_count: aggs.len() as u16,
            });
            if having.is_some() {
                ops.push(OpCode::FilterExpr);
            }
            if !post_proj.is_empty() {
                ops.push(OpCode::Project {
                    col_count: post_proj.len() as u16,
                });
            }
        }
        PhysicalPlan::Filter { input, .. } => {
            emit_query_ops(input, ops);
            ops.push(OpCode::FilterExpr);
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            emit_query_ops(input, ops);
            ops.push(OpCode::Project {
                col_count: exprs.len() as u16,
            });
        }
        PhysicalPlan::Distinct { input } => {
            emit_query_ops(input, ops);
            ops.push(OpCode::HashAggregate {
                group_count: input.output_cols().len() as u16,
                agg_count: 0,
            });
        }
        PhysicalPlan::Sort { input, keys } => {
            emit_query_ops(input, ops);
            ops.push(OpCode::Sort {
                key_count: keys.len() as u16,
            });
        }
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            emit_query_ops(input, ops);
            ops.push(OpCode::Limit {
                limit: limit.map(|l| l as u64),
                offset: *offset as u64,
            });
        }
        PhysicalPlan::Explain { .. }
        | PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::WriteCtePipeline(_)
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::RowLock { .. }
        | PhysicalPlan::TxControl(_) => {}
    }
}
