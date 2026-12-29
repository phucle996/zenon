use zenon_core::ZenonError;

use super::*;

#[test]
fn flat_table_roundtrip() {
    let types = [
        ColType::Bool,
        ColType::Int32,
        ColType::Int64,
        ColType::Float64,
        ColType::Text,
        ColType::Bytes,
        ColType::Timestamp,
        ColType::Uuid,
        ColType::Jsonb,
        ColType::Ulid,
    ];
    let rows = vec![
        vec![
            Value::Bool(true),
            Value::Int32(7),
            Value::Int64(100),
            Value::Float64(3.5),
            Value::Text("alpha".into()),
            Value::Bytes(vec![1, 2, 3]),
            Value::Timestamp(999),
            Value::Uuid([5u8; 16]),
            Value::Jsonb(br#"{"a":1}"#.to_vec()),
            Value::Ulid([9u8; 16]),
        ],
        vec![Value::Null; 10],
    ];
    let mut buf = FlatTableBuffer::from_rows(&types, &rows);
    assert_eq!(buf.row_count, 2);
    let mut out = Vec::new();
    buf.drain_to_rows(&mut out);
    assert_eq!(out, rows);
    assert_eq!(buf.row_count, 0);
}

#[test]
fn flat_hash_probe_modes() {
    let bkeys = vec![10i64, 20, 20, 30];
    let bnulls = vec![false; 4];
    let bt = FlatTableBuffer::from_rows(
        &[ColType::Int64],
        &bkeys
            .iter()
            .map(|&k| vec![Value::Int64(k)])
            .collect::<Vec<_>>(),
    );
    let arena = FlatJoinBuildArena::build_i64(bt, bkeys.clone(), &bnulls, 1024 * 1024).unwrap();
    let pkeys = vec![10i64, 20, 99];
    let mut phashes = vec![0u64; pkeys.len()];
    hash_join_keys_i64_asm(&pkeys, &mut phashes);
    let bview = FlatHashBuildI64 {
        slots: &arena.slots,
        next: &arena.next,
        hashes: &arena.hashes,
        keys: &bkeys,
    };
    let pview = FlatHashProbeI64 {
        hashes: &phashes,
        keys: &pkeys,
    };

    let run_mode = |mode: u8, cap: usize| {
        let mut out_p = vec![0u32; cap];
        let mut out_b = vec![0u32; cap];
        let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
        let mut pairs = Vec::new();
        while state[0] < pkeys.len() {
            let w = probe_flat_hash_i64_l2_asm(
                &bview, &pview, &mut out_p, &mut out_b, &mut state, mode,
            );
            for i in 0..w {
                pairs.push((out_p[i], out_b[i]));
            }
        }
        pairs
    };

    assert_eq!(run_mode(PROBE_MODE_INNER, 1).len(), 3);
    assert_eq!(run_mode(PROBE_MODE_LEFT, 1).len(), 4);
    assert_eq!(run_mode(PROBE_MODE_SEMI, 2).len(), 2);
    assert_eq!(run_mode(PROBE_MODE_ANTI, 2), vec![(2, EMPTY_SLOT)]);
}

#[test]
fn flat_join_budget_guard() {
    let bkeys = vec![1i64; 64];
    let bnulls = vec![false; 64];
    let bt = FlatTableBuffer::from_rows(
        &[ColType::Int64],
        &bkeys
            .iter()
            .map(|&k| vec![Value::Int64(k)])
            .collect::<Vec<_>>(),
    );
    let err = FlatJoinBuildArena::build_i64(bt, bkeys, &bnulls, 64).unwrap_err();
    assert!(matches!(err, ZenonError::QuotaExceeded(_)));
}

#[test]
fn right_join_small_build_matched_bits() {
    let bt = FlatTableBuffer::from_rows(
        &[ColType::Int64, ColType::Int32],
        &[
            vec![Value::Int64(1), Value::Int32(10)],
            vec![Value::Int64(2), Value::Int32(20)],
            vec![Value::Int64(3), Value::Int32(30)],
        ],
    );
    let arena = FlatJoinBuildArena::build_i64_from_table(bt, 0, true, 1024 * 1024).unwrap();
    arena.mark_matched(0);
    arena.mark_matched(2);
    assert_eq!(arena.unmatched_build_indices(), vec![1]);
}

#[test]
fn flat_group_agg_columnar_sum_expr() {
    use zenon_planner::{FlatAggOp, FlatGroupAggSpec};
    let spec = FlatGroupAggSpec {
        group_col: 2,
        ops: vec![
            FlatAggOp::CountStar,
            FlatAggOp::SumLinearI64 {
                terms: vec![(0, 1), (1, 1)],
            },
        ],
        col_types: vec![ColType::Int64, ColType::Int64],
    };
    let chunk = FlatTableBuffer::from_rows(
        &[ColType::Int64, ColType::Int64, ColType::Int32],
        &[
            vec![Value::Int64(10), Value::Int64(5), Value::Int32(1)],
            vec![Value::Int64(20), Value::Int64(7), Value::Int32(1)],
            vec![Value::Int64(3), Value::Int64(4), Value::Null],
        ],
    );
    let mut agg = flat_agg::FlatGroupAgg::new(spec, 8);
    assert!(agg.push_chunk(&chunk));
    let mut rows = agg
        .finalize_rows(
            None,
            &[
                BoundExpr::Col {
                    idx: 0,
                    col_type: ColType::Int32,
                },
                BoundExpr::Col {
                    idx: 1,
                    col_type: ColType::Int64,
                },
                BoundExpr::Col {
                    idx: 2,
                    col_type: ColType::Int64,
                },
            ],
            &[],
        )
        .unwrap();
    rows.sort_by_key(|r| match r[0] {
        Value::Int32(g) => g,
        _ => -1,
    });
    assert_eq!(
        rows,
        vec![
            vec![Value::Null, Value::Int64(1), Value::Int64(7)],
            vec![Value::Int32(1), Value::Int64(2), Value::Int64(42)],
        ]
    );
}

#[test]
fn flat_stream_limit_early_stop() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zenon_core::{ColDef, DbId, NamespaceId, PartitionSpec, TableId, TableSchema};
    use zenon_planner::{CatalogProvider, DdlPlan, OutputCol, TxControlPlan};

    struct CountingCursor {
        remaining: usize,
        pulled: Arc<AtomicUsize>,
    }
    impl crate::exec::BatchCursor for CountingCursor {
        fn next_batch(&mut self) -> Result<Option<crate::batch::VectorBatch>> {
            if self.remaining == 0 {
                return Ok(None);
            }
            self.remaining -= 1;
            self.pulled.fetch_add(1, Ordering::Relaxed);
            let mut rows = Vec::with_capacity(64);
            for i in 0..64i64 {
                rows.push(vec![Value::Int64(i + 1), Value::Int64(i * 10)]);
            }
            crate::batch::VectorBatch::from_rows(&[ColType::Int64, ColType::Int64], &rows).map(Some)
        }
    }
    struct MiniBackend {
        left_schema: TableSchema,
        right_schema: TableSchema,
        left_pulled: Arc<AtomicUsize>,
    }
    impl CatalogProvider for MiniBackend {
        fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
            match name {
                "l" => Some(&self.left_schema),
                "r" => Some(&self.right_schema),
                _ => None,
            }
        }
        fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
            match id.0 {
                1 => Some(&self.left_schema),
                2 => Some(&self.right_schema),
                _ => None,
            }
        }
    }
    impl QueryBackend for MiniBackend {
        type ScanCursor<'a> = CountingCursor;
        fn pk_lookup(&self, _: TableId, _: &[Value]) -> Result<Option<Vec<Value>>> {
            Ok(None)
        }
        fn open_scan<'a>(
            &'a self,
            table_id: TableId,
            _: Option<zenon_core::BucketId>,
            _: &[crate::exec::EvaluatedZonePred],
        ) -> Result<Self::ScanCursor<'a>> {
            if table_id.0 == 1 {
                Ok(CountingCursor {
                    remaining: 10,
                    pulled: Arc::clone(&self.left_pulled),
                })
            } else {
                Ok(CountingCursor {
                    remaining: 1,
                    pulled: Arc::new(AtomicUsize::new(0)),
                })
            }
        }
        fn insert_row(
            &mut self,
            _: TableId,
            _: Vec<Value>,
        ) -> Result<crate::exec::InsertOutcome> {
            unreachable!()
        }
        fn update_row(&mut self, _: TableId, _: &[Value], _: Vec<Value>) -> Result<Vec<Value>> {
            unreachable!()
        }
        fn delete_row(&mut self, _: TableId, _: &[Value]) -> Result<bool> {
            unreachable!()
        }
        fn exec_ddl(&mut self, _: &DdlPlan) -> Result<String> {
            unreachable!()
        }
        fn exec_tx(&mut self, _: &TxControlPlan) -> Result<crate::exec::TxExecResult> {
            unreachable!()
        }
    }

    let cols_def = vec![
        ColDef {
            name: "k".into(),
            col_type: ColType::Int64,
            nullable: false,
            auto_id: zenon_core::AutoIdKind::None,
            fixed_offset: 0,
            var_slot: u16::MAX,
            default_val: None,
            dropped: false,
        },
        ColDef {
            name: "v".into(),
            col_type: ColType::Int64,
            nullable: false,
            auto_id: zenon_core::AutoIdKind::None,
            fixed_offset: 8,
            var_slot: u16::MAX,
            default_val: None,
            dropped: false,
        },
    ];
    let left_schema = TableSchema::new(
        TableId(1),
        NamespaceId(1),
        DbId(1),
        "l".into(),
        cols_def.clone(),
        vec![0],
        PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );
    let right_schema = TableSchema::new(
        TableId(2),
        NamespaceId(1),
        DbId(1),
        "r".into(),
        cols_def,
        vec![0],
        PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );
    let pulled = Arc::new(AtomicUsize::new(0));
    let mut backend = MiniBackend {
        left_schema,
        right_schema,
        left_pulled: Arc::clone(&pulled),
    };
    let cols = vec![
        OutputCol {
            name: "k".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "v".into(),
            col_type: ColType::Int64,
        },
    ];
    let mut out_cols = cols.clone();
    out_cols.extend(cols.clone());
    let plan = PhysicalPlan::Limit {
        input: Box::new(PhysicalPlan::HashJoin {
            left: Box::new(PhysicalPlan::ParallelTableScan {
                table_id: TableId(1),
                bucket_prune: None,
                zone_predicates: Vec::new(),
                filter: None,
                projection: vec![
                    BoundExpr::Col {
                        idx: 0,
                        col_type: ColType::Int64,
                    },
                    BoundExpr::Col {
                        idx: 1,
                        col_type: ColType::Int64,
                    },
                ],
                needed_cols: None,
                output_cols: cols.clone(),
            }),
            right: Box::new(PhysicalPlan::ParallelTableScan {
                table_id: TableId(2),
                bucket_prune: None,
                zone_predicates: Vec::new(),
                filter: None,
                projection: vec![
                    BoundExpr::Col {
                        idx: 0,
                        col_type: ColType::Int64,
                    },
                    BoundExpr::Col {
                        idx: 1,
                        col_type: ColType::Int64,
                    },
                ],
                needed_cols: None,
                output_cols: cols,
            }),
            join_type: JoinType::Inner,
            build_side: JoinBuildSide::Right,
            left_keys: vec![BoundExpr::Col {
                idx: 0,
                col_type: ColType::Int64,
            }],
            right_keys: vec![BoundExpr::Col {
                idx: 0,
                col_type: ColType::Int64,
            }],
            on_filter: None,
            sink: JoinSink::StreamChunks,
            output_swapped: false,
            limit_hint: Some(5),
            output_cols: out_cols,
        }),
        limit: Some(5),
        offset: 0,
    };
    let compiled = zenon_planner::compile_plan(plan, 1, 0, String::new());
    assert!(compiled.batch_pipeline.is_some());
    let res = crate::exec::execute_compiled_plan(&mut backend, &compiled, &[]).unwrap();
    assert_eq!(res.rows.len(), 5);
    assert_eq!(pulled.load(Ordering::Relaxed), 1);
}
