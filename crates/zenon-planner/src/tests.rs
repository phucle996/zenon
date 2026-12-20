use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColDef, ColType, CoreId, DbId, IndexDef, IndexId, IndexKind, PreAggregates, TableId,
    TableSchema, TabletId, TenantId, Value,
};
use zenon_topology::{
    FailureDomain, NodeId, NodeInfo, ReplicaDesc, ReplicaRole, TabletTopology, TopologyEpoch,
    TopologyMode, TopologySnapshot,
};

use crate::*;

struct TestCatalog {
    tables: HashMap<TableId, TableSchema>,
    by_name: HashMap<String, TableId>,
    epoch: u64,
}

impl TestCatalog {
    fn new() -> Self {
        Self {
            tables: HashMap::new(),
            by_name: HashMap::new(),
            epoch: 1,
        }
    }

    fn add_table(&mut self, schema: TableSchema) {
        let id = schema.id;
        self.by_name.insert(schema.name.to_ascii_lowercase(), id);
        self.tables.insert(id, schema);
        self.epoch += 1;
    }
}

impl CatalogProvider for TestCatalog {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        let id = self.by_name.get(&name.to_ascii_lowercase())?;
        self.tables.get(id)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables.get(&id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }
}

fn col(name: &str, ty: ColType, nullable: bool) -> ColDef {
    ColDef {
        name: name.into(),
        col_type: ty,
        nullable,
        fixed_offset: 0,
        var_slot: 0,
    }
}

fn make_catalog() -> TestCatalog {
    let mut cat = TestCatalog::new();

    let mut users = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "users".into(),
        vec![
            col("id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
            col("email", ColType::Text, false),
            col("tier", ColType::Text, false),
            col("balance", ColType::Int64, false),
        ],
        vec![0],
        vec![1],
        16,
        false,
    );
    users.indexes.push(IndexDef {
        id: IndexId(10),
        name: "idx_users_email".into(),
        table_id: TableId(1),
        cols: vec![2],
        unique: true,
        kind: IndexKind::Global,
    });
    users.indexes.push(IndexDef {
        id: IndexId(11),
        name: "idx_users_local_tier".into(),
        table_id: TableId(1),
        cols: vec![3],
        unique: false,
        kind: IndexKind::Local,
    });
    cat.add_table(users);

    let mut orders = TableSchema::new(
        TableId(2),
        TenantId(1),
        DbId(1),
        "orders".into(),
        vec![
            col("order_id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
            col("user_id", ColType::Int64, false),
            col("amount", ColType::Int64, false),
        ],
        vec![0],
        vec![1],
        16,
        false,
    );
    orders.indexes.push(IndexDef {
        id: IndexId(20),
        name: "idx_orders_local_user".into(),
        table_id: TableId(2),
        cols: vec![2],
        unique: false,
        kind: IndexKind::Local,
    });
    cat.add_table(orders);

    cat
}

#[test]
fn parse_ddl_dml_queries() {
    let ct_err = parse_sql(
        "CREATE TABLE IF NOT EXISTS events (id BIGINT PRIMARY KEY, tenant_id BIGINT NOT NULL, payload JSONB, UNIQUE, PRIMARY KEY (id)) PARTITION BY HASH(tenant_id) BUCKETS 32",
    );
    assert!(ct_err.is_err());

    let ct_ok = parse_sql(
        "CREATE TABLE IF NOT EXISTS events (id BIGINT NOT NULL, tenant_id BIGINT NOT NULL, email TEXT UNIQUE, payload JSONB, PRIMARY KEY (id)) PARTITION BY HASH(tenant_id) BUCKETS 32;",
    )
    .unwrap();
    assert!(matches!(
        ct_ok,
        Statement::CreateTable(CreateTableStmt {
            if_not_exists: true,
            partition: Some(PartitionSpec::Hash {
                buckets: Some(32),
                ..
            }),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("CREATE TABLE logs (ts BIGINT PRIMARY KEY) PARTITION BY RANGE").unwrap(),
        Statement::CreateTable(CreateTableStmt {
            partition: Some(PartitionSpec::Range),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("CREATE UNIQUE LOCAL INDEX IF NOT EXISTS idx_e ON events (tenant_id, email)")
            .unwrap(),
        Statement::CreateIndex(CreateIndexStmt {
            unique: true,
            local: true,
            if_not_exists: true,
            ..
        })
    ));

    assert!(matches!(
        parse_sql(
            "CREATE MATERIALIZED ROLLUP r_sales ON orders (tenant_id) AS (COUNT(*), SUM(amount))"
        )
        .unwrap(),
        Statement::CreateRollup(CreateRollupStmt { .. })
    ));

    assert!(matches!(
        parse_sql("CREATE SNAPSHOT snap_v1 ON orders").unwrap(),
        Statement::CreateSnapshot(CreateSnapshotStmt { table: Some(_), .. })
    ));

    assert!(matches!(
        parse_sql("DROP TABLE IF EXISTS events").unwrap(),
        Statement::DropTable(DropTableStmt {
            if_exists: true,
            ..
        })
    ));
    assert!(matches!(
        parse_sql("DROP INDEX IF EXISTS idx_e").unwrap(),
        Statement::DropIndex(DropIndexStmt {
            if_exists: true,
            ..
        })
    ));

    let ins = parse_sql(
        "INSERT INTO users (id, email) VALUES (1, 'a@b.c'), ($1, $2) ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email RETURNING id, email",
    )
    .unwrap();
    assert!(matches!(
        ins,
        Statement::Insert(InsertStmt {
            on_conflict: Some(_),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("INSERT INTO users VALUES (1, 'x') ON CONFLICT DO NOTHING").unwrap(),
        Statement::Insert(InsertStmt {
            on_conflict: Some(OnConflictClause {
                action: OnConflictAction::DoNothing,
                ..
            }),
            ..
        })
    ));

    let q = parse_sql(
        "WITH big AS (SELECT user_id, SUM(amount) AS total FROM orders GROUP BY user_id HAVING SUM(amount) > 100) \
         SELECT DISTINCT u.id, CASE WHEN b.total >= 500 THEN 'vip' ELSE 'std' END AS grp, CAST(b.total AS DOUBLE), u.id::TEXT \
         FROM users AS u LEFT JOIN big AS b ON u.id = b.user_id \
         WHERE u.email LIKE '%@zenon.io' AND u.id IN (1, 2, 3) AND u.balance BETWEEN 10 AND 1000 AND u.tier IS NOT NULL \
         ORDER BY u.id DESC LIMIT 10 OFFSET 2",
    )
    .unwrap();
    assert!(matches!(
        q,
        Statement::Query(QueryStmt {
            distinct: true,
            limit: Some(10),
            offset: Some(2),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("EXPLAIN ANALYZE SELECT COUNT(*) FROM orders").unwrap(),
        Statement::Explain { analyze: true, .. }
    ));
    assert!(matches!(
        parse_sql("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE").unwrap(),
        Statement::Begin {
            isolation: Some(IsolationLevel::Serializable)
        }
    ));
    assert!(matches!(parse_sql("COMMIT").unwrap(), Statement::Commit));
    assert!(matches!(
        parse_sql("ROLLBACK").unwrap(),
        Statement::Rollback
    ));
    assert!(matches!(
        parse_sql("SET synchronous_commit = 'off'").unwrap(),
        Statement::Set { .. }
    ));
    assert!(matches!(
        parse_sql("SHOW transaction_isolation").unwrap(),
        Statement::Show { .. }
    ));
    assert!(matches!(
        parse_sql("COPY users (id, email) FROM STDIN").unwrap(),
        Statement::Copy(CopyStmt {
            direction: CopyDirection::FromStdin,
            ..
        })
    ));
    assert!(matches!(
        parse_sql("COPY users TO STDOUT").unwrap(),
        Statement::Copy(CopyStmt {
            direction: CopyDirection::ToStdout,
            ..
        })
    ));
}

#[test]
fn planner_shortcuts_and_cache() {
    let cat = make_catalog();

    let preagg = plan_sql(
        &cat,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM orders",
    )
    .unwrap();
    assert!(matches!(preagg, PhysicalPlan::PreAggregateShortcut { .. }));
    assert!(!format_explain(&preagg).is_empty());

    let pk = plan_sql(&cat, "SELECT email FROM users WHERE id = $1").unwrap();
    assert!(matches!(pk, PhysicalPlan::PkPointLookup { .. }));

    let global_idx = plan_sql(&cat, "SELECT id FROM users WHERE email = $1").unwrap();
    assert!(matches!(
        global_idx,
        PhysicalPlan::IndexLookup {
            is_local: false,
            ..
        }
    ));

    let local_idx = plan_sql(
        &cat,
        "SELECT id FROM users WHERE tenant_id = $1 AND tier = 'pro'",
    )
    .unwrap();
    assert!(matches!(
        local_idx,
        PhysicalPlan::IndexLookup {
            is_local: true,
            bucket_prune: Some(_),
            ..
        }
    ));

    let zm_scan = plan_sql(
        &cat,
        "SELECT id FROM users WHERE tenant_id = 7 AND balance BETWEEN 100 AND 500",
    )
    .unwrap();
    match zm_scan {
        PhysicalPlan::ParallelTableScan {
            bucket_prune,
            zone_predicates,
            ..
        } => {
            assert!(bucket_prune.is_some());
            assert_eq!(zone_predicates.len(), 2);
        }
        other => panic!("expected ParallelTableScan, got {other:?}"),
    }

    let coloc = plan_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.tenant_id = o.tenant_id",
    )
    .unwrap();
    assert!(matches!(
        coloc,
        PhysicalPlan::Project { input, .. } if matches!(*input, PhysicalPlan::CoLocatedJoin { .. })
    ));

    let hash_j = plan_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id",
    )
    .unwrap();
    assert!(matches!(
        hash_j,
        PhysicalPlan::Project { input, .. } if matches!(*input, PhysicalPlan::HashJoin { .. })
    ));

    assert_eq!(
        normalize_sql_fingerprint("SELECT * FROM users WHERE id = 42"),
        normalize_sql_fingerprint("select * from   users   where id = 999")
    );
    assert_eq!(
        sql_fingerprint_hash("SELECT * FROM users WHERE id = 42"),
        sql_fingerprint_hash("select * from users where id = 999")
    );

    let mut cache = PlanCache::new(16);
    let c1 = plan_sql_cached(&cat, &mut cache, "SELECT email FROM users WHERE id = $1").unwrap();
    let c2 = plan_sql_cached(&cat, &mut cache, "select   email from users where id = $1").unwrap();
    assert_eq!(c1.plan, c2.plan);
    assert_eq!(cache.misses(), 1);
    assert_eq!(cache.hits(), 1);
}

#[test]
fn compile_op_tape_and_tx_classification() {
    let cat = make_catalog();

    let ro = compile_sql(&cat, "SELECT id, balance FROM users WHERE balance > 500").unwrap();
    assert_eq!(ro.tx_kind, TxPlanKind::ReadOnly);
    assert!(ro.is_read_only);
    assert!(ro.can_stream_chunks);
    assert!(ro.ops.contains(&OpCode::ScanTable {
        table_id: TableId(1),
    }));
    assert!(ro.ops.contains(&OpCode::ScanPaxFilterI64 {
        col_idx: 4,
        cmp_op: ZoneOp::Gt,
        rhs: 500,
    }));
    assert_eq!(
        ro.ops.last(),
        Some(&OpCode::EmitChunk {
            max_bytes: CHUNK_MAX_BYTES as u32,
        })
    );

    let fast_ins = compile_sql(
        &cat,
        "INSERT INTO orders (order_id, tenant_id, user_id, amount) VALUES (1, 10, 7, 250)",
    )
    .unwrap();
    assert!(!fast_ins.is_read_only);
    assert!(matches!(
        fast_ins.tx_kind,
        TxPlanKind::SingleTabletFastPath {
            table_id: TableId(2),
            bucket_hint: Some(_),
        }
    ));
    assert_eq!(fast_ins.ops.first(), Some(&OpCode::BeginImplicitTx));
    assert_eq!(
        fast_ins.ops.last(),
        Some(&OpCode::CommitFastPath {
            table_id: TableId(2),
        })
    );

    let fast_upd = compile_sql(&cat, "UPDATE orders SET amount = 999 WHERE order_id = 1").unwrap();
    assert!(matches!(
        fast_upd.tx_kind,
        TxPlanKind::SingleTabletFastPath {
            table_id: TableId(2),
            ..
        }
    ));
    assert!(fast_upd.ops.contains(&OpCode::PkPointLookup {
        table_id: TableId(2),
    }));
    assert!(fast_upd.ops.contains(&OpCode::CommitFastPath {
        table_id: TableId(2),
    }));

    let gidx_ins = compile_sql(
        &cat,
        "INSERT INTO users (id, tenant_id, email, tier, balance) VALUES (1, 10, 'a@b.c', 'pro', 100)",
    )
    .unwrap();
    assert_eq!(
        gidx_ins.tx_kind,
        TxPlanKind::ParallelCommits2Pc {
            tables: vec![TableId(1)],
            global_indexes: vec![IndexId(10)],
        }
    );
    assert_eq!(gidx_ins.ops.last(), Some(&OpCode::CommitParallel2Pc));

    let multi_row_ins = compile_sql(
        &cat,
        "INSERT INTO orders (order_id, tenant_id, user_id, amount) VALUES (1, 10, 7, 100), (2, 20, 8, 200)",
    )
    .unwrap();
    assert_eq!(
        multi_row_ins.tx_kind,
        TxPlanKind::ParallelCommits2Pc {
            tables: vec![TableId(2)],
            global_indexes: Vec::new(),
        }
    );
    assert_eq!(multi_row_ins.ops.last(), Some(&OpCode::CommitParallel2Pc));

    let scan_del = compile_sql(&cat, "DELETE FROM orders WHERE amount < 10").unwrap();
    assert_eq!(
        scan_del.tx_kind,
        TxPlanKind::ParallelCommits2Pc {
            tables: vec![TableId(2)],
            global_indexes: Vec::new(),
        }
    );
    assert!(scan_del.ops.contains(&OpCode::ScanTable {
        table_id: TableId(2),
    }));
    assert_eq!(scan_del.ops.last(), Some(&OpCode::CommitParallel2Pc));

    let ddl = compile_sql(&cat, "DROP TABLE IF EXISTS orders").unwrap();
    assert_eq!(ddl.tx_kind, TxPlanKind::Ddl);
    assert!(ddl.ops.is_empty());

    let tx_ctrl = compile_sql(&cat, "BEGIN").unwrap();
    assert_eq!(tx_ctrl.tx_kind, TxPlanKind::TxControl);
    assert!(tx_ctrl.ops.is_empty());
}

#[test]
fn scatter_tasks_from_topology_and_gather_partial_merge() {
    let cat = make_catalog();

    let standalone_empty =
        TopologySnapshot::standalone(NodeId(1), "127.0.0.1:5432".into(), "127.0.0.1:9432".into());
    let scan_prog = compile_sql(&cat, "SELECT order_id, amount FROM orders LIMIT 50").unwrap();
    let st_tasks = plan_scatter_tasks(7, &scan_prog, &standalone_empty, TableId(2), None, 4);
    assert_eq!(st_tasks.len(), 4);
    assert_eq!(
        st_tasks.iter().map(|t| t.target_core).collect::<Vec<_>>(),
        vec![CoreId(0), CoreId(1), CoreId(2), CoreId(3)]
    );
    assert!(st_tasks.iter().all(|t| t.limit_hint == Some(50)));
    assert!(
        st_tasks
            .iter()
            .all(|t| t.initial_credits == DEFAULT_INITIAL_CREDITS)
    );

    let nodes = vec![
        NodeInfo {
            id: NodeId(1),
            client_addr: "10.0.0.1:5432".into(),
            peer_addr: "10.0.0.1:9432".into(),
            domain: FailureDomain::default(),
            alive: true,
        },
        NodeInfo {
            id: NodeId(2),
            client_addr: "10.0.0.2:5432".into(),
            peer_addr: "10.0.0.2:9432".into(),
            domain: FailureDomain::default(),
            alive: true,
        },
        NodeInfo {
            id: NodeId(3),
            client_addr: "10.0.0.3:5432".into(),
            peer_addr: "10.0.0.3:9432".into(),
            domain: FailureDomain::default(),
            alive: true,
        },
    ];
    let tablets = vec![
        TabletTopology {
            tablet_id: TabletId(100),
            table_id: TableId(2),
            bucket_id: BucketId(0),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Quorum,
            leader: Some(NodeId(1)),
            hot_standby: Some(NodeId(2)),
            replicas: vec![
                ReplicaDesc {
                    node_id: NodeId(1),
                    core_id: CoreId(0),
                    role: ReplicaRole::Voter,
                },
                ReplicaDesc {
                    node_id: NodeId(2),
                    core_id: CoreId(0),
                    role: ReplicaRole::HotStandby,
                },
                ReplicaDesc {
                    node_id: NodeId(3),
                    core_id: CoreId(0),
                    role: ReplicaRole::Voter,
                },
            ],
            lease_deadline_ns: 0,
            epoch: TopologyEpoch(5),
        },
        TabletTopology {
            tablet_id: TabletId(101),
            table_id: TableId(2),
            bucket_id: BucketId(1),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Quorum,
            leader: Some(NodeId(2)),
            hot_standby: Some(NodeId(3)),
            replicas: vec![
                ReplicaDesc {
                    node_id: NodeId(2),
                    core_id: CoreId(2),
                    role: ReplicaRole::Voter,
                },
                ReplicaDesc {
                    node_id: NodeId(3),
                    core_id: CoreId(2),
                    role: ReplicaRole::HotStandby,
                },
                ReplicaDesc {
                    node_id: NodeId(1),
                    core_id: CoreId(2),
                    role: ReplicaRole::Voter,
                },
            ],
            lease_deadline_ns: 0,
            epoch: TopologyEpoch(5),
        },
        TabletTopology {
            tablet_id: TabletId(102),
            table_id: TableId(2),
            bucket_id: BucketId(2),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Quorum,
            leader: Some(NodeId(3)),
            hot_standby: Some(NodeId(1)),
            replicas: vec![
                ReplicaDesc {
                    node_id: NodeId(3),
                    core_id: CoreId(3),
                    role: ReplicaRole::Voter,
                },
                ReplicaDesc {
                    node_id: NodeId(1),
                    core_id: CoreId(3),
                    role: ReplicaRole::HotStandby,
                },
                ReplicaDesc {
                    node_id: NodeId(2),
                    core_id: CoreId(3),
                    role: ReplicaRole::Voter,
                },
            ],
            lease_deadline_ns: 0,
            epoch: TopologyEpoch(5),
        },
        TabletTopology {
            tablet_id: TabletId(103),
            table_id: TableId(2),
            bucket_id: BucketId(3),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Quorum,
            leader: Some(NodeId(1)),
            hot_standby: Some(NodeId(2)),
            replicas: vec![
                ReplicaDesc {
                    node_id: NodeId(1),
                    core_id: CoreId(1),
                    role: ReplicaRole::Voter,
                },
                ReplicaDesc {
                    node_id: NodeId(2),
                    core_id: CoreId(1),
                    role: ReplicaRole::HotStandby,
                },
                ReplicaDesc {
                    node_id: NodeId(3),
                    core_id: CoreId(1),
                    role: ReplicaRole::Voter,
                },
            ],
            lease_deadline_ns: 0,
            epoch: TopologyEpoch(5),
        },
    ];
    let cluster_snap = TopologySnapshot::build(
        TopologyEpoch(5),
        TopologyMode::Quorum,
        NodeId(1),
        nodes,
        tablets,
    );

    let all_tasks = plan_scatter_tasks(9, &scan_prog, &cluster_snap, TableId(2), None, 4);
    assert_eq!(all_tasks.len(), 4);
    assert_eq!(
        all_tasks.iter().map(|t| t.tablet_id).collect::<Vec<_>>(),
        vec![TabletId(100), TabletId(101), TabletId(102), TabletId(103)]
    );
    assert_eq!(
        all_tasks.iter().map(|t| t.target_core).collect::<Vec<_>>(),
        vec![CoreId(0), CoreId(2), CoreId(3), CoreId(1)]
    );

    let pruned = plan_scatter_tasks(
        10,
        &scan_prog,
        &cluster_snap,
        TableId(2),
        Some(BucketId(2)),
        4,
    );
    assert_eq!(pruned.len(), 1);
    assert_eq!(pruned[0].tablet_id, TabletId(102));
    assert_eq!(pruned[0].target_core, CoreId(3));

    let preagg_prog = compile_sql(
        &cat,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount), AVG(amount) FROM orders",
    )
    .unwrap();
    let preagg_gather = plan_gather(&preagg_prog);
    assert!(matches!(
        preagg_gather,
        GatherPlan::PartialAggMerge {
            is_pre_agg: true,
            ..
        }
    ));
    let mut preagg_merger = GatherMerger::from_plan(&preagg_gather);
    let worker_vals = [
        vec![10i64, 20, 30],
        vec![40, 50],
        vec![5, 100, 15],
        vec![60, 70],
    ];
    for vals in &worker_vals {
        let mut pa = PreAggregates::default();
        for &v in vals {
            pa.add_i64(v);
        }
        preagg_merger.merge_pre_agg(&[pa, pa, pa, pa, pa]).unwrap();
    }
    let preagg_rows = preagg_merger.finalize_rows().unwrap();
    assert_eq!(preagg_rows.len(), 1);
    assert_eq!(
        preagg_rows[0],
        vec![
            Value::Int64(10),
            Value::Int64(400),
            Value::Int64(5),
            Value::Int64(100),
            Value::Float64(40.0),
        ]
    );

    let hash_prog = compile_sql(
        &cat,
        "SELECT tenant_id, COUNT(*), SUM(amount), MIN(amount), MAX(amount), AVG(amount) FROM orders GROUP BY tenant_id",
    )
    .unwrap();
    let hash_gather = plan_gather(&hash_prog);
    assert!(matches!(
        hash_gather,
        GatherPlan::PartialAggMerge {
            is_pre_agg: false,
            group_count: 1,
            ..
        }
    ));
    let mut hash_merger = GatherMerger::from_plan(&hash_gather);
    let worker_groups = [
        vec![PartialGroupEntry {
            group_keys: vec![Value::Int64(10)],
            states: vec![
                PartialAggState::Count(2),
                PartialAggState::SumInt {
                    sum: 30,
                    has_val: true,
                },
                PartialAggState::Min(Some(Value::Int64(10))),
                PartialAggState::Max(Some(Value::Int64(20))),
                PartialAggState::Avg {
                    sum: 30.0,
                    count: 2,
                },
            ],
        }],
        vec![
            PartialGroupEntry {
                group_keys: vec![Value::Int64(10)],
                states: vec![
                    PartialAggState::Count(1),
                    PartialAggState::SumInt {
                        sum: 90,
                        has_val: true,
                    },
                    PartialAggState::Min(Some(Value::Int64(90))),
                    PartialAggState::Max(Some(Value::Int64(90))),
                    PartialAggState::Avg {
                        sum: 90.0,
                        count: 1,
                    },
                ],
            },
            PartialGroupEntry {
                group_keys: vec![Value::Int64(20)],
                states: vec![
                    PartialAggState::Count(3),
                    PartialAggState::SumInt {
                        sum: 150,
                        has_val: true,
                    },
                    PartialAggState::Min(Some(Value::Int64(40))),
                    PartialAggState::Max(Some(Value::Int64(60))),
                    PartialAggState::Avg {
                        sum: 150.0,
                        count: 3,
                    },
                ],
            },
        ],
        vec![PartialGroupEntry {
            group_keys: vec![Value::Int64(20)],
            states: vec![
                PartialAggState::Count(1),
                PartialAggState::SumInt {
                    sum: 10,
                    has_val: true,
                },
                PartialAggState::Min(Some(Value::Int64(10))),
                PartialAggState::Max(Some(Value::Int64(10))),
                PartialAggState::Avg {
                    sum: 10.0,
                    count: 1,
                },
            ],
        }],
        vec![PartialGroupEntry {
            group_keys: vec![Value::Int64(10)],
            states: vec![
                PartialAggState::Count(1),
                PartialAggState::SumInt {
                    sum: 40,
                    has_val: true,
                },
                PartialAggState::Min(Some(Value::Int64(40))),
                PartialAggState::Max(Some(Value::Int64(40))),
                PartialAggState::Avg {
                    sum: 40.0,
                    count: 1,
                },
            ],
        }],
    ];
    for wg in worker_groups {
        hash_merger.merge_group_partials(wg).unwrap();
    }
    let mut merged = hash_merger.finalize_rows().unwrap();
    merged.sort_by(|a, b| a[0].cmp_sql(&b[0]));
    assert_eq!(merged.len(), 2);
    assert_eq!(
        merged[0],
        vec![
            Value::Int64(10),
            Value::Int64(4),
            Value::Int64(160),
            Value::Int64(10),
            Value::Int64(90),
            Value::Float64(40.0),
        ]
    );
    assert_eq!(
        merged[1],
        vec![
            Value::Int64(20),
            Value::Int64(4),
            Value::Int64(160),
            Value::Int64(10),
            Value::Int64(60),
            Value::Float64(40.0),
        ]
    );

    let passthrough_gather = plan_gather(&scan_prog);
    assert!(matches!(
        passthrough_gather,
        GatherPlan::StreamingPassthrough {
            limit: Some(50),
            offset: 0,
        }
    ));
    let mut pt = GatherMerger::new_passthrough(Some(2), 1);
    let (acc1, cancel1) = pt
        .push_passthrough_rows(vec![vec![Value::Int64(1)], vec![Value::Int64(2)]])
        .unwrap();
    assert_eq!(acc1, vec![vec![Value::Int64(2)]]);
    assert!(!cancel1);
    let (acc2, cancel2) = pt
        .push_passthrough_rows(vec![vec![Value::Int64(3)], vec![Value::Int64(4)]])
        .unwrap();
    assert_eq!(acc2, vec![vec![Value::Int64(3)]]);
    assert!(cancel2);

    let big_rows: Vec<Vec<Value>> = (0..100)
        .map(|i| vec![Value::Int64(i), Value::Text("x".repeat(1024))])
        .collect();
    let chunks = chunk_rows(big_rows, CHUNK_MAX_BYTES);
    assert!(chunks.len() >= 4);
    for ch in &chunks {
        let bytes: usize = ch.iter().map(|r| estimate_row_bytes(r)).sum();
        assert!(bytes <= CHUNK_MAX_BYTES);
    }
}
