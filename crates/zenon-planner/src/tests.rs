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

fn required_permission(stmt: &Statement) -> (zenon_identity::PermMask, Option<&str>) {
    required_permissions(stmt)
        .into_iter()
        .next()
        .unwrap_or((zenon_identity::PermMask::NONE, None))
}

struct TestCatalog {
    tables: HashMap<TableId, TableSchema>,
    by_name: HashMap<String, TableId>,
    row_estimates: HashMap<TableId, u64>,
    epoch: u64,
}

impl TestCatalog {
    fn new() -> Self {
        Self {
            tables: HashMap::new(),
            by_name: HashMap::new(),
            row_estimates: HashMap::new(),
            epoch: 1,
        }
    }

    fn add_table(&mut self, schema: TableSchema) {
        let id = schema.id;
        self.by_name.insert(schema.name.to_ascii_lowercase(), id);
        self.tables.insert(id, schema);
        self.epoch += 1;
    }

    fn set_estimated_rows(&mut self, id: TableId, rows: u64) {
        self.row_estimates.insert(id, rows);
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

    fn estimated_rows(&self, id: TableId) -> Option<u64> {
        self.row_estimates.get(&id).copied()
    }
}

fn col(name: &str, ty: ColType, nullable: bool) -> ColDef {
    ColDef::new(name, ty, nullable)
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
        zenon_core::PartitionSpec {
            cols: vec![1],
            bucket_count: 16,
            pure_range: false,
        },
    );
    users.indexes.push(IndexDef {
        id: IndexId(10),
        name: "idx_users_email".into(),
        table_id: TableId(1),
        cols: vec![2],
        col_desc: vec![false],
        unique: true,
        kind: IndexKind::Global,
        predicate: Vec::new(),
    });
    users.indexes.push(IndexDef {
        id: IndexId(11),
        name: "idx_users_local_tier".into(),
        table_id: TableId(1),
        cols: vec![3],
        col_desc: vec![false],
        unique: false,
        kind: IndexKind::Local,
        predicate: Vec::new(),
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
        zenon_core::PartitionSpec {
            cols: vec![1],
            bucket_count: 16,
            pure_range: false,
        },
    );
    orders.indexes.push(IndexDef {
        id: IndexId(20),
        name: "idx_orders_local_user".into(),
        table_id: TableId(2),
        cols: vec![2],
        col_desc: vec![false],
        unique: false,
        kind: IndexKind::Local,
        predicate: Vec::new(),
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
fn planner_cache_shortcuts() {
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
fn compile_op_tape_tx() {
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
fn scatter_gather_merge() {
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

    let nodes: Vec<NodeInfo> = (1..=3u32)
        .map(|i| NodeInfo {
            id: NodeId(i),
            client_addr: format!("10.0.0.{i}:5432"),
            peer_addr: format!("10.0.0.{i}:9432"),
            domain: FailureDomain::default(),
            alive: true,
        })
        .collect();
    let mk_tablet = |id, bucket, leader, standby, core| TabletTopology {
        tablet_id: TabletId(id),
        table_id: TableId(2),
        bucket_id: BucketId(bucket),
        min_key: Vec::new(),
        max_key: Vec::new(),
        mode: TopologyMode::Quorum,
        leader: Some(NodeId(leader)),
        hot_standby: Some(NodeId(standby)),
        replicas: [
            (leader, ReplicaRole::Voter),
            (standby, ReplicaRole::HotStandby),
            (6 - leader - standby, ReplicaRole::Voter),
        ]
        .into_iter()
        .map(|(n, role)| ReplicaDesc {
            node_id: NodeId(n),
            core_id: CoreId(core),
            role,
        })
        .collect(),
        lease_deadline_ns: 0,
        epoch: TopologyEpoch(5),
    };
    let tablets = vec![
        mk_tablet(100, 0, 1, 2, 0),
        mk_tablet(101, 1, 2, 3, 2),
        mk_tablet(102, 2, 3, 1, 3),
        mk_tablet(103, 3, 1, 2, 1),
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
    let mk_partial = |key, cnt, sum, min, max| PartialGroupEntry {
        group_keys: vec![Value::Int64(key)],
        states: vec![
            PartialAggState::Count(cnt),
            PartialAggState::SumInt { sum, has_val: true },
            PartialAggState::Min(Some(Value::Int64(min))),
            PartialAggState::Max(Some(Value::Int64(max))),
            PartialAggState::Avg {
                sum: sum as f64,
                count: cnt,
            },
        ],
    };
    let mut hash_merger = GatherMerger::from_plan(&hash_gather);
    let worker_groups = [
        vec![mk_partial(10, 2, 30, 10, 20)],
        vec![
            mk_partial(10, 1, 90, 90, 90),
            mk_partial(20, 3, 150, 40, 60),
        ],
        vec![mk_partial(20, 1, 10, 10, 10)],
        vec![mk_partial(10, 1, 40, 40, 40)],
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

#[test]
fn parse_rbac_ddl() {
    assert_eq!(
        parse_sql("CREATE ROLE admin LEVEL 100 WITH PERMISSIONS select, insert, all").unwrap(),
        Statement::CreateRole(CreateRoleStmt {
            name: "admin".into(),
            level: Some(100),
            perms: vec!["select".into(), "insert".into(), "all".into()],
        })
    );
    assert_eq!(
        parse_sql("create role app_rw level 50 with permissions select, update").unwrap(),
        Statement::CreateRole(CreateRoleStmt {
            name: "app_rw".into(),
            level: Some(50),
            perms: vec!["select".into(), "update".into()],
        })
    );
    assert_eq!(
        parse_sql("CREATE ROLE reader").unwrap(),
        Statement::CreateRole(CreateRoleStmt {
            name: "reader".into(),
            level: None,
            perms: Vec::new(),
        })
    );
    assert!(parse_sql("CREATE GLOBAL ROLE admin").is_err());
    assert!(parse_sql("CREATE TENANT 42 ROLE app_rw").is_err());
    assert!(parse_sql("CREATE NAMESPACE 42 ROLE app_rw").is_err());
    assert_eq!(
        parse_sql("DROP ROLE app_rw").unwrap(),
        Statement::DropRole(DropRoleStmt {
            name: "app_rw".into(),
        })
    );
    assert_eq!(
        parse_sql("CREATE USER alice PASSWORD 's3cr3t' ROLE analyst").unwrap(),
        Statement::CreateUser(CreateUserStmt {
            username: "alice".into(),
            password: "s3cr3t".into(),
            role_name: "analyst".into(),
        })
    );
    assert_eq!(
        parse_sql("DROP USER alice").unwrap(),
        Statement::DropUser {
            username: "alice".into(),
        }
    );
    assert_eq!(
        parse_sql("GRANT SELECT, INSERT ON TABLE orders TO ROLE analyst").unwrap(),
        Statement::Grant(GrantRevokeStmt {
            perms: vec!["select".into(), "insert".into()],
            table: Some("orders".into()),
            role_name: "analyst".into(),
        })
    );
    assert_eq!(
        parse_sql("REVOKE DELETE FROM ROLE admin").unwrap(),
        Statement::Revoke(GrantRevokeStmt {
            perms: vec!["delete".into()],
            table: None,
            role_name: "admin".into(),
        })
    );
    assert_eq!(
        parse_sql("ALTER USER alice PASSWORD 'new_pw'").unwrap(),
        Statement::ResetPassword {
            username: "alice".into(),
            password: "new_pw".into(),
        }
    );
    assert_eq!(parse_sql("SHOW ROLES").unwrap(), Statement::ShowRoles);
    assert_eq!(parse_sql("show users").unwrap(), Statement::ShowUsers);
}

#[test]
fn classify_required_permission() {
    use zenon_identity::PermMask;

    let cases: [(&str, PermMask, Option<&str>); 24] = [
        ("SELECT 1", PermMask::NONE, None),
        ("SELECT version()", PermMask::NONE, None),
        ("SELECT * FROM orders", PermMask::SELECT, Some("orders")),
        (
            "WITH x AS (SELECT * FROM orders) SELECT * FROM x",
            PermMask::SELECT,
            Some("orders"),
        ),
        (
            "INSERT INTO orders (id) VALUES (1)",
            PermMask::INSERT,
            Some("orders"),
        ),
        (
            "INSERT INTO orders (id) VALUES (1) ON CONFLICT (id) DO NOTHING",
            PermMask::INSERT,
            Some("orders"),
        ),
        (
            "INSERT INTO orders (id, amount) VALUES (1, 10) ON CONFLICT (id) DO UPDATE SET amount = 20",
            PermMask::INSERT | PermMask::UPDATE,
            Some("orders"),
        ),
        (
            "UPDATE orders SET amount = 5 WHERE id = 1",
            PermMask::UPDATE,
            Some("orders"),
        ),
        (
            "DELETE FROM orders WHERE id = 1",
            PermMask::DELETE,
            Some("orders"),
        ),
        (
            "CREATE TABLE orders (id BIGINT PRIMARY KEY)",
            PermMask::CREATE_TABLE,
            Some("orders"),
        ),
        ("DROP TABLE orders", PermMask::DROP_TABLE, Some("orders")),
        (
            "CREATE INDEX idx_ord ON orders (id)",
            PermMask::CREATE_INDEX,
            Some("orders"),
        ),
        ("DROP INDEX idx_ord", PermMask::DROP_INDEX, None),
        (
            "CREATE MATERIALIZED ROLLUP r_ord ON orders (id) AS (COUNT(*))",
            PermMask::CREATE_ROLLUP,
            Some("orders"),
        ),
        (
            "CREATE SNAPSHOT s1 ON orders",
            PermMask::CREATE_SNAPSHOT,
            Some("orders"),
        ),
        ("CREATE SNAPSHOT s2", PermMask::CREATE_SNAPSHOT, None),
        ("COPY orders FROM STDIN", PermMask::COPY, Some("orders")),
        (
            "EXPLAIN SELECT * FROM orders",
            PermMask::SELECT | PermMask::EXPLAIN,
            Some("orders"),
        ),
        (
            "CREATE ROLE r1 WITH PERMISSIONS select",
            PermMask::CREATE_ROLE,
            None,
        ),
        ("DROP ROLE r1", PermMask::DROP_ROLE, None),
        (
            "CREATE USER u1 PASSWORD 'pw' ROLE r1",
            PermMask::CREATE_USER,
            None,
        ),
        ("DROP USER u1", PermMask::DROP_USER, None),
        (
            "GRANT SELECT ON TABLE orders TO ROLE r1",
            PermMask::GRANT_PERM,
            None,
        ),
        ("BEGIN", PermMask::NONE, None),
    ];

    for (sql, expected_mask, expected_table) in cases {
        let stmt = parse_sql(sql).unwrap();
        assert_eq!(
            required_permission(&stmt),
            (expected_mask, expected_table),
            "sql={sql}"
        );
    }

    assert_eq!(
        required_permission(&parse_sql("EXPLAIN SELECT id FROM t").unwrap()),
        (PermMask::SELECT | PermMask::EXPLAIN, Some("t"))
    );
    assert_eq!(
        required_permission(&parse_sql("EXPLAIN ANALYZE SELECT id FROM t").unwrap()),
        (
            PermMask::SELECT | PermMask::EXPLAIN | PermMask::ANALYZE,
            Some("t")
        )
    );
    assert_eq!(
        required_permission(&parse_sql("EXPLAIN (ANALYZE, PERF) SELECT id FROM t").unwrap()),
        (
            PermMask::SELECT | PermMask::EXPLAIN | PermMask::ANALYZE | PermMask::PERF,
            Some("t")
        )
    );
    assert_eq!(
        required_permission(&parse_sql("EXPLAIN PERF SELECT id FROM t").unwrap()),
        (
            PermMask::SELECT | PermMask::EXPLAIN | PermMask::ANALYZE | PermMask::PERF,
            Some("t")
        )
    );
    assert_eq!(
        required_permission(&parse_sql("REVOKE SELECT FROM ROLE r1").unwrap()),
        (PermMask::REVOKE_PERM, None)
    );
    assert_eq!(
        required_permission(&parse_sql("ALTER USER u1 PASSWORD 'pw2'").unwrap()),
        (PermMask::RESET_PASSWORD, None)
    );
    assert_eq!(
        required_permission(&parse_sql("SHOW ROLES").unwrap()),
        (PermMask::NONE, None)
    );
    assert_eq!(
        required_permission(&parse_sql("SHOW USERS").unwrap()),
        (PermMask::NONE, None)
    );
    assert_eq!(
        required_permission(&parse_sql("COMMIT").unwrap()),
        (PermMask::NONE, None)
    );
    assert_eq!(
        required_permission(&parse_sql("ROLLBACK").unwrap()),
        (PermMask::NONE, None)
    );
    assert_eq!(
        required_permission(&parse_sql("SET search_path = public").unwrap()),
        (PermMask::NONE, None)
    );
    assert_eq!(
        required_permission(&parse_sql("SHOW server_version").unwrap()),
        (PermMask::NONE, None)
    );
}

#[test]
fn parse_namespace_ddl() {
    use zenon_identity::PermMask;

    let full = parse_sql(
        "CREATE NAMESPACE acme OWNER owner_a ID 42 REPLICAS 3 SHARDS 8 MAX_RAM_MB 512 MAX_DISK_MB 4096 MAX_CONNS 64",
    )
    .unwrap();
    assert_eq!(
        full,
        Statement::CreateNamespace(CreateNamespaceStmt {
            name: "acme".into(),
            owner: Some("owner_a".into()),
            ns_id: Some(42),
            replicas: Some(3),
            shards: Some(8),
            max_ram_mb: Some(512),
            max_disk_mb: Some(4096),
            max_conns: Some(64),
        })
    );
    assert_eq!(required_permission(&full), (PermMask::SYSTEM_ADMIN, None));
    assert!(parse_sql("CREATE NAMESPACE bad REPLICAS 2").is_err());
    assert!(parse_sql("CREATE NAMESPACE bad SHARDS 0").is_err());
    assert!(parse_sql("CREATE NAMESPACE bad SHARDS 65").is_err());
    assert_eq!(
        parse_sql("ALTER NAMESPACE acme SET REPLICAS 5").unwrap(),
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::SetReplicas(5),
        }
    );
    assert!(parse_sql("ALTER NAMESPACE acme SET REPLICAS 4").is_err());

    let minimal = parse_sql("create namespace tenant_a").unwrap();
    assert_eq!(
        minimal,
        Statement::CreateNamespace(CreateNamespaceStmt {
            name: "tenant_a".into(),
            owner: None,
            ns_id: None,
            replicas: None,
            shards: None,
            max_ram_mb: None,
            max_disk_mb: None,
            max_conns: None,
        })
    );

    let drop_if = parse_sql("DROP NAMESPACE IF EXISTS acme").unwrap();
    assert_eq!(
        drop_if,
        Statement::DropNamespace {
            name: "acme".into(),
            if_exists: true,
        }
    );
    assert_eq!(
        required_permission(&drop_if),
        (PermMask::SYSTEM_ADMIN, None)
    );

    assert_eq!(
        parse_sql("DROP NAMESPACE acme").unwrap(),
        Statement::DropNamespace {
            name: "acme".into(),
            if_exists: false,
        }
    );

    let show_ns = parse_sql("SHOW NAMESPACES").unwrap();
    assert_eq!(show_ns, Statement::ShowNamespaces);
    assert_eq!(required_permission(&show_ns), (PermMask::NONE, None));

    assert!(parse_sql("use namespace acme").is_err());

    let ident_check = parse_sql(
        "SELECT namespace, namespaces, use, max_ram_mb, max_disk_mb, max_conns FROM system.namespaces",
    )
    .unwrap();
    assert!(matches!(
        ident_check,
        Statement::Query(QueryStmt {
            from: Some(TableRef { ref name, .. }),
            ..
        }) if name == "system.namespaces"
    ));

    assert!(parse_sql("GRANT NAMESPACE ns_alpha ROLE ns_admin TO USER alice").is_err());
    assert!(parse_sql("REVOKE NAMESPACE ns_beta FROM USER alice").is_err());

    let sus = parse_sql("ALTER NAMESPACE acme SUSPEND").unwrap();
    assert_eq!(
        sus,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::Suspend,
        }
    );
    assert_eq!(required_permission(&sus), (PermMask::SYSTEM_ADMIN, None));

    let res = parse_sql("ALTER NAMESPACE acme RESUME").unwrap();
    assert_eq!(
        res,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::Resume,
        }
    );
    assert_eq!(required_permission(&res), (PermMask::SYSTEM_ADMIN, None));

    let quota = parse_sql("ALTER NAMESPACE acme SET MAX_RAM_MB 256, MAX_CONNS 32").unwrap();
    assert_eq!(
        quota,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::SetQuota {
                max_ram_mb: Some(256),
                max_disk_mb: None,
                max_conns: Some(32),
            },
        }
    );
    assert_eq!(required_permission(&quota), (PermMask::MANAGE_QUOTA, None));
    assert!(parse_sql("ALTER NAMESPACE acme SET").is_err());

    let gr = parse_sql("ALTER NAMESPACE acme GRANT SELECT, INSERT").unwrap();
    assert_eq!(
        gr,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::GrantOwner(vec!["select".into(), "insert".into()]),
        }
    );
    assert_eq!(required_permission(&gr), (PermMask::GRANT_PERM, None));

    let rv = parse_sql("ALTER NAMESPACE acme REVOKE DELETE").unwrap();
    assert_eq!(
        rv,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::RevokeOwner(vec!["delete".into()]),
        }
    );
    assert_eq!(required_permission(&rv), (PermMask::REVOKE_PERM, None));

    let rp = parse_sql("ALTER NAMESPACE acme RESET OWNER PASSWORD 'newpw'").unwrap();
    assert_eq!(
        rp,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::ResetOwnerPassword("newpw".into()),
        }
    );
    assert_eq!(required_permission(&rp), (PermMask::RESET_PASSWORD, None));

    let tr = parse_sql("ALTER NAMESPACE acme TRANSFER OWNER TO owner_b").unwrap();
    assert_eq!(
        tr,
        Statement::AlterNamespace {
            name: "acme".into(),
            action: AlterNamespaceAction::TransferOwner("owner_b".into()),
        }
    );
    assert_eq!(required_permission(&tr), (PermMask::SYSTEM_ADMIN, None));
}

#[test]
fn parse_snap_backup_ddl() {
    use zenon_identity::PermMask;

    let snap_ns = parse_sql("SNAPSHOT NAMESPACE prod_orders AS pre_deploy_v1").unwrap();
    assert_eq!(
        snap_ns,
        Statement::SnapshotNamespace {
            ns_name: "prod_orders".into(),
            snap_name: "pre_deploy_v1".into(),
        }
    );
    assert_eq!(
        required_permission(&snap_ns),
        (PermMask::CREATE_TABLE, None)
    );

    let show_all = parse_sql("SHOW SNAPSHOTS").unwrap();
    assert_eq!(show_all, Statement::ShowSnapshots { ns_name: None });
    assert_eq!(required_permission(&show_all), (PermMask::NONE, None));

    let show_one = parse_sql("SHOW SNAPSHOTS ON prod_orders").unwrap();
    assert_eq!(
        show_one,
        Statement::ShowSnapshots {
            ns_name: Some("prod_orders".into()),
        }
    );

    let rollback = parse_sql("ROLLBACK NAMESPACE prod_orders TO pre_deploy_v1").unwrap();
    assert_eq!(
        rollback,
        Statement::RollbackSnapshot {
            ns_name: "prod_orders".into(),
            snap_name: "pre_deploy_v1".into(),
        }
    );
    assert_eq!(
        required_permission(&rollback),
        (PermMask::CREATE_TABLE, None)
    );
    assert_eq!(parse_sql("ROLLBACK").unwrap(), Statement::Rollback);

    let cloned = parse_sql(
        "CLONE NAMESPACE prod_orders FROM pre_deploy_v1 AS staging_orders OWNER staging_owner",
    )
    .unwrap();
    assert_eq!(
        cloned,
        Statement::CloneNamespace {
            src_ns: "prod_orders".into(),
            snap_name: "pre_deploy_v1".into(),
            dst_ns: "staging_orders".into(),
            owner: Some("staging_owner".into()),
        }
    );
    assert_eq!(required_permission(&cloned), (PermMask::SYSTEM_ADMIN, None));

    let drop_snap = parse_sql("DROP SNAPSHOT pre_deploy_v1 ON prod_orders").unwrap();
    assert_eq!(
        drop_snap,
        Statement::DropSnapshot {
            ns_name: "prod_orders".into(),
            snap_name: "pre_deploy_v1".into(),
        }
    );
    assert_eq!(
        required_permission(&drop_snap),
        (PermMask::CREATE_TABLE, None)
    );

    let create_bp = parse_sql(
        "CREATE BACKUP PROFILE dr_s3 TARGET 's3://bucket/zenon' KEY '00112233' S3_ACCESS 'ak' S3_SECRET 'sk' S3_REGION 'us-east-1' PITR ON TIMEOUT 15000",
    )
    .unwrap();
    assert_eq!(
        create_bp,
        Statement::CreateBackupProfile {
            name: "dr_s3".into(),
            target_uri: "s3://bucket/zenon".into(),
            aead_key_hex: Some("00112233".into()),
            s3_access: Some("ak".into()),
            s3_secret: Some("sk".into()),
            s3_region: Some("us-east-1".into()),
            pitr_enabled: true,
            timeout_ms: Some(15000),
        }
    );
    assert_eq!(
        required_permission(&create_bp),
        (PermMask::BACKUP_ADMIN, None)
    );

    let create_bp_local =
        parse_sql("CREATE BACKUP PROFILE nfs_local TARGET 'file:///mnt/backups' PITR OFF").unwrap();
    assert_eq!(
        create_bp_local,
        Statement::CreateBackupProfile {
            name: "nfs_local".into(),
            target_uri: "file:///mnt/backups".into(),
            aead_key_hex: None,
            s3_access: None,
            s3_secret: None,
            s3_region: None,
            pitr_enabled: false,
            timeout_ms: None,
        }
    );

    assert!(parse_sql("CREATE BACKUP PROFILE missing_target PITR ON").is_err());

    let drop_bp = parse_sql("DROP BACKUP PROFILE dr_s3").unwrap();
    assert_eq!(
        drop_bp,
        Statement::DropBackupProfile {
            name: "dr_s3".into(),
        }
    );
    assert_eq!(
        required_permission(&drop_bp),
        (PermMask::BACKUP_ADMIN, None)
    );

    let role_stmt =
        parse_sql("CREATE ROLE backup_ops LEVEL 80 WITH PERMISSIONS BACKUP_ADMIN, SELECT").unwrap();
    match role_stmt {
        Statement::CreateRole(ref r) => {
            assert_eq!(r.perms, vec!["backup_admin", "select"]);
            let mask = PermMask::parse_perm_list(&r.perms).unwrap();
            assert_eq!(mask, PermMask::BACKUP_ADMIN | PermMask::SELECT);
        }
        other => panic!("expected CreateRole, got {other:?}"),
    }

    let ident_check =
        parse_sql("SELECT snapshots, clone, backup, profile FROM system.backup_profiles").unwrap();
    assert!(matches!(
        ident_check,
        Statement::Query(QueryStmt {
            from: Some(TableRef { ref name, .. }),
            ..
        }) if name == "system.backup_profiles"
    ));
}

#[test]
fn parse_auto_ids() {
    use zenon_core::{AutoIdKind, ZenonError};

    let ddl = parse_sql(
        "CREATE TABLE events (\
            id BIGSERIAL PRIMARY KEY, \
            sf SNOWFLAKE, \
            u7 UUID7, \
            u4 UUID4, \
            ul ULID, \
            plain_uuid UUID, \
            def_sf BIGINT DEFAULT SNOWFLAKE(), \
            def_u7 UUID DEFAULT UUID7(), \
            def_u4 UUID DEFAULT UUID4(), \
            def_ul ULID DEFAULT ULID(), \
            seq SERIAL\
        )",
    )
    .unwrap();
    let Statement::CreateTable(ct) = ddl else {
        panic!("expected CreateTable");
    };
    let expected = [
        ("id", ColType::Int64, AutoIdKind::BigSerial, true),
        ("sf", ColType::Int64, AutoIdKind::Snowflake, true),
        ("u7", ColType::Uuid, AutoIdKind::Uuid7, true),
        ("u4", ColType::Uuid, AutoIdKind::Uuid4, true),
        ("ul", ColType::Ulid, AutoIdKind::Ulid, true),
        ("plain_uuid", ColType::Uuid, AutoIdKind::None, false),
        ("def_sf", ColType::Int64, AutoIdKind::Snowflake, false),
        ("def_u7", ColType::Uuid, AutoIdKind::Uuid7, false),
        ("def_u4", ColType::Uuid, AutoIdKind::Uuid4, false),
        ("def_ul", ColType::Ulid, AutoIdKind::Ulid, true),
        ("seq", ColType::Int64, AutoIdKind::BigSerial, true),
    ];
    for (col_ast, (name, ty, kind, nn)) in ct.columns.iter().zip(expected.iter()) {
        assert_eq!(col_ast.name, *name);
        assert_eq!(col_ast.col_type, *ty);
        assert_eq!(col_ast.auto_id, *kind);
        assert_eq!(col_ast.not_null, *nn);
    }

    assert!(parse_sql("CREATE TABLE bad (id TEXT DEFAULT UUID7())").is_err());

    let mut cat = TestCatalog::new();
    let schema = TableSchema::new(
        TableId(50),
        TenantId(1),
        DbId(1),
        "auto_items".into(),
        vec![
            ColDef::new("id", ColType::Uuid, false).with_auto_id(AutoIdKind::Uuid7),
            ColDef::new("ulid", ColType::Ulid, false).with_auto_id(AutoIdKind::Ulid),
            ColDef::new("sf", ColType::Int64, false).with_auto_id(AutoIdKind::Snowflake),
            ColDef::new("label", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    );
    cat.add_table(schema);

    let ins = plan_sql(
        &cat,
        "INSERT INTO auto_items (label) VALUES ('hello') RETURNING id, ulid, sf, label",
    )
    .unwrap();
    let PhysicalPlan::DmlInsert {
        col_indices, rows, ..
    } = ins
    else {
        panic!("expected DmlInsert");
    };
    assert_eq!(col_indices, vec![3, 0, 1, 2]);
    assert_eq!(
        rows[0],
        vec![
            BoundExpr::Literal(Value::Text("hello".into())),
            BoundExpr::AutoId(AutoIdKind::Uuid7),
            BoundExpr::AutoId(AutoIdKind::Ulid),
            BoundExpr::AutoId(AutoIdKind::Snowflake),
        ]
    );

    let uid_str = "01950123-4567-7000-8000-0123456789ab";
    let ulid_str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let sel = plan_sql(
        &cat,
        &format!("SELECT id, ulid FROM auto_items WHERE id = '{uid_str}' AND ulid >= '{ulid_str}'"),
    )
    .unwrap();
    let PhysicalPlan::PkPointLookup {
        key_exprs,
        residual_filter,
        ..
    } = sel
    else {
        panic!("expected PkPointLookup");
    };
    assert_eq!(
        key_exprs[0],
        BoundExpr::Literal(Value::Uuid(zenon_core::parse_uuid_str(uid_str).unwrap()))
    );
    assert!(residual_filter.is_some());

    let bad = plan_sql(&cat, "SELECT * FROM auto_items WHERE id = 'not-a-uuid'");
    assert!(matches!(bad, Err(ZenonError::InvalidArg(_))));
    let bad_ulid = plan_sql(
        &cat,
        "INSERT INTO auto_items (ulid, label) VALUES ('bad-ulid', 'x')",
    );
    assert!(matches!(bad_ulid, Err(ZenonError::InvalidArg(_))));

    let funcs = plan_sql(&cat, "SELECT SNOWFLAKE(), UUID7(), UUID4(), ULID()").unwrap();
    let cols = funcs.output_cols();
    assert_eq!(cols[0].col_type, ColType::Int64);
    assert_eq!(cols[1].col_type, ColType::Uuid);
    assert_eq!(cols[2].col_type, ColType::Uuid);
    assert_eq!(cols[3].col_type, ColType::Ulid);
    assert!(plan_sql(&cat, "SELECT UUID7(1)").is_err());
}

#[test]
fn vocab_lut_lexer() {
    use zenon_core::vocab::KeywordId;

    assert_eq!(lookup_keyword("select"), Some(KeywordId::Select));
    assert_eq!(lookup_keyword("RETURNING"), Some(KeywordId::Returning));
    assert_eq!(lookup_keyword("With"), Some(KeywordId::With));
    assert_eq!(lookup_keyword("max_ram_mb"), Some(KeywordId::MaxRamMb));

    for contextual in [
        "COUNT",
        "SUM",
        "MIN",
        "MAX",
        "AVG",
        "BIGSERIAL",
        "SERIAL",
        "SNOWFLAKE",
        "UUID",
        "UUID7",
        "UUID4",
        "ULID",
    ] {
        assert_eq!(
            lookup_keyword(contextual),
            None,
            "{contextual} must lex as Ident"
        );
    }

    let toks =
        tokenize("WITH ins AS (INSERT INTO t VALUES (1) RETURNING id) SELECT COUNT(*) FROM ins")
            .unwrap();
    assert!(matches!(toks[0].kind, TokenKind::Keyword(KeywordId::With)));
    assert!(matches!(toks[1].kind, TokenKind::Ident(ref s) if s == "ins"));
    assert!(
        toks.iter()
            .any(|t| matches!(t.kind, TokenKind::Ident(ref s) if s == "count"))
    );
}

#[test]
fn plan_wcte_micro_cache() {
    use zenon_core::AutoIdKind;
    use zenon_identity::PermMask;

    let mut cat = TestCatalog::new();
    cat.add_table(TableSchema::new(
        TableId(101),
        TenantId(1),
        DbId(1),
        "posts".into(),
        vec![
            ColDef::new("id", ColType::Int64, false).with_auto_id(AutoIdKind::BigSerial),
            ColDef::new("author_id", ColType::Int64, false),
            ColDef::new("body", ColType::Text, false),
            ColDef::new("created_at", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    ));
    cat.add_table(TableSchema::new(
        TableId(102),
        TenantId(1),
        DbId(1),
        "indexed_posts".into(),
        vec![
            ColDef::new("post_id", ColType::Int64, false),
            ColDef::new("author_id", ColType::Int64, false),
            ColDef::new("body", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    ));
    cat.add_table(TableSchema::new(
        TableId(103),
        TenantId(1),
        DbId(1),
        "notifications".into(),
        vec![
            ColDef::new("id", ColType::Int64, false).with_auto_id(AutoIdKind::BigSerial),
            ColDef::new("user_id", ColType::Int64, false),
            ColDef::new("post_id", ColType::Int64, false),
            ColDef::new("kind", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    ));
    cat.add_table(TableSchema::new(
        TableId(104),
        TenantId(1),
        DbId(1),
        "likes".into(),
        vec![
            ColDef::new("post_id", ColType::Int64, false),
            ColDef::new("user_id", ColType::Int64, false),
        ],
        vec![0, 1],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    ));

    let toggle_sql = "\
        WITH del AS (\
          DELETE FROM likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id\
        ), ins AS (\
          INSERT INTO likes (post_id, user_id) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id\
        ), notif AS (\
          INSERT INTO notifications (user_id, post_id, kind) SELECT $3, post_id, 'like' FROM ins RETURNING id\
        ) \
        SELECT EXISTS (SELECT 1 FROM ins) AS liked";

    let stmt = parse_sql(toggle_sql).unwrap();
    let stmt_perms = required_permissions(&stmt);
    assert_eq!(stmt_perms.len(), 2);
    assert!(
        stmt_perms
            .iter()
            .any(|(m, t)| *t == Some("likes") && *m == (PermMask::DELETE | PermMask::INSERT))
    );
    assert!(
        stmt_perms
            .iter()
            .any(|(m, t)| *t == Some("notifications") && *m == PermMask::INSERT)
    );

    let mut cache = PlanCache::new(32);
    let compiled = plan_sql_cached(&cat, &mut cache, toggle_sql).unwrap();
    let PhysicalPlan::WriteCtePipeline(pipe) = &compiled.plan else {
        panic!("expected WriteCtePipeline");
    };
    assert_eq!(pipe.steps.len(), 3);
    assert_eq!(pipe.steps[0].guard, CteGuard::Always);
    assert_eq!(pipe.steps[1].guard, CteGuard::RequiresEmpty(0));
    assert_eq!(pipe.steps[2].guard, CteGuard::RequiresNonEmpty(1));
    assert_eq!(
        pipe.required_perms,
        vec![
            (TableId(103), PermMask::INSERT),
            (TableId(104), PermMask::DELETE | PermMask::INSERT),
        ]
    );
    assert_eq!(pipe.output_cols.len(), 1);
    assert_eq!(pipe.output_cols[0].name, "liked");
    assert_eq!(pipe.output_cols[0].col_type, ColType::Bool);

    let insert_a = "\
        WITH a AS (\
          INSERT INTO posts (author_id, body, created_at) VALUES ($1, $2, $3) RETURNING id, author_id, body, created_at\
        ), b AS (\
          INSERT INTO indexed_posts (post_id, author_id, body) SELECT id, author_id, body FROM a RETURNING post_id\
        ), c AS (\
          INSERT INTO notifications (user_id, post_id, kind) SELECT author_id, id, 'post' FROM a RETURNING id\
        ) \
        SELECT id, author_id, body, created_at FROM a";
    let insert_b = "\
        WITH ins AS (\
          INSERT INTO posts (author_id, body, created_at) VALUES ($1, $2, $3) RETURNING id, author_id, body, created_at\
        ), idx AS (\
          INSERT INTO indexed_posts (post_id, author_id, body) SELECT id, author_id, body FROM ins RETURNING post_id\
        ), notif AS (\
          INSERT INTO notifications (user_id, post_id, kind) SELECT author_id, id, 'alert' FROM ins RETURNING id\
        ) \
        SELECT id, author_id, body, created_at FROM ins";

    let p_a = plan_sql_cached(&cat, &mut cache, insert_a).unwrap();
    let p_b = plan_sql_cached(&cat, &mut cache, insert_b).unwrap();
    let (PhysicalPlan::WriteCtePipeline(pa), PhysicalPlan::WriteCtePipeline(pb)) =
        (&p_a.plan, &p_b.plan)
    else {
        panic!("expected WriteCtePipeline");
    };
    for i in 0..3 {
        assert_eq!(pa.steps[i].micro_hash, pb.steps[i].micro_hash);
    }
    assert_eq!(pb.micro_cache_hits, 3);
    assert!(cache.micro_cache_stats().hits >= 3);
    let WriteCteStepKind::InsertFromCte { select_exprs, .. } = &pb.steps[2].kind else {
        panic!("expected InsertFromCte");
    };
    assert_eq!(
        select_exprs[2],
        BoundExpr::Literal(Value::Text("alert".into()))
    );
}

#[test]
fn right_join_normalizes_to_left() {
    let cat = make_catalog();

    let p = plan_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u RIGHT OUTER JOIN orders o ON u.id = o.user_id AND o.amount > 10",
    )
    .unwrap();
    let PhysicalPlan::Project { input, .. } = &p else {
        panic!("expected Project, got {p:?}");
    };
    let PhysicalPlan::HashJoin {
        left,
        right,
        join_type,
        left_keys,
        right_keys,
        on_filter,
        output_swapped,
        output_cols,
        ..
    } = input.as_ref()
    else {
        panic!("expected HashJoin, got {input:?}");
    };
    assert_eq!(*join_type, JoinType::Left);
    assert!(*output_swapped);
    assert!(matches!(
        left.as_ref(),
        PhysicalPlan::ParallelTableScan {
            table_id: TableId(2),
            ..
        }
    ));
    assert!(matches!(
        right.as_ref(),
        PhysicalPlan::ParallelTableScan {
            table_id: TableId(1),
            ..
        }
    ));
    assert_eq!(
        left_keys,
        &[BoundExpr::Col {
            idx: 2,
            col_type: ColType::Int64,
        }]
    );
    assert_eq!(
        right_keys,
        &[BoundExpr::Col {
            idx: 0,
            col_type: ColType::Int64,
        }]
    );
    assert!(matches!(
        on_filter,
        Some(BoundExpr::Binary {
            op: BinOpAst::Gt,
            left,
            ..
        }) if matches!(left.as_ref(), BoundExpr::Col { idx: 8, .. })
    ));
    assert_eq!(output_cols.len(), 9);
    assert_eq!(output_cols[0].name, "id");
    assert_eq!(output_cols[5].name, "order_id");
    assert!(
        format_explain(&p)
            .iter()
            .any(|l| l.contains("swapped=true"))
    );

    let coloc = plan_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u RIGHT JOIN orders o ON u.tenant_id = o.tenant_id",
    )
    .unwrap();
    assert!(matches!(
        coloc,
        PhysicalPlan::Project { input, .. } if matches!(
            input.as_ref(),
            PhysicalPlan::CoLocatedJoin {
                join_type: JoinType::Left,
                output_swapped: true,
                ..
            }
        )
    ));
}

#[test]
fn join_sink_classification() {
    let cat = make_catalog();

    fn unwrap_join(plan: &PhysicalPlan) -> (JoinSink, Option<usize>) {
        match plan {
            PhysicalPlan::HashJoin {
                sink, limit_hint, ..
            }
            | PhysicalPlan::CoLocatedJoin {
                sink, limit_hint, ..
            } => (*sink, *limit_hint),
            PhysicalPlan::Limit { input, .. }
            | PhysicalPlan::Sort { input, .. }
            | PhysicalPlan::Distinct { input }
            | PhysicalPlan::HashAggregate { input, .. }
            | PhysicalPlan::Filter { input, .. }
            | PhysicalPlan::Project { input, .. } => unwrap_join(input),
            other => panic!("expected join under {other:?}"),
        }
    }

    let lim = compile_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id LIMIT 10",
    )
    .unwrap();
    assert_eq!(unwrap_join(&lim.plan), (JoinSink::StreamChunks, Some(10)));
    assert!(lim.can_stream_chunks);
    assert!(
        format_explain(&lim.plan)
            .iter()
            .any(|l| { l.contains("sink=StreamChunks") && l.contains("limit=10") })
    );

    let on_filt = compile_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id AND u.id < o.amount LIMIT 10",
    )
    .unwrap();
    assert_eq!(unwrap_join(&on_filt.plan), (JoinSink::StreamChunks, None));
    assert!(on_filt.can_stream_chunks);

    let on_pushed = compile_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id AND o.amount > 5 LIMIT 10",
    )
    .unwrap();
    assert_eq!(
        unwrap_join(&on_pushed.plan),
        (JoinSink::StreamChunks, Some(10))
    );
    assert!(on_pushed.can_stream_chunks);

    let where_pushed = compile_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id WHERE o.amount > 5 LIMIT 10",
    )
    .unwrap();
    assert_eq!(
        unwrap_join(&where_pushed.plan),
        (JoinSink::StreamChunks, Some(10))
    );
    assert!(where_pushed.can_stream_chunks);

    let where_cross = compile_sql(
        &cat,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id WHERE u.id + o.amount > 5 LIMIT 10",
    )
    .unwrap();
    assert_eq!(
        unwrap_join(&where_cross.plan),
        (JoinSink::StreamChunks, None)
    );
    assert!(where_cross.can_stream_chunks);

    let agg = compile_sql(
        &cat,
        "SELECT COUNT(*) FROM users u INNER JOIN orders o ON u.id = o.user_id",
    )
    .unwrap();
    assert_eq!(unwrap_join(&agg.plan), (JoinSink::Aggregate, None));
    assert!(!agg.can_stream_chunks);

    for sql in [
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id ORDER BY u.id LIMIT 10",
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id LIMIT 10 OFFSET 5",
        "SELECT DISTINCT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id LIMIT 10",
    ] {
        let p = compile_sql(&cat, sql).unwrap();
        assert_eq!(
            unwrap_join(&p.plan),
            (JoinSink::OrderedMaterialize, None),
            "sql={sql}"
        );
        assert!(!p.can_stream_chunks, "sql={sql}");
    }

    let chained = plan_sql(
        &cat,
        "SELECT u.id, o1.amount, o2.amount FROM users u INNER JOIN orders o1 ON u.id = o1.user_id INNER JOIN orders o2 ON o1.user_id = o2.user_id LIMIT 5",
    )
    .unwrap();
    let PhysicalPlan::Limit { input, .. } = &chained else {
        panic!("expected Limit");
    };
    let PhysicalPlan::Project { input, .. } = input.as_ref() else {
        panic!("expected Project");
    };
    let PhysicalPlan::HashJoin {
        left,
        sink: outer_sink,
        limit_hint: outer_limit,
        ..
    } = input.as_ref()
    else {
        panic!("expected outer HashJoin");
    };
    assert_eq!(
        (*outer_sink, *outer_limit),
        (JoinSink::StreamChunks, Some(5))
    );
    assert_eq!(unwrap_join(left), (JoinSink::OrderedMaterialize, None));

    let cte_plan = plan_sql(
        &cat,
        "WITH j AS (SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id LIMIT 3) SELECT id FROM j",
    )
    .unwrap();
    let PhysicalPlan::WithCte { ctes, .. } = &cte_plan else {
        panic!("expected WithCte");
    };
    assert_eq!(
        unwrap_join(&ctes[0].plan),
        (JoinSink::OrderedMaterialize, None)
    );
}

#[test]
fn right_join_builds_small_side_with_stats() {
    let make_star = || {
        let mut cat = TestCatalog::new();
        cat.add_table(TableSchema::new(
            TableId(201),
            TenantId(1),
            DbId(1),
            "fact".into(),
            vec![
                col("id", ColType::Int64, false),
                col("dim_id", ColType::Int64, false),
                col("val", ColType::Int64, false),
            ],
            vec![0],
            zenon_core::PartitionSpec::pure_range(),
        ));
        cat.add_table(TableSchema::new(
            TableId(202),
            TenantId(1),
            DbId(1),
            "dim".into(),
            vec![
                col("id", ColType::Int64, false),
                col("label", ColType::Text, false),
            ],
            vec![0],
            zenon_core::PartitionSpec::pure_range(),
        ));
        cat
    };

    let sql = "SELECT f.id, d.label FROM fact f RIGHT JOIN dim d ON f.dim_id = d.id";

    let mut cat_stats = make_star();
    cat_stats.set_estimated_rows(TableId(201), 100_000);
    cat_stats.set_estimated_rows(TableId(202), 1_000);
    let p_stats = plan_sql(&cat_stats, sql).unwrap();
    assert!(matches!(
        &p_stats,
        PhysicalPlan::Project { input, .. } if matches!(
            input.as_ref(),
            PhysicalPlan::HashJoin {
                join_type: JoinType::Right,
                build_side: JoinBuildSide::Right,
                output_swapped: false,
                ..
            }
        )
    ));
    assert!(
        format_explain(&p_stats)
            .iter()
            .any(|l| l.contains("build=Right"))
    );

    let cat_no_stats = make_star();
    let p_no_stats = plan_sql(&cat_no_stats, sql).unwrap();
    assert!(matches!(
        p_no_stats,
        PhysicalPlan::Project { input, .. } if matches!(
            input.as_ref(),
            PhysicalPlan::HashJoin {
                join_type: JoinType::Left,
                build_side: JoinBuildSide::Right,
                output_swapped: true,
                ..
            }
        )
    ));
}

#[test]
fn scan_column_pruning_drops_unused_cols() {
    let mut cat = TestCatalog::new();
    cat.add_table(TableSchema::new(
        TableId(301),
        TenantId(1),
        DbId(1),
        "fact".into(),
        vec![
            col("id", ColType::Int64, false),
            col("dim_id", ColType::Int64, false),
            col("val", ColType::Int64, false),
            col("note", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.add_table(TableSchema::new(
        TableId(302),
        TenantId(1),
        DbId(1),
        "dim".into(),
        vec![
            col("id", ColType::Int64, false),
            col("group_id", ColType::Int64, false),
            col("weight", ColType::Int64, false),
            col("label", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));

    let p = plan_sql(
        &cat,
        "SELECT d.group_id, COUNT(*), SUM(f.val + d.weight) FROM fact f INNER JOIN dim d ON f.dim_id = d.id GROUP BY d.group_id",
    )
    .unwrap();
    let PhysicalPlan::HashAggregate { input, .. } = &p else {
        panic!("expected HashAggregate, got {p:?}");
    };
    let PhysicalPlan::HashJoin { left, right, .. } = input.as_ref() else {
        panic!("expected HashJoin, got {input:?}");
    };
    let PhysicalPlan::ParallelTableScan {
        needed_cols: fact_cols,
        ..
    } = left.as_ref()
    else {
        panic!("expected fact ParallelTableScan, got {left:?}");
    };
    let PhysicalPlan::ParallelTableScan {
        needed_cols: dim_cols,
        ..
    } = right.as_ref()
    else {
        panic!("expected dim ParallelTableScan, got {right:?}");
    };
    let fact_cols = fact_cols.as_deref().unwrap();
    let dim_cols = dim_cols.as_deref().unwrap();
    assert_eq!(fact_cols, &[1, 2]);
    assert_eq!(dim_cols, &[0, 1, 2]);
    assert!(format_explain(&p).iter().any(|l| l.contains("cols=2")));
    assert!(format_explain(&p).iter().any(|l| l.contains("cols=3")));
}

#[test]
fn batch_pipeline_join_strategies() {
    let mut cat = TestCatalog::new();
    cat.add_table(TableSchema::new(
        TableId(401),
        TenantId(1),
        DbId(1),
        "fact".into(),
        vec![
            col("id", ColType::Int64, false),
            col("dim_id", ColType::Int64, false),
            col("val", ColType::Int64, false),
            col("note", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.add_table(TableSchema::new(
        TableId(402),
        TenantId(1),
        DbId(1),
        "dim".into(),
        vec![
            col("id", ColType::Int64, false),
            col("group_id", ColType::Int32, false),
            col("weight", ColType::Int64, false),
            col("label", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.set_estimated_rows(TableId(401), 100_000);
    cat.set_estimated_rows(TableId(402), 1_000);

    let p_agg = compile_sql(
        &cat,
        "SELECT d.group_id, COUNT(*), SUM(f.val + d.weight) FROM fact f INNER JOIN dim d ON f.dim_id = d.id GROUP BY d.group_id",
    )
    .unwrap();
    let pipe_agg = p_agg.batch_pipeline.as_ref().unwrap();
    assert_eq!(pipe_agg.build_tables.len(), 1);
    assert!(pipe_agg.parallel_min_rows.is_some());
    assert!(matches!(
        pipe_agg.worker_ops.last(),
        Some(WorkerBatchOp::LocalGroupAgg(_))
    ));
    assert!(matches!(
        pipe_agg.finalize,
        FinalizeOp::MergeGroupAgg {
            unmatched_arena: None,
            ..
        }
    ));

    let p_right = compile_sql(
        &cat,
        "SELECT d.group_id, COUNT(*), SUM(f.val) FROM fact f RIGHT JOIN dim d ON f.dim_id = d.id GROUP BY d.group_id",
    )
    .unwrap();
    let pipe_right = p_right.batch_pipeline.as_ref().unwrap();
    assert!(pipe_right.build_tables[0].track_matched);
    assert!(matches!(
        pipe_right.finalize,
        FinalizeOp::MergeGroupAgg {
            unmatched_arena: Some((0, _)),
            ..
        }
    ));

    let p_lim = compile_sql(
        &cat,
        "SELECT f.id, f.val, d.weight, d.label FROM fact f INNER JOIN dim d ON f.dim_id = d.id LIMIT 50",
    )
    .unwrap();
    let pipe_lim = p_lim.batch_pipeline.as_ref().unwrap();
    assert!(pipe_lim.parallel_min_rows.is_none());
    assert!(matches!(
        pipe_lim.worker_ops.last(),
        Some(WorkerBatchOp::TakeFirst { max_rows: 50, .. })
    ));

    let p_topk = compile_sql(
        &cat,
        "SELECT f.id, f.val, d.weight FROM fact f INNER JOIN dim d ON f.dim_id = d.id ORDER BY f.val DESC LIMIT 50 OFFSET 10",
    )
    .unwrap();
    let pipe_topk = p_topk.batch_pipeline.as_ref().unwrap();
    assert!(pipe_topk.parallel_min_rows.is_some());
    assert!(matches!(
        pipe_topk.worker_ops.last(),
        Some(WorkerBatchOp::LocalTopK {
            key_col: 2,
            desc: true,
            cap: 60,
            proj_cols: Some(_),
            ..
        })
    ));
    assert!(matches!(
        pipe_topk.finalize,
        FinalizeOp::MergeTopK {
            desc: true,
            offset: 10,
            limit: 50,
            ..
        }
    ));

    let p_rev = compile_sql(
        &cat,
        "SELECT d.group_id, COUNT(*) FROM dim d INNER JOIN fact f ON d.id = f.dim_id GROUP BY d.group_id",
    )
    .unwrap();
    let pipe_rev = p_rev.batch_pipeline.as_ref().unwrap();
    assert_eq!(pipe_rev.leaf.table_id, TableId(401));
    assert!(matches!(
        pipe_rev.worker_ops[0],
        WorkerBatchOp::ProbeTable {
            output_swapped: true,
            ..
        }
    ));
}

#[test]
fn join_filter_pushdown_and_stats_epoch() {
    let mut cat = TestCatalog::new();
    cat.add_table(TableSchema::new(
        TableId(501),
        TenantId(1),
        DbId(1),
        "fact".into(),
        vec![
            col("id", ColType::Int64, false),
            col("dim_id", ColType::Int64, false),
            col("val", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.add_table(TableSchema::new(
        TableId(502),
        TenantId(1),
        DbId(1),
        "dim".into(),
        vec![
            col("id", ColType::Int64, false),
            col("weight", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.set_estimated_rows(TableId(501), 10);
    cat.set_estimated_rows(TableId(502), 1_000);

    let mut cache = PlanCache::new(8);
    let sql = "SELECT f.id, d.weight FROM fact f INNER JOIN dim d ON f.dim_id = d.id WHERE f.val > 50 AND d.weight < 200 LIMIT 10";
    let c1 = plan_sql_cached(&cat, &mut cache, sql).unwrap();
    let pipe1 = c1.batch_pipeline.as_ref().unwrap();
    assert_eq!(pipe1.leaf.table_id, TableId(502));
    assert!(pipe1.leaf.filter.is_some());
    assert!(!pipe1.leaf.zone_predicates.is_empty());

    let _c1_hit = plan_sql_cached(&cat, &mut cache, sql).unwrap();
    assert_eq!(cache.hits(), 1);

    cat.set_estimated_rows(TableId(501), 100_000);
    let c2 = plan_sql_cached(&cat, &mut cache, sql).unwrap();
    assert_eq!(cache.hits(), 1);
    let pipe2 = c2.batch_pipeline.as_ref().unwrap();
    assert_eq!(pipe2.leaf.table_id, TableId(501));
}

#[test]
fn flat_plan_arena_linear_passes() {
    let mut cat = TestCatalog::new();
    cat.add_table(TableSchema::new(
        TableId(601),
        TenantId(1),
        DbId(1),
        "fact".into(),
        vec![
            col("id", ColType::Int64, false),
            col("dim_id", ColType::Int64, false),
            col("val", ColType::Int64, false),
            col("note", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.add_table(TableSchema::new(
        TableId(602),
        TenantId(1),
        DbId(1),
        "dim".into(),
        vec![
            col("id", ColType::Int64, false),
            col("weight", ColType::Int64, false),
            col("label", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    ));
    cat.set_estimated_rows(TableId(601), 100_000);
    cat.set_estimated_rows(TableId(602), 1_000);

    let plan = plan_sql(
        &cat,
        "SELECT f.id, d.weight FROM dim d INNER JOIN fact f ON d.id = f.dim_id LIMIT 25",
    )
    .unwrap();
    let PhysicalPlan::Limit { input, limit, .. } = &plan else {
        panic!("expected Limit, got {plan:?}");
    };
    assert_eq!(*limit, Some(25));
    let PhysicalPlan::Project { input, .. } = input.as_ref() else {
        panic!("expected Project, got {input:?}");
    };
    let PhysicalPlan::HashJoin {
        left,
        right,
        build_side,
        sink,
        output_swapped,
        limit_hint,
        ..
    } = input.as_ref()
    else {
        panic!("expected HashJoin, got {input:?}");
    };
    assert_eq!(*build_side, JoinBuildSide::Right);
    assert_eq!(*sink, JoinSink::StreamChunks);
    assert!(*output_swapped);
    assert_eq!(*limit_hint, Some(25));
    assert!(matches!(
        left.as_ref(),
        PhysicalPlan::ParallelTableScan {
            table_id: TableId(601),
            needed_cols: Some(cols),
            ..
        } if cols == &[0, 1]
    ));
    assert!(matches!(
        right.as_ref(),
        PhysicalPlan::ParallelTableScan {
            table_id: TableId(602),
            needed_cols: Some(cols),
            ..
        } if cols == &[0, 1]
    ));
}

#[test]
fn plan_box_and_with_dml() {
    let cat = make_catalog();
    let mut cache = PlanCache::new(32);

    let push_plan = plan_sql_cached(&cat, &mut cache, "BOX PUSH events KEY $1 PAYLOAD $2").unwrap();
    assert!(matches!(
        push_plan.plan,
        PhysicalPlan::BoxOp(BoxOpPlan::Push {
            ref box_name,
            key_expr: BoundExpr::Param { idx: ParamIdx(0), .. },
            payload_expr: BoundExpr::Param { idx: ParamIdx(1), .. },
            ..
        }) if box_name == "events"
    ));
    assert_eq!(push_plan.output_cols.len(), 1);
    assert_eq!(push_plan.output_cols[0].name, "seq");

    let push_hit = plan_sql_cached(&cat, &mut cache, "BOX PUSH events KEY $1 PAYLOAD $2").unwrap();
    assert_eq!(push_hit.plan, push_plan.plan);
    assert!(cache.hits() >= 1);

    let with_ins = plan_sql_cached(
        &cat,
        &mut cache,
        "WITH popped AS (BOX POP events LIMIT 2) INSERT INTO users (id, tenant_id, email, tier, balance) SELECT seq, 1, 'a@b', 'pro', 0 FROM popped",
    )
    .unwrap();
    let PhysicalPlan::WriteCtePipeline(pipe) = &with_ins.plan else {
        panic!("expected WriteCtePipeline, got {:?}", with_ins.plan);
    };
    assert_eq!(pipe.steps.len(), 2);
    assert_eq!(pipe.outer_dml, Some(OuterDmlKind::Insert));
    assert!(matches!(
        pipe.steps[0].kind,
        WriteCteStepKind::BoxPop { limit: 2, .. }
    ));
    assert!(matches!(
        pipe.steps[1].kind,
        WriteCteStepKind::InsertFromCte { src_cte_idx: 0, .. }
    ));
}

#[test]
fn ordered_and_partial_index_plan() {
    use zenon_core::{IndexPredAtom, IndexPredOp};

    let mut cat = TestCatalog::new();
    let mut events = TableSchema::new(
        TableId(701),
        TenantId(1),
        DbId(1),
        "events".into(),
        vec![
            col("id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
            col("created_at", ColType::Int64, false),
            col("email", ColType::Text, false),
            col("deleted_at", ColType::Int64, true),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    );
    events.indexes.push(IndexDef {
        id: IndexId(701),
        name: "idx_events_tenant_ts".into(),
        table_id: TableId(701),
        cols: vec![1, 2],
        col_desc: vec![false, false],
        unique: false,
        kind: IndexKind::Global,
        predicate: Vec::new(),
    });
    events.indexes.push(IndexDef {
        id: IndexId(702),
        name: "idx_events_active_email".into(),
        table_id: TableId(701),
        cols: vec![3],
        col_desc: vec![false],
        unique: true,
        kind: IndexKind::Global,
        predicate: vec![IndexPredAtom {
            col: 4,
            op: IndexPredOp::IsNull,
        }],
    });
    cat.add_table(events);

    let ddl = parse_sql(
        "CREATE UNIQUE INDEX idx_active ON events (tenant_id ASC, created_at DESC) WHERE deleted_at IS NULL",
    )
    .unwrap();
    assert!(matches!(
        ddl,
        Statement::CreateIndex(CreateIndexStmt {
            unique: true,
            ref columns,
            predicate: Some(_),
            ..
        }) if columns.len() == 2 && !columns[0].desc && columns[1].desc
    ));

    let cursor_plan = plan_sql(
        &cat,
        "SELECT id, created_at FROM events WHERE tenant_id = 7 AND created_at < 1000 ORDER BY created_at DESC LIMIT 20",
    )
    .unwrap();
    let PhysicalPlan::Limit { input, limit, .. } = &cursor_plan else {
        panic!("expected Limit(IndexLookup), got {cursor_plan:?}");
    };
    assert_eq!(*limit, Some(20));
    assert!(matches!(
        input.as_ref(),
        PhysicalPlan::IndexLookup {
            index_id: IndexId(701),
            reverse: true,
            limit_hint: Some(20),
            range: Some(IndexRangePlan { upper: Some(_), .. }),
            ..
        }
    ));

    let partial_hit = plan_sql(
        &cat,
        "SELECT id FROM events WHERE email = 'a@b.c' AND deleted_at IS NULL",
    )
    .unwrap();
    assert!(matches!(
        partial_hit,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(702),
            ..
        }
    ));

    let partial_miss = plan_sql(&cat, "SELECT id FROM events WHERE email = 'a@b.c'").unwrap();
    assert!(matches!(partial_miss, PhysicalPlan::ParallelTableScan { .. }));

    let like_plan = plan_sql(
        &cat,
        "SELECT id FROM events WHERE email LIKE 'alice%' AND deleted_at IS NULL",
    )
    .unwrap();
    assert!(matches!(
        like_plan,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(702),
            range: Some(IndexRangePlan {
                like_prefix: Some(ref p),
                ..
            }),
            ..
        } if p == "alice"
    ));

    let ok_conflict = plan_sql(
        &cat,
        "INSERT INTO events (id, tenant_id, created_at, email) VALUES (1, 1, 10, 'a@b') ON CONFLICT (email) DO NOTHING",
    )
    .unwrap();
    assert!(matches!(
        ok_conflict,
        PhysicalPlan::DmlInsert {
            on_conflict: Some(BoundOnConflict::DoNothing { ref target_cols }),
            ..
        } if target_cols == &[3]
    ));
    assert!(
        plan_sql(
            &cat,
            "INSERT INTO events (id, tenant_id, created_at, email) VALUES (1, 1, 10, 'a@b') ON CONFLICT (tenant_id) DO NOTHING",
        )
        .is_err()
    );
}

#[test]
fn index_coverage_matrix() {
    use zenon_core::{IndexPredAtom, IndexPredOp};

    let mut cat = TestCatalog::new();
    let mut orders = TableSchema::new(
        TableId(81),
        TenantId(1),
        DbId(1),
        "orders".into(),
        vec![
            col("id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
            col("bal", ColType::Decimal64(2), false),
            col("ver", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    );
    orders.indexes.push(IndexDef {
        id: IndexId(801),
        name: "idx_orders_tenant_bal".into(),
        table_id: TableId(81),
        cols: vec![1, 2],
        col_desc: vec![false, false],
        unique: false,
        kind: IndexKind::Global,
        predicate: Vec::new(),
    });
    orders.indexes.push(IndexDef {
        id: IndexId(802),
        name: "idx_orders_low_bal".into(),
        table_id: TableId(81),
        cols: vec![2],
        col_desc: vec![false],
        unique: false,
        kind: IndexKind::Global,
        predicate: vec![IndexPredAtom {
            col: 2,
            op: IndexPredOp::Lt(Value::Decimal64 {
                val: 10_000,
                scale: 2,
            }),
        }],
    });
    cat.add_table(orders);

    let mut items = TableSchema::new(
        TableId(82),
        TenantId(1),
        DbId(1),
        "items".into(),
        vec![
            col("id", ColType::Int64, false),
            col("order_id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
    );
    items.indexes.push(IndexDef {
        id: IndexId(803),
        name: "idx_items_tenant".into(),
        table_id: TableId(82),
        cols: vec![2],
        col_desc: vec![false],
        unique: false,
        kind: IndexKind::Global,
        predicate: Vec::new(),
    });
    cat.add_table(items);

    let unsound_partial = plan_sql(&cat, "SELECT id FROM orders WHERE bal < 500").unwrap();
    assert!(
        matches!(unsound_partial, PhysicalPlan::ParallelTableScan { .. }),
        "bal < 500 must NOT match partial index bal < 100.00: {unsound_partial:?}"
    );
    let sound_partial = plan_sql(&cat, "SELECT id FROM orders WHERE bal < 50").unwrap();
    assert!(matches!(
        sound_partial,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(802),
            ..
        }
    ));
    let between_partial =
        plan_sql(&cat, "SELECT id FROM orders WHERE bal BETWEEN 10 AND 90").unwrap();
    assert!(matches!(
        between_partial,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(802),
            ..
        }
    ));
    let in_partial = plan_sql(&cat, "SELECT id FROM orders WHERE bal IN (10, 50)").unwrap();
    assert!(matches!(
        in_partial,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(802),
            ..
        }
    ));

    let join_plan = plan_sql(
        &cat,
        "SELECT o.id, i.id FROM orders o JOIN items i ON o.id = i.order_id WHERE o.tenant_id = 7 AND i.tenant_id = 7",
    )
    .unwrap();
    let join_exp = format_explain(&join_plan).join("\n");
    assert!(
        !join_exp.contains("ParallelTableScan"),
        "JOIN pushdown must upgrade both scans:\n{join_exp}"
    );

    let upd_pk_extra =
        plan_sql(&cat, "UPDATE orders SET ver = ver + 1 WHERE id = 42 AND ver = 5").unwrap();
    assert!(matches!(
        upd_pk_extra,
        PhysicalPlan::DmlUpdate {
            access: DmlAccessPath::PkPoint(_),
            ..
        }
    ));

    let wcte_idx = plan_sql(
        &cat,
        "WITH u AS (UPDATE orders SET ver = ver + 1 WHERE tenant_id = 7 RETURNING id) SELECT id FROM u",
    )
    .unwrap();
    let PhysicalPlan::WriteCtePipeline(pipe) = wcte_idx else {
        panic!("expected WriteCtePipeline");
    };
    assert!(matches!(
        &pipe.steps[0].kind,
        WriteCteStepKind::Update {
            access: DmlAccessPath::Index(idx),
            ..
        } if idx.index_id == IndexId(801)
    ));

    let pk_in = plan_sql(&cat, "SELECT id FROM orders WHERE id IN (1, 2, 3)").unwrap();
    assert!(matches!(pk_in, PhysicalPlan::PkMultiLookup { .. }));
    let pk_or = plan_sql(&cat, "SELECT id FROM orders WHERE id = 1 OR id = 2").unwrap();
    assert!(matches!(pk_or, PhysicalPlan::PkMultiLookup { .. }));
    let idx_or = plan_sql(
        &cat,
        "SELECT id FROM orders WHERE tenant_id = 7 OR tenant_id = 8",
    )
    .unwrap();
    assert!(matches!(
        idx_or,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(801),
            range: Some(IndexRangePlan { ref in_list, .. }),
            ..
        } if in_list.len() == 2
    ));

    let multi_bound = plan_sql(
        &cat,
        "SELECT id FROM orders WHERE tenant_id = 7 AND bal >= 100 AND bal >= 200 AND bal <= 500 AND bal <= 300",
    )
    .unwrap();
    assert!(matches!(
        multi_bound,
        PhysicalPlan::IndexLookup {
            index_id: IndexId(801),
            residual_filter: None,
            range: Some(IndexRangePlan {
                lower: Some(BoundRangeBound {
                    expr: BoundExpr::Literal(Value::Decimal64 { val: 20_000, scale: 2 }),
                    inclusive: true,
                }),
                upper: Some(BoundRangeBound {
                    expr: BoundExpr::Literal(Value::Decimal64 { val: 30_000, scale: 2 }),
                    inclusive: true,
                }),
                ..
            }),
            ..
        }
    ));

    let cast_pk = plan_sql(&cat, "SELECT id FROM orders WHERE id::BIGINT = 42").unwrap();
    assert!(matches!(cast_pk, PhysicalPlan::PkPointLookup { .. }));
}
