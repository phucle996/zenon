use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::vocab::{
    KEYWORD_BUCKET_LUT, KEYWORD_CLASS_LUT, KEYWORD_COUNT, KEYWORD_ENTRIES, KEYWORD_STR_LUT,
    KW_CLASS_ADMIN, KW_CLASS_AGG, KW_CLASS_AUTO_ID, KW_CLASS_CLAUSE, KW_CLASS_DDL, KW_CLASS_DML,
    KW_CLASS_TX, KW_CLASS_TYPE, KeywordId, VOCAB_LUT_LEN, fast_hash_bytes_asm, fast_hash_u64_asm,
    fast_range_asm, keyword_class, keyword_str, lookup_keyword_lut_asm,
};
use zenon_core::{
    AutoIdKind, ColDef, ColType, DbId, NamespaceId, SECTOR_SIZE, TableId, TableSchema, Value,
    ZenonError,
};
use zenon_identity::{ActorContext, IdentityEngine, PermMask, check_perm_fast};
use zenon_planner::{
    BoundExpr, CatalogProvider, MicroPlanCache, PhysicalPlan, Statement, WriteCteStepKind,
    compute_micro_query_hash, parse_sql, plan_statement_with_micro_cache, required_permissions,
};
use zenon_server::ZenonEngine;
use zenon_sim::{SimRng, SimulatedEnv};
use zenon_wal::WalConfig;

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zenon_p14_{tag}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockCatalog {
    ns_id: u32,
    epoch: u64,
    by_name: HashMap<String, TableSchema>,
    by_id: HashMap<TableId, TableSchema>,
}

impl MockCatalog {
    fn new(ns_id: u32, schemas: Vec<TableSchema>) -> Self {
        let mut by_name = HashMap::new();
        let mut by_id = HashMap::new();
        for s in schemas {
            by_name.insert(s.name.to_ascii_lowercase(), s.clone());
            by_id.insert(s.id, s);
        }
        Self {
            ns_id,
            epoch: 1,
            by_name,
            by_id,
        }
    }
}

impl CatalogProvider for MockCatalog {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.by_name.get(&name.to_ascii_lowercase())
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.by_id.get(&id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id
    }
}

fn col_def(name: &str, col_type: ColType, nullable: bool, auto_id: AutoIdKind) -> ColDef {
    ColDef {
        name: name.into(),
        col_type,
        nullable,
        fixed_offset: 0,
        var_slot: 0,
        auto_id,
    }
}

fn test_wal_cfg() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

#[test]
fn vocab_lut_fuzz_500() {
    let mut rng = SimRng::new(0x5A56_4F43_0000_0014);

    assert_eq!(KEYWORD_ENTRIES.len(), KEYWORD_COUNT);
    assert_eq!(KEYWORD_STR_LUT[0], "");
    assert_eq!(KEYWORD_CLASS_LUT[0], 0);

    let mut visited = vec![false; KEYWORD_COUNT];
    let mut canonical_set: HashSet<String> = HashSet::with_capacity(KEYWORD_COUNT);
    let mut max_kw_len = 0usize;

    for (letter_idx, &(start, count)) in KEYWORD_BUCKET_LUT.iter().enumerate() {
        let expected_first = b'A' + (letter_idx as u8);
        let s = start as usize;
        let c = count as usize;
        assert!(s + c <= KEYWORD_COUNT);
        for (offset, &(kw_bytes, kw_id)) in KEYWORD_ENTRIES[s..s + c].iter().enumerate() {
            assert!(!visited[s + offset]);
            visited[s + offset] = true;
            assert_eq!(kw_bytes[0], expected_first);
            assert_eq!(keyword_str(kw_id).as_bytes(), kw_bytes);
            assert_ne!(keyword_class(kw_id), 0);
            max_kw_len = max_kw_len.max(kw_bytes.len());
            canonical_set.insert(std::str::from_utf8(kw_bytes).unwrap().to_owned());

            assert_eq!(lookup_keyword_lut_asm(kw_bytes), Some(kw_id));
            let lower: Vec<u8> = kw_bytes.iter().map(u8::to_ascii_lowercase).collect();
            assert_eq!(lookup_keyword_lut_asm(&lower), Some(kw_id));

            for _ in 0..4 {
                let mut perm = kw_bytes.to_vec();
                let bits = rng.next_u64();
                for (i, b) in perm.iter_mut().enumerate() {
                    if ((bits >> (i & 63)) & 1) == 1 {
                        *b = b.to_ascii_lowercase();
                    }
                }
                assert_eq!(lookup_keyword_lut_asm(&perm), Some(kw_id));
            }
        }
    }
    assert!(visited.into_iter().all(|v| v));

    for unused in (KEYWORD_COUNT + 1)..VOCAB_LUT_LEN {
        assert_eq!(KEYWORD_STR_LUT[unused], "");
        assert_eq!(KEYWORD_CLASS_LUT[unused], 0);
    }

    assert_ne!(keyword_class(KeywordId::Select) & KW_CLASS_DML, 0);
    assert_ne!(keyword_class(KeywordId::Create) & KW_CLASS_DDL, 0);
    assert_ne!(keyword_class(KeywordId::Uuid) & KW_CLASS_TYPE, 0);
    assert_ne!(keyword_class(KeywordId::BigSerial) & KW_CLASS_AUTO_ID, 0);
    assert_ne!(keyword_class(KeywordId::Commit) & KW_CLASS_TX, 0);
    assert_ne!(keyword_class(KeywordId::Exists) & KW_CLASS_CLAUSE, 0);
    assert_ne!(keyword_class(KeywordId::Count) & KW_CLASS_AGG, 0);
    assert_ne!(keyword_class(KeywordId::Namespace) & KW_CLASS_ADMIN, 0);

    let mut non_kw_checked = 0usize;
    for case in 0..500usize {
        let probe: Vec<u8> = match case % 6 {
            0 => Vec::new(),
            1 => vec![(b'a' + (rng.next_u64() % 26) as u8)],
            2 => {
                let len = max_kw_len + 1 + ((rng.next_u64() as usize) % 12);
                (0..len)
                    .map(|_| b'a' + (rng.next_u64() % 26) as u8)
                    .collect()
            }
            3 => {
                let len = 2 + ((rng.next_u64() as usize) % 10);
                let mut buf: Vec<u8> = (0..len)
                    .map(|_| 0x80u8 | ((rng.next_u64() & 0x7F) as u8))
                    .collect();
                buf[0] = 0xFF;
                buf
            }
            4 => {
                let (kw_bytes, _) = KEYWORD_ENTRIES[(rng.next_u64() as usize) % KEYWORD_COUNT];
                let mut buf = kw_bytes.to_vec();
                buf.push(b'_');
                buf
            }
            _ => {
                let len = 2 + ((rng.next_u64() as usize) % max_kw_len);
                let mut buf: Vec<u8> = (0..len)
                    .map(|_| b'a' + (rng.next_u64() % 26) as u8)
                    .collect();
                let upper = std::str::from_utf8(&buf).unwrap().to_ascii_uppercase();
                if canonical_set.contains(&upper) {
                    buf.push(b'z');
                }
                buf
            }
        };
        assert_eq!(
            lookup_keyword_lut_asm(&probe),
            None,
            "unexpected keyword hit on fuzz case {case}: {probe:?}"
        );
        non_kw_checked += 1;
    }

    println!(
        "[phase14_vocab_lut] keywords={KEYWORD_COUNT} max_len={max_kw_len} non_kw_fuzz={non_kw_checked}"
    );
}

#[test]
fn fast_hash_range_10k() {
    let mut rng = SimRng::new(0x5A48_4153_0000_0014);
    let bucket_choices = [
        1u64,
        3,
        6,
        7,
        8,
        12,
        13,
        31,
        64,
        97,
        100,
        256,
        1009,
        u64::MAX,
    ];

    for _ in 0..10_000 {
        let h = rng.next_u64();
        let n = bucket_choices[(rng.next_u64() as usize) % bucket_choices.len()];
        let idx = fast_range_asm(h, n);
        assert!(idx < n);
        assert_eq!(fast_range_asm(0, n), 0);
        assert!(fast_range_asm(u64::MAX, n) < n);
    }

    for buckets in [8usize, 12usize] {
        let samples = 4_800u64;
        let expected = (samples as f64) / (buckets as f64);
        let mut counts = vec![0u64; buckets];
        for i in 0..samples {
            let h = fast_hash_u64_asm(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let b = fast_range_asm(h, buckets as u64) as usize;
            counts[b] += 1;
        }
        for &c in &counts {
            let ratio = (c as f64) / expected;
            assert!(
                (0.75..=1.25).contains(&ratio),
                "bucket skew ratio={ratio:.3} for buckets={buckets}"
            );
        }
    }

    let mut seen_u64 = HashSet::with_capacity(4_096);
    for i in 0..4_096u64 {
        assert!(seen_u64.insert(fast_hash_u64_asm(i)));
    }

    for case in 0..256usize {
        let len = 1 + ((rng.next_u64() as usize) % 64);
        let mut data = vec![0u8; len];
        for b in &mut data {
            *b = (rng.next_u64() & 0xFF) as u8;
        }
        let h0 = fast_hash_bytes_asm(&data);
        assert_eq!(h0, fast_hash_bytes_asm(&data));
        let mut flipped = data.clone();
        flipped[case % len] ^= 1u8 << ((case / len) % 8);
        assert_ne!(h0, fast_hash_bytes_asm(&flipped));
    }

    println!("[phase14_hash_fastrange] pairs=10000 u64_unique=4096 byte_flips=256");
}

#[test]
fn wcte_micro_cache_dst() {
    const SEEDS: u64 = 150;

    let orders = TableSchema::new(
        TableId(1),
        NamespaceId(1),
        DbId(1),
        "orders".into(),
        vec![
            col_def("id", ColType::Int64, false, AutoIdKind::BigSerial),
            col_def("uid", ColType::Int64, false, AutoIdKind::None),
            col_def("amt", ColType::Int64, false, AutoIdKind::None),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );
    let items = TableSchema::new(
        TableId(2),
        NamespaceId(1),
        DbId(1),
        "items".into(),
        vec![
            col_def("id", ColType::Int64, false, AutoIdKind::BigSerial),
            col_def("oid", ColType::Int64, false, AutoIdKind::None),
            col_def("qty", ColType::Int64, false, AutoIdKind::None),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );
    let audit = TableSchema::new(
        TableId(3),
        NamespaceId(1),
        DbId(1),
        "audit".into(),
        vec![
            col_def("id", ColType::Int64, false, AutoIdKind::BigSerial),
            col_def("oid", ColType::Int64, false, AutoIdKind::None),
            col_def("qty", ColType::Int64, false, AutoIdKind::None),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );

    let cat_ns1 = MockCatalog::new(1, vec![orders.clone(), items.clone(), audit.clone()]);
    let cat_ns2 = MockCatalog::new(2, vec![orders, items, audit]);
    let mut cache = MicroPlanCache::new(64);
    let mut rng = SimRng::new(0x5A4D_4943_0000_0014);

    for seed in 0..SEEDS {
        let uid1 = 100 + (rng.next_u64() % 10_000) as i64;
        let amt1 = 10 + (rng.next_u64() % 500) as i64;
        let qty1 = 1 + (rng.next_u64() % 50) as i64;

        let uid2 = uid1 + 777;
        let amt2 = amt1 + 333;
        let qty2 = qty1 + 19;

        let sql_a = format!(
            "WITH a_{seed} AS (INSERT INTO orders (uid, amt) VALUES ({uid1}, {amt1}) RETURNING id), \
             b_{seed} AS (INSERT INTO items (oid, qty) SELECT id, {qty1} FROM a_{seed} RETURNING oid) \
             SELECT (SELECT COUNT(*) FROM a_{seed}), (SELECT COUNT(*) FROM b_{seed})"
        );
        let sql_b = format!(
            "WITH x_{seed} AS (INSERT INTO orders (uid, amt) VALUES ({uid2}, {amt2}) RETURNING id), \
             y_{seed} AS (INSERT INTO items (oid, qty) SELECT id, {qty2} FROM x_{seed} RETURNING oid) \
             SELECT (SELECT COUNT(*) FROM x_{seed}), (SELECT COUNT(*) FROM y_{seed})"
        );

        let stmt_a = parse_sql(&sql_a).unwrap();
        let stmt_b = parse_sql(&sql_b).unwrap();

        if let (Statement::Query(qa), Statement::Query(qb)) = (&stmt_a, &stmt_b) {
            let h_a0 = compute_micro_query_hash(1, &qa.ctes[0].body, &qa.ctes[0].col_aliases, &[]);
            let h_b0 = compute_micro_query_hash(1, &qb.ctes[0].body, &qb.ctes[0].col_aliases, &[]);
            assert_eq!(h_a0, h_b0);

            let h_a1 = compute_micro_query_hash(
                1,
                &qa.ctes[1].body,
                &qa.ctes[1].col_aliases,
                &[qa.ctes[0].name.as_str()],
            );
            let h_b1 = compute_micro_query_hash(
                1,
                &qb.ctes[1].body,
                &qb.ctes[1].col_aliases,
                &[qb.ctes[0].name.as_str()],
            );
            assert_eq!(h_a1, h_b1);

            let h_ns2 = compute_micro_query_hash(2, &qa.ctes[0].body, &qa.ctes[0].col_aliases, &[]);
            assert_ne!(h_a0, h_ns2);
        }

        let hits_before = cache.hits();
        let plan_a = plan_statement_with_micro_cache(&cat_ns1, &stmt_a, &mut cache).unwrap();
        let hits_mid = cache.hits();
        let plan_b = plan_statement_with_micro_cache(&cat_ns1, &stmt_b, &mut cache).unwrap();
        let hits_after = cache.hits();

        if seed == 0 {
            assert_eq!(hits_mid, hits_before);
        }
        assert_eq!(hits_after - hits_mid, 2);

        let PhysicalPlan::WriteCtePipeline(pipe_a) = plan_a else {
            panic!("expected WriteCtePipeline for plan_a");
        };
        let PhysicalPlan::WriteCtePipeline(pipe_b) = plan_b else {
            panic!("expected WriteCtePipeline for plan_b");
        };
        assert_eq!(pipe_b.micro_cache_hits, 2);
        assert_eq!(pipe_a.steps[0].micro_hash, pipe_b.steps[0].micro_hash);
        assert_eq!(pipe_a.steps[1].micro_hash, pipe_b.steps[1].micro_hash);

        match &pipe_b.steps[0].kind {
            WriteCteStepKind::InsertValues { rows, .. } => {
                assert_eq!(rows[0][0], BoundExpr::Literal(Value::Int64(uid2)));
                assert_eq!(rows[0][1], BoundExpr::Literal(Value::Int64(amt2)));
            }
            other => panic!("unexpected step 0 kind: {other:?}"),
        }
        match &pipe_b.steps[1].kind {
            WriteCteStepKind::InsertFromCte { select_exprs, .. } => {
                assert_eq!(select_exprs[1], BoundExpr::Literal(Value::Int64(qty2)));
            }
            other => panic!("unexpected step 1 kind: {other:?}"),
        }

        let sql_audit = format!(
            "WITH a_{seed} AS (INSERT INTO orders (uid, amt) VALUES ({uid1}, {amt1}) RETURNING id), \
             b_{seed} AS (INSERT INTO audit (oid, qty) SELECT id, {qty1} FROM a_{seed} RETURNING oid) \
             SELECT (SELECT COUNT(*) FROM b_{seed})"
        );
        let stmt_audit = parse_sql(&sql_audit).unwrap();
        let plan_audit =
            plan_statement_with_micro_cache(&cat_ns1, &stmt_audit, &mut cache).unwrap();
        let PhysicalPlan::WriteCtePipeline(pipe_audit) = plan_audit else {
            panic!("expected WriteCtePipeline for audit");
        };
        assert_ne!(pipe_audit.steps[1].micro_hash, pipe_a.steps[1].micro_hash);
        match &pipe_audit.steps[1].kind {
            WriteCteStepKind::InsertFromCte { table_id, .. } => {
                assert_eq!(*table_id, TableId(3));
            }
            other => panic!("unexpected audit step 1 kind: {other:?}"),
        }

        let plan_ns2 = plan_statement_with_micro_cache(&cat_ns2, &stmt_a, &mut cache).unwrap();
        let PhysicalPlan::WriteCtePipeline(pipe_ns2) = plan_ns2 else {
            panic!("expected WriteCtePipeline for ns2");
        };
        assert_ne!(pipe_ns2.steps[0].micro_hash, pipe_a.steps[0].micro_hash);
    }

    println!(
        "[phase14_micro_cache_dst] seeds={SEEDS} hits={} misses={} entries={}",
        cache.hits(),
        cache.misses(),
        cache.len()
    );
}

#[test]
fn wcte_atomicity_dst() {
    const SEEDS: u64 = 150;

    let guard = TempDirGuard::new("wcte_dst");
    let env = SimulatedEnv::new(0x5A57_4354_4514);
    let mut engine = ZenonEngine::open(env, guard.path(), test_wal_cfg()).unwrap();
    let mut sess = None;

    engine
        .execute_sql_statement(
            &mut sess,
            "CREATE TABLE orders (id BIGSERIAL PRIMARY KEY, uid BIGINT NOT NULL, amt BIGINT NOT NULL)",
            &[],
        )
        .unwrap();
    engine
        .execute_sql_statement(
            &mut sess,
            "CREATE TABLE items (id BIGSERIAL PRIMARY KEY, oid BIGINT NOT NULL, qty BIGINT NOT NULL)",
            &[],
        )
        .unwrap();
    engine
        .execute_sql_statement(
            &mut sess,
            "CREATE TABLE audit (id BIGSERIAL PRIMARY KEY, oid BIGINT NOT NULL, note TEXT NOT NULL)",
            &[],
        )
        .unwrap();
    engine
        .execute_sql_statement(
            &mut sess,
            "CREATE TABLE posts (id BIGINT PRIMARY KEY, likes_cnt BIGINT NOT NULL)",
            &[],
        )
        .unwrap();
    engine
        .execute_sql_statement(
            &mut sess,
            "CREATE TABLE likes (k BIGINT PRIMARY KEY, pid BIGINT NOT NULL)",
            &[],
        )
        .unwrap();

    for post_id in 1i64..=16 {
        engine
            .execute_sql_statement(
                &mut sess,
                &format!("INSERT INTO posts (id, likes_cnt) VALUES ({post_id}, 0)"),
                &[],
            )
            .unwrap();
    }

    let id_engine = IdentityEngine::new_with_root("root_p14", None).unwrap();
    let root = ActorContext::root();
    let (owner_r, _) = id_engine
        .create_role(
            &root,
            "ns1_owner",
            Some(200),
            PermMask::CREATE_ROLE
                | PermMask::CREATE_USER
                | PermMask::GRANT_PERM
                | PermMask::SELECT
                | PermMask::INSERT,
        )
        .unwrap();
    let (owner_u, _) = id_engine
        .create_user(&root, "owner1", "pw", owner_r)
        .unwrap();
    id_engine
        .transfer_namespace_owner(&root, "owner1", 1)
        .unwrap();
    let owner1 = id_engine
        .snapshot()
        .resolve_session_for_namespace(owner_u, 1)
        .unwrap()
        .to_actor();
    let (limited_role, _) = id_engine
        .create_role(
            &owner1,
            "order_writer_no_audit",
            Some(100),
            PermMask::SELECT,
        )
        .unwrap();
    id_engine
        .grant_perm(&owner1, limited_role, Some(1), PermMask::INSERT)
        .unwrap();
    id_engine
        .grant_perm(&owner1, limited_role, Some(2), PermMask::INSERT)
        .unwrap();
    let (u_limited, _) = id_engine
        .create_user(&owner1, "limited_worker", "pw", limited_role)
        .unwrap();
    let id_snap = id_engine.snapshot();
    let limited_sess = id_snap.resolve_session_for_namespace(u_limited, 1).unwrap();

    let mut rng = SimRng::new(0x5A57_4354_0000_0014);
    let mut expected_orders = 0i64;
    let mut expected_likes: HashSet<i64> = HashSet::new();
    let mut expected_post_counts = [0i64; 17];
    let mut rollbacks_verified = 0u64;
    let mut crash_recoveries = 0u64;
    let mut guard_toggles = 0u64;
    let mut perm_rejects = 0u64;

    for seed in 0..SEEDS {
        let uid = 10 + (seed as i64);
        let amt = 100 + (rng.next_u64() % 900) as i64;
        let qty = 1 + (rng.next_u64() % 20) as i64;

        let atomic_sql = format!(
            "WITH o AS (INSERT INTO orders (uid, amt) VALUES ({uid}, {amt}) RETURNING id), \
             i AS (INSERT INTO items (oid, qty) SELECT id, {qty} FROM o RETURNING oid), \
             a AS (INSERT INTO audit (oid, note) SELECT id, 'ok_{seed}' FROM o RETURNING oid) \
             SELECT (SELECT COUNT(*) FROM o), (SELECT COUNT(*) FROM i), (SELECT COUNT(*) FROM a)"
        );

        let stmt = parse_sql(&atomic_sql).unwrap();
        let req_perms = required_permissions(&stmt);
        let mut perm_denied = false;
        for (mask, table_opt) in &req_perms {
            let tid = match *table_opt {
                Some("orders") => Some(1u32),
                Some("items") => Some(2u32),
                Some("audit") => Some(3u32),
                _ => None,
            };
            if check_perm_fast(&limited_sess, &id_snap, *mask, tid).is_err() {
                perm_denied = true;
                break;
            }
        }
        assert!(perm_denied);
        perm_rejects += 1;

        let orders_before_perm = engine
            .execute_sql_statement(&mut sess, "SELECT COUNT(*) FROM orders", &[])
            .unwrap();
        assert_eq!(orders_before_perm.rows[0][0], Value::Int64(expected_orders));

        let barriers_before = engine.stats().wal_sync_barriers;
        let res = engine
            .execute_sql_statement(&mut sess, &atomic_sql, &[])
            .unwrap();
        let barriers_after = engine.stats().wal_sync_barriers;
        assert_eq!(barriers_after - barriers_before, 1);
        assert_eq!(res.rows.len(), 1);
        assert_eq!(
            res.rows[0],
            vec![Value::Int64(1), Value::Int64(1), Value::Int64(1)]
        );
        expected_orders += 1;

        let post_id = 1 + ((rng.next_u64() % 16) as i64);
        let like_key = post_id * 1_000 + ((rng.next_u64() % 4) as i64);
        let was_liked = expected_likes.contains(&like_key);

        let toggle_sql = format!(
            "WITH del AS (DELETE FROM likes WHERE k = {like_key} RETURNING pid), \
             ins AS (INSERT INTO likes (k, pid) SELECT {like_key}, {post_id} WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING pid), \
             dec_p AS (UPDATE posts SET likes_cnt = likes_cnt - 1 WHERE id = {post_id} AND EXISTS (SELECT 1 FROM del) RETURNING likes_cnt), \
             inc_p AS (UPDATE posts SET likes_cnt = likes_cnt + 1 WHERE id = {post_id} AND NOT EXISTS (SELECT 1 FROM del) RETURNING likes_cnt) \
             SELECT EXISTS (SELECT 1 FROM ins), (SELECT COUNT(*) FROM del)"
        );
        let t_barriers_before = engine.stats().wal_sync_barriers;
        let t_res = engine
            .execute_sql_statement(&mut sess, &toggle_sql, &[])
            .unwrap();
        assert_eq!(engine.stats().wal_sync_barriers - t_barriers_before, 1);

        if was_liked {
            expected_likes.remove(&like_key);
            expected_post_counts[post_id as usize] -= 1;
            assert_eq!(t_res.rows[0], vec![Value::Bool(false), Value::Int64(1)]);
        } else {
            expected_likes.insert(like_key);
            expected_post_counts[post_id as usize] += 1;
            assert_eq!(t_res.rows[0], vec![Value::Bool(true), Value::Int64(0)]);
        }
        guard_toggles += 1;

        if let Some(&existing_like) = expected_likes.iter().next() {
            let fail_sql = format!(
                "WITH o AS (INSERT INTO orders (uid, amt) VALUES ({uid}, 9999) RETURNING id), \
                 boom AS (INSERT INTO likes (k, pid) VALUES ({existing_like}, {post_id}) RETURNING k) \
                 SELECT (SELECT COUNT(*) FROM o)"
            );
            let fail_res = engine.execute_sql_statement(&mut sess, &fail_sql, &[]);
            assert!(matches!(fail_res, Err(ZenonError::DuplicateKey(_))));
            let ord_cnt = engine
                .execute_sql_statement(&mut sess, "SELECT COUNT(*) FROM orders", &[])
                .unwrap();
            assert_eq!(ord_cnt.rows[0][0], Value::Int64(expected_orders));
            rollbacks_verified += 1;
        }

        if seed % 25 == 24 {
            let mut sim_env = engine.close().unwrap();
            sim_env.crash_power_loss();
            engine = ZenonEngine::open(sim_env, guard.path(), test_wal_cfg()).unwrap();

            let ord_cnt = engine
                .execute_sql_statement(&mut sess, "SELECT COUNT(*) FROM orders", &[])
                .unwrap();
            let itm_cnt = engine
                .execute_sql_statement(&mut sess, "SELECT COUNT(*) FROM items", &[])
                .unwrap();
            let aud_cnt = engine
                .execute_sql_statement(&mut sess, "SELECT COUNT(*) FROM audit", &[])
                .unwrap();
            let like_cnt = engine
                .execute_sql_statement(&mut sess, "SELECT COUNT(*) FROM likes", &[])
                .unwrap();
            assert_eq!(ord_cnt.rows[0][0], Value::Int64(expected_orders));
            assert_eq!(itm_cnt.rows[0][0], Value::Int64(expected_orders));
            assert_eq!(aud_cnt.rows[0][0], Value::Int64(expected_orders));
            assert_eq!(
                like_cnt.rows[0][0],
                Value::Int64(expected_likes.len() as i64)
            );

            for (pid, &expected_cnt) in expected_post_counts.iter().enumerate().skip(1) {
                let pr = engine
                    .execute_sql_statement(
                        &mut sess,
                        &format!("SELECT likes_cnt FROM posts WHERE id = {pid}"),
                        &[],
                    )
                    .unwrap();
                assert_eq!(pr.rows[0][0], Value::Int64(expected_cnt));
            }
            crash_recoveries += 1;
        }
    }

    println!(
        "[phase14_wcte_dst] seeds={SEEDS} atomic_orders={expected_orders} guard_toggles={guard_toggles} rollbacks={rollbacks_verified} crash_recoveries={crash_recoveries} perm_rejects={perm_rejects}"
    );
}
