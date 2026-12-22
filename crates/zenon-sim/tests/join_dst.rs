use std::collections::BTreeMap;

use zenon_core::{
    BucketId, ColDef, ColType, DbId, IndexId, PartitionSpec, Result, TableId, TableSchema,
    TenantId, VECTOR_BATCH_SIZE, Value, ZenonError, types::schema::encode_key_into,
};
use zenon_planner::{
    BinOpAst, BoundExpr, CatalogProvider, DdlPlan, JoinSink, JoinType, OutputCol, PhysicalPlan,
    TxControlPlan, compile_sql, plan_sql,
};
use zenon_worker::{
    BatchCursor, EMPTY_SLOT, FlatHashBuildI64, FlatHashProbeBytes, FlatHashProbeI64,
    FlatJoinBuildArena, InsertOutcome, PARALLEL_SCAN_MIN_ROWS, PROBE_MODE_ANTI, PROBE_MODE_INNER,
    PROBE_MODE_LEFT, PROBE_MODE_SEMI, QueryBackend, TxExecResult, VectorBatch, execute_plan,
    execute_program,
    flat_table::{FlatTableBuffer, estimate_row_width_bytes, l2_join_batch_rows},
    hash_join_keys_i64_asm, probe_flat_hash_i64_l2_asm,
};

struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

struct MemTable {
    schema: TableSchema,
    rows: Vec<Vec<Value>>,
}

struct MemBackend {
    tables: Vec<MemTable>,
}

impl MemBackend {
    fn new(tables: Vec<(TableSchema, Vec<Vec<Value>>)>) -> Self {
        Self {
            tables: tables
                .into_iter()
                .map(|(schema, rows)| MemTable { schema, rows })
                .collect(),
        }
    }
}

struct SliceCursor<'a> {
    col_types: Vec<ColType>,
    rows: &'a [Vec<Value>],
    pos: usize,
}

impl BatchCursor for SliceCursor<'_> {
    fn next_batch(&mut self) -> Result<Option<VectorBatch>> {
        if self.pos >= self.rows.len() {
            return Ok(None);
        }
        let end = (self.pos + VECTOR_BATCH_SIZE).min(self.rows.len());
        let batch = VectorBatch::from_rows(&self.col_types, &self.rows[self.pos..end])?;
        self.pos = end;
        Ok(Some(batch))
    }
}

impl CatalogProvider for MemBackend {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.tables
            .iter()
            .find(|t| t.schema.name == name)
            .map(|t| &t.schema)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables
            .iter()
            .find(|t| t.schema.id == id)
            .map(|t| &t.schema)
    }
}

impl QueryBackend for MemBackend {
    type ScanCursor<'a>
        = SliceCursor<'a>
    where
        Self: 'a;

    fn pk_lookup(&self, _table_id: TableId, _pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        Ok(None)
    }

    fn index_lookup(
        &self,
        _table_id: TableId,
        _index_id: IndexId,
        _is_local: bool,
        _bucket: Option<BucketId>,
        _key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        Ok(Vec::new())
    }

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        _bucket: Option<BucketId>,
        _zone_preds: &[zenon_worker::EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>> {
        let t = self
            .tables
            .iter()
            .find(|t| t.schema.id == table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {table_id:?}")))?;
        let col_types = t.schema.cols.iter().map(|c| c.col_type).collect();
        Ok(SliceCursor {
            col_types,
            rows: &t.rows,
            pos: 0,
        })
    }

    fn insert_row(&mut self, _table_id: TableId, _row: Vec<Value>) -> Result<InsertOutcome> {
        Err(ZenonError::InvalidArg("read-only mem backend".into()))
    }

    fn update_row(
        &mut self,
        _table_id: TableId,
        _old_pk: &[Value],
        _new_row: Vec<Value>,
    ) -> Result<Vec<Value>> {
        Err(ZenonError::InvalidArg("read-only mem backend".into()))
    }

    fn delete_row(&mut self, _table_id: TableId, _pk: &[Value]) -> Result<bool> {
        Err(ZenonError::InvalidArg("read-only mem backend".into()))
    }

    fn exec_ddl(&mut self, _ddl: &DdlPlan) -> Result<String> {
        Err(ZenonError::InvalidArg("read-only mem backend".into()))
    }

    fn exec_tx(&mut self, _tx: &TxControlPlan) -> Result<TxExecResult> {
        Err(ZenonError::InvalidArg("read-only mem backend".into()))
    }
}

fn make_schema(id: u32, name: &str, c3_name: &str) -> TableSchema {
    TableSchema::new(
        TableId(id),
        TenantId(1),
        DbId(1),
        name.to_string(),
        vec![
            ColDef::new("id", ColType::Int64, false),
            ColDef::new("k1", ColType::Int64, true),
            ColDef::new("k2", ColType::Text, true),
            ColDef::new(c3_name, ColType::Int64, true),
        ],
        vec![0],
        PartitionSpec::pure_range(),
    )
}

fn scan_plan(schema: &TableSchema) -> PhysicalPlan {
    let projection = schema
        .cols
        .iter()
        .enumerate()
        .map(|(i, c)| BoundExpr::Col {
            idx: i as u16,
            col_type: c.col_type,
        })
        .collect();
    let output_cols = schema
        .cols
        .iter()
        .map(|c| OutputCol {
            name: c.name.clone(),
            col_type: c.col_type,
        })
        .collect();
    PhysicalPlan::ParallelTableScan {
        table_id: schema.id,
        bucket_prune: None,
        zone_predicates: Vec::new(),
        filter: None,
        projection,
        needed_cols: None,
        output_cols,
    }
}

fn build_direct_join_plan(
    left_schema: &TableSchema,
    right_schema: &TableSchema,
    join_type: JoinType,
    composite: bool,
    on_filter: Option<BoundExpr>,
) -> PhysicalPlan {
    let left_scan = scan_plan(left_schema);
    let right_scan = scan_plan(right_schema);
    let mut output_cols = left_scan.output_cols().to_vec();
    if !matches!(join_type, JoinType::Semi | JoinType::Anti) {
        output_cols.extend_from_slice(right_scan.output_cols());
    }
    let (left_keys, right_keys) = if composite {
        (
            vec![
                BoundExpr::Col {
                    idx: 1,
                    col_type: ColType::Int64,
                },
                BoundExpr::Col {
                    idx: 2,
                    col_type: ColType::Text,
                },
            ],
            vec![
                BoundExpr::Col {
                    idx: 1,
                    col_type: ColType::Int64,
                },
                BoundExpr::Col {
                    idx: 2,
                    col_type: ColType::Text,
                },
            ],
        )
    } else {
        (
            vec![BoundExpr::Col {
                idx: 1,
                col_type: ColType::Int64,
            }],
            vec![BoundExpr::Col {
                idx: 1,
                col_type: ColType::Int64,
            }],
        )
    };
    PhysicalPlan::HashJoin {
        left: Box::new(left_scan),
        right: Box::new(right_scan),
        join_type,
        left_keys,
        right_keys,
        on_filter,
        build_side: zenon_planner::JoinBuildSide::Right,
        sink: JoinSink::OrderedMaterialize,
        output_swapped: false,
        limit_hint: None,
        output_cols,
    }
}

fn val_key(v: &Value) -> (u8, i64, String) {
    match v {
        Value::Null => (0, 0, String::new()),
        Value::Bool(b) => (1, i64::from(*b), String::new()),
        Value::Int32(n) => (2, i64::from(*n), String::new()),
        Value::Int64(n) => (3, *n, String::new()),
        Value::Float64(f) => (4, f.to_bits() as i64, String::new()),
        Value::Text(s) => (5, 0, s.clone()),
        Value::Timestamp(n) => (6, *n, String::new()),
        _ => (7, 0, format!("{v:?}")),
    }
}

fn row_sort_key(row: &[Value]) -> Vec<(u8, i64, String)> {
    row.iter().map(val_key).collect()
}

fn assert_multiset_eq(actual: &[Vec<Value>], expected: &[Vec<Value>], ctx: &str) {
    let mut a = actual.to_vec();
    let mut e = expected.to_vec();
    a.sort_by_key(|r| row_sort_key(r));
    e.sort_by_key(|r| row_sort_key(r));
    assert_eq!(a, e, "multiset mismatch for {ctx}");
}

fn assert_limit_subset(actual: &[Vec<Value>], full_oracle: &[Vec<Value>], lim: usize, ctx: &str) {
    assert_eq!(
        actual.len(),
        full_oracle.len().min(lim),
        "limit cardinality mismatch for {ctx}"
    );
    let mut counts: BTreeMap<Vec<(u8, i64, String)>, usize> = BTreeMap::new();
    for r in full_oracle {
        *counts.entry(row_sort_key(r)).or_insert(0) += 1;
    }
    for r in actual {
        let k = row_sort_key(r);
        let c = counts
            .get_mut(&k)
            .unwrap_or_else(|| panic!("row {r:?} not in oracle for {ctx}"));
        assert!(*c > 0, "row {r:?} exceeded oracle multiplicity for {ctx}");
        *c -= 1;
    }
}

fn keys_equal(l: &[Value], r: &[Value], composite: bool) -> bool {
    if l[1].is_null() || r[1].is_null() || l[1] != r[1] {
        return false;
    }
    if composite && (l[2].is_null() || r[2].is_null() || l[2] != r[2]) {
        return false;
    }
    true
}

fn score_gt(l: &[Value], r: &[Value], delta: i64) -> bool {
    match (&l[3], &r[3]) {
        (Value::Int64(a), Value::Int64(b)) => *a > b.saturating_add(delta),
        _ => false,
    }
}

fn oracle_join(
    left: &[Vec<Value>],
    right: &[Vec<Value>],
    join_type: JoinType,
    composite: bool,
    filter_delta: Option<i64>,
) -> Vec<Vec<Value>> {
    let mut out = Vec::new();
    let null_l = vec![Value::Null; 4];
    let null_r = vec![Value::Null; 4];
    match join_type {
        JoinType::Inner => {
            for lr in left {
                for rr in right {
                    if keys_equal(lr, rr, composite)
                        && filter_delta.is_none_or(|d| score_gt(lr, rr, d))
                    {
                        let mut row = lr.clone();
                        row.extend_from_slice(rr);
                        out.push(row);
                    }
                }
            }
        }
        JoinType::Left => {
            for lr in left {
                let mut matched = false;
                for rr in right {
                    if keys_equal(lr, rr, composite)
                        && filter_delta.is_none_or(|d| score_gt(lr, rr, d))
                    {
                        matched = true;
                        let mut row = lr.clone();
                        row.extend_from_slice(rr);
                        out.push(row);
                    }
                }
                if !matched {
                    let mut row = lr.clone();
                    row.extend_from_slice(&null_r);
                    out.push(row);
                }
            }
        }
        JoinType::Right => {
            for rr in right {
                let mut matched = false;
                for lr in left {
                    if keys_equal(lr, rr, composite)
                        && filter_delta.is_none_or(|d| score_gt(lr, rr, d))
                    {
                        matched = true;
                        let mut row = lr.clone();
                        row.extend_from_slice(rr);
                        out.push(row);
                    }
                }
                if !matched {
                    let mut row = null_l.clone();
                    row.extend_from_slice(rr);
                    out.push(row);
                }
            }
        }
        JoinType::Semi => {
            for lr in left {
                if right.iter().any(|rr| {
                    keys_equal(lr, rr, composite)
                        && filter_delta.is_none_or(|d| score_gt(lr, rr, d))
                }) {
                    out.push(lr.clone());
                }
            }
        }
        JoinType::Anti => {
            for lr in left {
                if !right.iter().any(|rr| {
                    keys_equal(lr, rr, composite)
                        && filter_delta.is_none_or(|d| score_gt(lr, rr, d))
                }) {
                    out.push(lr.clone());
                }
            }
        }
    }
    out
}

fn gen_table_rows(
    rng: &mut Prng,
    count: usize,
    key_domain: i64,
    null_pct: usize,
    id_base: i64,
) -> Vec<Vec<Value>> {
    let tags = ["a", "b", "c", ""];
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let k1 = if rng.range(100) < null_pct {
            Value::Null
        } else {
            Value::Int64((rng.next_u64() % key_domain.max(1) as u64) as i64 - 2)
        };
        let k2 = if rng.range(100) < null_pct {
            Value::Null
        } else {
            Value::Text(tags[rng.range(tags.len())].to_string())
        };
        let score = if rng.range(100) < 15 {
            Value::Null
        } else {
            Value::Int64((rng.next_u64() % 20) as i64 - 5)
        };
        rows.push(vec![Value::Int64(id_base + i as i64), k1, k2, score]);
    }
    rows
}

fn unwrap_outer_join(plan: &PhysicalPlan) -> Option<(JoinType, JoinSink, bool, Option<usize>)> {
    match plan {
        PhysicalPlan::HashJoin {
            join_type,
            sink,
            output_swapped,
            limit_hint,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            join_type,
            sink,
            output_swapped,
            limit_hint,
            ..
        } => Some((*join_type, *sink, *output_swapped, *limit_hint)),
        PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::Distinct { input } => unwrap_outer_join(input),
        _ => None,
    }
}

fn unwrap_chained_joins(plan: &PhysicalPlan) -> Option<(JoinSink, JoinSink)> {
    match plan {
        PhysicalPlan::HashJoin {
            left, sink: outer, ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left, sink: outer, ..
        } => unwrap_outer_join(left).map(|(_, inner, _, _)| (*outer, inner)),
        PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::Sort { input, .. } => unwrap_chained_joins(input),
        _ => None,
    }
}

fn score_gt_bound_expr(delta: i64) -> BoundExpr {
    let rhs = if delta == 0 {
        BoundExpr::Col {
            idx: 7,
            col_type: ColType::Int64,
        }
    } else {
        BoundExpr::Binary {
            op: BinOpAst::Add,
            left: Box::new(BoundExpr::Col {
                idx: 7,
                col_type: ColType::Int64,
            }),
            right: Box::new(BoundExpr::Literal(Value::Int64(delta))),
        }
    };
    BoundExpr::Binary {
        op: BinOpAst::Gt,
        left: Box::new(BoundExpr::Col {
            idx: 3,
            col_type: ColType::Int64,
        }),
        right: Box::new(rhs),
    }
}

fn project_ids_and_scores(rows: &[Vec<Value>]) -> Vec<Vec<Value>> {
    rows.iter()
        .map(|r| vec![r[0].clone(), r[4].clone(), r[3].clone(), r[7].clone()])
        .collect()
}

#[test]
fn probe_l2_asm_fuzz_caps() {
    const SEEDS: u64 = 200;
    let caps = [1usize, 2, 3, 7];
    let modes = [
        PROBE_MODE_INNER,
        PROBE_MODE_LEFT,
        PROBE_MODE_SEMI,
        PROBE_MODE_ANTI,
    ];
    let extremes = [i64::MIN, -1, 0, 1, 2, 3, i64::MAX];
    let mut i64_invocations = 0usize;
    let mut bytes_invocations = 0usize;

    for seed in 0..SEEDS {
        let mut rng = Prng::new(seed.wrapping_add(0x4A01));
        let build_n = if seed == 0 {
            0
        } else if seed == 1 {
            32
        } else {
            rng.range(40)
        };
        let probe_n = if seed == 2 { 0 } else { rng.range(36) };

        let mut bkeys = Vec::with_capacity(build_n);
        let mut bnulls = Vec::with_capacity(build_n);
        let mut brows = Vec::with_capacity(build_n);
        for _ in 0..build_n {
            let k = if seed % 5 == 0 {
                extremes[rng.range(extremes.len())]
            } else {
                (rng.next_u64() % 4) as i64
            };
            let is_null = rng.range(100) < 20;
            bkeys.push(k);
            bnulls.push(is_null);
            brows.push(vec![if is_null {
                Value::Null
            } else {
                Value::Int64(k)
            }]);
        }

        let mut pkeys = Vec::with_capacity(probe_n);
        for _ in 0..probe_n {
            let k = if seed % 5 == 0 {
                extremes[rng.range(extremes.len())]
            } else {
                (rng.next_u64() % 6) as i64
            };
            pkeys.push(k);
        }

        let bt = FlatTableBuffer::from_rows(&[ColType::Int64], &brows);
        let arena = FlatJoinBuildArena::build_i64(bt, bkeys.clone(), &bnulls, 8 * 1024 * 1024)
            .expect("build_i64");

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

        for &mode in &modes {
            let mut oracle_pairs: Vec<(u32, u32)> = Vec::new();
            for (pi, &pk) in pkeys.iter().enumerate() {
                let mut matched = false;
                for bi in (0..bkeys.len()).rev() {
                    if !bnulls[bi] && bkeys[bi] == pk {
                        matched = true;
                        if mode == PROBE_MODE_ANTI {
                            break;
                        }
                        oracle_pairs.push((pi as u32, bi as u32));
                        if mode == PROBE_MODE_SEMI {
                            break;
                        }
                    }
                }
                if !matched && (mode == PROBE_MODE_LEFT || mode == PROBE_MODE_ANTI) {
                    oracle_pairs.push((pi as u32, EMPTY_SLOT));
                }
            }

            for &cap in &caps {
                let mut out_p = vec![0u32; cap];
                let mut out_b = vec![0u32; cap];
                let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
                let mut got = Vec::new();
                let mut steps = 0usize;
                while state[0] < pkeys.len() {
                    let w = probe_flat_hash_i64_l2_asm(
                        &bview, &pview, &mut out_p, &mut out_b, &mut state, mode,
                    );
                    i64_invocations += 1;
                    assert!(w <= cap);
                    for k in 0..w {
                        got.push((out_p[k], out_b[k]));
                    }
                    steps += 1;
                    assert!(steps <= pkeys.len() * (bkeys.len() + 2) + 4);
                    if w == 0 {
                        assert_eq!(state[0], pkeys.len());
                        break;
                    }
                }
                assert_eq!(
                    got, oracle_pairs,
                    "i64 probe mismatch seed={seed} mode={mode} cap={cap}"
                );
            }
        }

        let mut bdata = Vec::new();
        let mut boffsets = vec![0u32];
        for (i, &k) in bkeys.iter().enumerate() {
            if !bnulls[i] {
                encode_key_into(
                    &[Value::Int64(k), Value::Text(format!("k{}", k & 1))],
                    &mut bdata,
                );
            }
            boffsets.push(bdata.len() as u32);
        }
        let bt_bytes = FlatTableBuffer::from_rows(&[ColType::Int64], &brows);
        let b_arena =
            FlatJoinBuildArena::build_bytes(bt_bytes, bdata, boffsets, &bnulls, 8 * 1024 * 1024)
                .expect("build_bytes");

        let mut pdata = Vec::new();
        let mut poffsets = vec![0u32];
        let mut pb_hashes = Vec::with_capacity(pkeys.len());
        for &pk in &pkeys {
            let s = pdata.len();
            encode_key_into(
                &[Value::Int64(pk), Value::Text(format!("k{}", pk & 1))],
                &mut pdata,
            );
            pb_hashes.push(zenon_core::fast_hash_bytes_asm(&pdata[s..]));
            poffsets.push(pdata.len() as u32);
        }
        let pb_view = FlatHashProbeBytes {
            hashes: &pb_hashes,
            data: &pdata,
            offsets: &poffsets,
        };

        for &mode in &modes {
            let mut oracle_pairs = Vec::new();
            for (pi, &pk) in pkeys.iter().enumerate() {
                let mut matched = false;
                for bi in (0..bkeys.len()).rev() {
                    if !bnulls[bi] && bkeys[bi] == pk {
                        matched = true;
                        if mode == PROBE_MODE_ANTI {
                            break;
                        }
                        oracle_pairs.push((pi as u32, bi as u32));
                        if mode == PROBE_MODE_SEMI {
                            break;
                        }
                    }
                }
                if !matched && (mode == PROBE_MODE_LEFT || mode == PROBE_MODE_ANTI) {
                    oracle_pairs.push((pi as u32, EMPTY_SLOT));
                }
            }
            let cap = caps[(seed as usize) % caps.len()];
            let mut out_p = vec![0u32; cap];
            let mut out_b = vec![0u32; cap];
            let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
            let mut got = Vec::new();
            while state[0] < pkeys.len() {
                let w = b_arena.probe_bytes_l2(&pb_view, &mut out_p, &mut out_b, &mut state, mode);
                bytes_invocations += 1;
                for k in 0..w {
                    got.push((out_p[k], out_b[k]));
                }
                if w == 0 {
                    assert_eq!(state[0], pkeys.len());
                    break;
                }
            }
            assert_eq!(
                got, oracle_pairs,
                "bytes probe mismatch seed={seed} mode={mode} cap={cap}"
            );
        }
    }

    let bt_tiny = FlatTableBuffer::from_rows(&[ColType::Int64], &vec![vec![Value::Int64(1)]; 128]);
    let err_i64 =
        FlatJoinBuildArena::build_i64(bt_tiny, vec![1; 128], &[false; 128], 128).unwrap_err();
    assert!(matches!(err_i64, ZenonError::QuotaExceeded(_)));

    let bt_tiny2 = FlatTableBuffer::from_rows(&[ColType::Int64], &vec![vec![Value::Int64(1)]; 64]);
    let mut d = Vec::new();
    let mut o = vec![0u32];
    for _ in 0..64 {
        d.extend_from_slice(b"abcdefgh");
        o.push(d.len() as u32);
    }
    let err_bytes = FlatJoinBuildArena::build_bytes(bt_tiny2, d, o, &[false; 64], 128).unwrap_err();
    assert!(matches!(err_bytes, ZenonError::QuotaExceeded(_)));

    println!(
        "[join_dst::probe_caps] seeds={SEEDS} i64_calls={i64_invocations} bytes_calls={bytes_invocations}"
    );
}

#[test]
fn join_oracle_200_seeds() {
    const SEEDS: u64 = 200;
    let schema_l = make_schema(1, "t_l", "score");
    let schema_r = make_schema(2, "t_r", "score");
    let schema_c = make_schema(3, "t_c", "score");
    let mut queries_verified = 0usize;

    for seed in 0..SEEDS {
        let mut rng = Prng::new(seed.wrapping_add(0xBEEF));
        let high_fanout = seed == 3 || seed == 103;
        let (nl, nr, nc, key_dom, null_pct) = if seed == 0 {
            (0, 12, 6, 4, 25)
        } else if seed == 1 {
            (12, 0, 6, 4, 25)
        } else if seed == 2 {
            (10, 10, 6, 3, 100)
        } else if high_fanout {
            (8, 320, 4, 2, 10)
        } else {
            (
                1 + rng.range(24),
                1 + rng.range(24),
                1 + rng.range(12),
                1 + (rng.range(7) as i64),
                [0, 15, 35, 60][rng.range(4)],
            )
        };

        let left_rows = gen_table_rows(&mut rng, nl, key_dom, null_pct, 1);
        let right_rows = gen_table_rows(&mut rng, nr, key_dom, null_pct, 10_000);
        let third_rows = gen_table_rows(&mut rng, nc, key_dom, null_pct, 20_000);

        let mut backend = MemBackend::new(vec![
            (schema_l.clone(), left_rows.clone()),
            (schema_r.clone(), right_rows.clone()),
            (schema_c.clone(), third_rows.clone()),
        ]);

        let sql_cases: &[(&str, JoinType, bool, Option<i64>)] = &[
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1",
                JoinType::Inner,
                false,
                None,
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l LEFT OUTER JOIN t_r ON t_l.k1 = t_r.k1",
                JoinType::Left,
                false,
                None,
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l RIGHT OUTER JOIN t_r ON t_l.k1 = t_r.k1",
                JoinType::Right,
                false,
                None,
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.k2 = t_r.k2",
                JoinType::Inner,
                true,
                None,
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l LEFT JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.k2 = t_r.k2 AND t_l.score > t_r.score",
                JoinType::Left,
                true,
                Some(0),
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l RIGHT JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.score > t_r.score",
                JoinType::Right,
                false,
                Some(0),
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l LEFT JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.score > t_r.score + 1000",
                JoinType::Left,
                false,
                Some(1000),
            ),
            (
                "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l RIGHT JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.score > t_r.score + 1000",
                JoinType::Right,
                false,
                Some(1000),
            ),
        ];

        for &(sql, jt, comp, fdelta) in sql_cases {
            let plan = plan_sql(&backend, sql).unwrap();
            if jt == JoinType::Right {
                let (norm_jt, _, swapped, _) = unwrap_outer_join(&plan).expect("join node");
                assert_eq!(norm_jt, JoinType::Left);
                assert!(swapped);
            }
            let res = execute_plan(&mut backend, &plan, &[]).unwrap();
            let expected =
                project_ids_and_scores(&oracle_join(&left_rows, &right_rows, jt, comp, fdelta));
            assert_multiset_eq(&res.rows, &expected, &format!("seed={seed} sql={sql}"));
            queries_verified += 1;
        }

        for &jt in &[JoinType::Semi, JoinType::Anti] {
            for &comp in &[false, true] {
                for &fdelta in &[None, Some(0), Some(1000)] {
                    let plan = build_direct_join_plan(
                        &schema_l,
                        &schema_r,
                        jt,
                        comp,
                        fdelta.map(score_gt_bound_expr),
                    );
                    let res = execute_plan(&mut backend, &plan, &[]).unwrap();
                    let expected = oracle_join(&left_rows, &right_rows, jt, comp, fdelta);
                    assert_multiset_eq(
                        &res.rows,
                        &expected,
                        &format!("seed={seed} jt={jt:?} comp={comp} fdelta={fdelta:?}"),
                    );
                    queries_verified += 1;
                }
            }
        }

        let lim = 1 + rng.range(12);
        let lim_sql = format!(
            "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l LEFT JOIN t_r ON t_l.k1 = t_r.k1 LIMIT {lim}"
        );
        let lim_plan = plan_sql(&backend, &lim_sql).unwrap();
        let (_, lim_sink, _, lim_hint) = unwrap_outer_join(&lim_plan).expect("limit join");
        assert_eq!(lim_sink, JoinSink::StreamChunks);
        assert_eq!(lim_hint, Some(lim));
        let lim_res = execute_plan(&mut backend, &lim_plan, &[]).unwrap();
        let full_left = project_ids_and_scores(&oracle_join(
            &left_rows,
            &right_rows,
            JoinType::Left,
            false,
            None,
        ));
        assert_limit_subset(&lim_res.rows, &full_left, lim, &format!("seed={seed} lim"));
        queries_verified += 1;

        let lim_filt_sql = format!(
            "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.score > t_r.score LIMIT {lim}"
        );
        let lim_filt_plan = plan_sql(&backend, &lim_filt_sql).unwrap();
        let (_, lf_sink, _, lf_hint) = unwrap_outer_join(&lim_filt_plan).expect("lim filt join");
        assert_eq!(lf_sink, JoinSink::StreamChunks);
        assert_eq!(lf_hint, None);
        let lf_res = execute_plan(&mut backend, &lim_filt_plan, &[]).unwrap();
        let full_inner_filt = project_ids_and_scores(&oracle_join(
            &left_rows,
            &right_rows,
            JoinType::Inner,
            false,
            Some(0),
        ));
        assert_limit_subset(
            &lf_res.rows,
            &full_inner_filt,
            lim,
            &format!("seed={seed} lim_filt"),
        );
        queries_verified += 1;

        let off = rng.range(5);
        let ord_sql = format!(
            "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l RIGHT JOIN t_r ON t_l.k1 = t_r.k1 ORDER BY t_r.id ASC, t_l.id ASC LIMIT {lim} OFFSET {off}"
        );
        let ord_plan = plan_sql(&backend, &ord_sql).unwrap();
        let (_, ord_sink, ord_swapped, ord_hint) = unwrap_outer_join(&ord_plan).expect("ord join");
        assert_eq!(ord_sink, JoinSink::OrderedMaterialize);
        assert!(ord_swapped);
        assert_eq!(ord_hint, None);
        let ord_res = execute_plan(&mut backend, &ord_plan, &[]).unwrap();
        let mut ord_oracle = project_ids_and_scores(&oracle_join(
            &left_rows,
            &right_rows,
            JoinType::Right,
            false,
            None,
        ));
        ord_oracle.sort_by(|a, b| {
            let cmp_r = match (&a[1], &b[1]) {
                (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
                (Value::Null, _) => std::cmp::Ordering::Greater,
                (_, Value::Null) => std::cmp::Ordering::Less,
                (Value::Int64(x), Value::Int64(y)) => x.cmp(y),
                _ => std::cmp::Ordering::Equal,
            };
            cmp_r.then_with(|| match (&a[0], &b[0]) {
                (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
                (Value::Null, _) => std::cmp::Ordering::Greater,
                (_, Value::Null) => std::cmp::Ordering::Less,
                (Value::Int64(x), Value::Int64(y)) => x.cmp(y),
                _ => std::cmp::Ordering::Equal,
            })
        });
        let expected_slice: Vec<Vec<Value>> = ord_oracle.into_iter().skip(off).take(lim).collect();
        assert_eq!(
            ord_res.rows, expected_slice,
            "order+offset+limit mismatch seed={seed}"
        );
        queries_verified += 1;

        if !high_fanout {
            let chain_sql = "SELECT t_l.id, t_r.id, t_c.id FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1 LEFT JOIN t_c ON t_r.k1 = t_c.k1";
            let chain_plan = plan_sql(&backend, chain_sql).unwrap();
            let (outer_sink, inner_sink) = unwrap_chained_joins(&chain_plan).expect("chained");
            assert_eq!(outer_sink, JoinSink::StreamChunks);
            assert_eq!(inner_sink, JoinSink::OrderedMaterialize);
            let chain_res = execute_plan(&mut backend, &chain_plan, &[]).unwrap();

            let lr_joined = oracle_join(&left_rows, &right_rows, JoinType::Inner, false, None);
            let mut chain_oracle = Vec::new();
            for lr in &lr_joined {
                let mut matched = false;
                for cr in &third_rows {
                    if !lr[5].is_null() && !cr[1].is_null() && lr[5] == cr[1] {
                        matched = true;
                        chain_oracle.push(vec![lr[0].clone(), lr[4].clone(), cr[0].clone()]);
                    }
                }
                if !matched {
                    chain_oracle.push(vec![lr[0].clone(), lr[4].clone(), Value::Null]);
                }
            }
            assert_multiset_eq(
                &chain_res.rows,
                &chain_oracle,
                &format!("seed={seed} chain"),
            );
            let chain_prog = compile_sql(&backend, chain_sql).unwrap();
            assert!(chain_prog.batch_pipeline.is_some());
            let chain_pipe_res = execute_program(&mut backend, &chain_prog, &[]).unwrap();
            assert_multiset_eq(
                &chain_pipe_res.rows,
                &chain_oracle,
                &format!("seed={seed} chain_pipe"),
            );
            queries_verified += 2;
        }

        let lim_prog = compile_sql(&backend, &lim_sql).unwrap();
        assert!(lim_prog.batch_pipeline.is_some());
        let lim_pipe_res = execute_program(&mut backend, &lim_prog, &[]).unwrap();
        assert_limit_subset(
            &lim_pipe_res.rows,
            &full_left,
            lim,
            &format!("seed={seed} lim_pipe"),
        );

        let topk_sql = format!(
            "SELECT t_l.id, t_l.score, t_r.score FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1 ORDER BY t_l.score DESC LIMIT {lim} OFFSET {off}"
        );
        let topk_prog = compile_sql(&backend, &topk_sql).unwrap();
        assert!(topk_prog.batch_pipeline.is_some());
        let topk_pipe = execute_program(&mut backend, &topk_prog, &[]).unwrap().rows;
        let topk_ref = execute_plan(&mut backend, &topk_prog.plan, &[])
            .unwrap()
            .rows;
        assert_eq!(topk_pipe.len(), topk_ref.len(), "topk len seed={seed}");
        let pipe_scores: Vec<&Value> = topk_pipe.iter().map(|r| &r[1]).collect();
        let ref_scores: Vec<&Value> = topk_ref.iter().map(|r| &r[1]).collect();
        assert_eq!(pipe_scores, ref_scores, "topk order seed={seed}");

        let agg_sql = "SELECT t_r.k1, COUNT(*), SUM(t_l.score + t_r.score) FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1 WHERE t_l.score >= 0 AND t_l.score + t_r.score > -1000000 GROUP BY t_r.k1";
        let agg_prog = compile_sql(&backend, agg_sql).unwrap();
        assert!(agg_prog.batch_pipeline.is_some());
        let agg_pipe = execute_program(&mut backend, &agg_prog, &[]).unwrap().rows;
        let agg_ref = execute_plan(&mut backend, &agg_prog.plan, &[])
            .unwrap()
            .rows;
        assert_multiset_eq(&agg_pipe, &agg_ref, &format!("seed={seed} agg_pipe"));
        queries_verified += 3;
    }

    println!("[join_dst::oracle_200] seeds={SEEDS} queries_verified={queries_verified}");
}

#[test]
fn join_parallel_eq_seq() {
    let schema_l = make_schema(1, "t_l", "score");
    let schema_r = make_schema(2, "t_r", "score");
    let mut rng = Prng::new(0x50A1_1E10);
    let probe_n = PARALLEL_SCAN_MIN_ROWS + 504;
    let build_n = 180;
    let probe_rows = gen_table_rows(&mut rng, probe_n, 48, 12, 1);
    let build_rows = gen_table_rows(&mut rng, build_n, 48, 12, 100_000);

    let mut full_backend = MemBackend::new(vec![
        (schema_l.clone(), probe_rows.clone()),
        (schema_r.clone(), build_rows.clone()),
    ]);

    let run_chunked_seq = |plan: &PhysicalPlan,
                           swap_probe_is_right: bool,
                           out_types: &[ColType]|
     -> Vec<Vec<Value>> {
        let batch_rows = l2_join_batch_rows(estimate_row_width_bytes(out_types));
        let slice_len = ((PARALLEL_SCAN_MIN_ROWS - 1) / batch_rows).max(1) * batch_rows;
        assert!(slice_len < PARALLEL_SCAN_MIN_ROWS);
        let mut combined = Vec::new();
        let mut pos = 0usize;
        while pos < probe_n {
            let end = (pos + slice_len).min(probe_n);
            let mut sub_backend = if swap_probe_is_right {
                MemBackend::new(vec![
                    (schema_l.clone(), build_rows.clone()),
                    (schema_r.clone(), probe_rows[pos..end].to_vec()),
                ])
            } else {
                MemBackend::new(vec![
                    (schema_l.clone(), probe_rows[pos..end].to_vec()),
                    (schema_r.clone(), build_rows.clone()),
                ])
            };
            let part = execute_plan(&mut sub_backend, plan, &[]).unwrap();
            combined.extend(part.rows);
            pos = end;
        }
        combined
    };

    let joined_types = [
        ColType::Int64,
        ColType::Int64,
        ColType::Text,
        ColType::Int64,
        ColType::Int64,
        ColType::Int64,
        ColType::Text,
        ColType::Int64,
    ];
    let semi_types = [
        ColType::Int64,
        ColType::Int64,
        ColType::Text,
        ColType::Int64,
    ];

    let sql_cases = [
        (
            "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1",
            JoinType::Inner,
            false,
            None,
        ),
        (
            "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l INNER JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.k2 = t_r.k2 AND t_l.score > t_r.score",
            JoinType::Inner,
            true,
            Some(0),
        ),
        (
            "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l LEFT JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.score > t_r.score",
            JoinType::Left,
            false,
            Some(0),
        ),
    ];

    for (sql, jt, comp, fdelta) in sql_cases {
        let plan = plan_sql(&full_backend, sql).unwrap();
        let par_rows = execute_plan(&mut full_backend, &plan, &[]).unwrap().rows;
        let seq_rows = run_chunked_seq(&plan, false, &joined_types);
        assert_eq!(par_rows, seq_rows, "parallel != sequential for {sql}");
        let expected =
            project_ids_and_scores(&oracle_join(&probe_rows, &build_rows, jt, comp, fdelta));
        assert_multiset_eq(&par_rows, &expected, sql);
    }

    let mut right_full = MemBackend::new(vec![
        (schema_l.clone(), build_rows.clone()),
        (schema_r.clone(), probe_rows.clone()),
    ]);
    let right_sql = "SELECT t_l.id, t_r.id, t_l.score, t_r.score FROM t_l RIGHT JOIN t_r ON t_l.k1 = t_r.k1 AND t_l.score > t_r.score";
    let right_plan = plan_sql(&right_full, right_sql).unwrap();
    let right_par = execute_plan(&mut right_full, &right_plan, &[])
        .unwrap()
        .rows;
    let right_seq = run_chunked_seq(&right_plan, true, &joined_types);
    assert_eq!(
        right_par, right_seq,
        "parallel != sequential for RIGHT JOIN"
    );
    let right_oracle = project_ids_and_scores(&oracle_join(
        &build_rows,
        &probe_rows,
        JoinType::Right,
        false,
        Some(0),
    ));
    assert_multiset_eq(&right_par, &right_oracle, right_sql);

    for jt in [JoinType::Semi, JoinType::Anti] {
        for fdelta in [None, Some(0)] {
            let plan = build_direct_join_plan(
                &schema_l,
                &schema_r,
                jt,
                false,
                fdelta.map(score_gt_bound_expr),
            );
            let par_rows = execute_plan(&mut full_backend, &plan, &[]).unwrap().rows;
            let seq_rows = run_chunked_seq(&plan, false, &semi_types);
            assert_eq!(
                par_rows, seq_rows,
                "parallel != sequential for {jt:?} fdelta={fdelta:?}"
            );
            let expected = oracle_join(&probe_rows, &build_rows, jt, false, fdelta);
            assert_multiset_eq(
                &par_rows,
                &expected,
                &format!("parallel {jt:?} fdelta={fdelta:?}"),
            );
        }
    }

    println!(
        "[join_dst::parallel_eq_seq] probe_rows={probe_n} build_rows={build_n} modes=ALL exact_eq=true"
    );
}
