use std::cmp::Ordering;
use std::sync::Arc;

use zenon_core::{
    ColType, CoreId, Result, VECTOR_BATCH_SIZE, Value, fast_hash_bytes_asm, pin_thread_to_core,
    types::schema::encode_key_into,
};
use zenon_planner::{BoundExpr, JoinBuildSide, JoinType, PhysicalPlan, SortKey};

use super::flat_agg::{FlatAggPlan, FlatGroupAgg};
use super::flat_table::{
    DEFAULT_MAX_JOIN_BUILD_BYTES, EMPTY_ROW_IDX, FlatTableBuffer, estimate_row_width_bytes,
    l2_join_batch_rows,
};
use super::hash_table::{
    EMPTY_SLOT, FlatHashBuildI64, FlatHashProbeBytes, FlatHashProbeI64, FlatJoinBuildArena,
    FlatJoinKeys, PROBE_MODE_ANTI, PROBE_MODE_LEFT, PROBE_MODE_SEMI, hash_join_keys_i64_asm,
    probe_flat_hash_i64_l2_asm,
};
use super::{extract_i64_key, join_type_to_mode, normalize_join_key};
use crate::exec::scan::{BatchCursor, EvaluatedZonePred, apply_vectorized_filter};
use crate::exec::{ExecCtx, QueryBackend, eval_expr, exec_read_plan};
use crate::parallel::{PARALLEL_SCAN_MIN_ROWS, batch_worker_count};

pub(crate) struct JoinStageSpec<'a> {
    pub(crate) join_type: JoinType,
    pub(crate) build_side: JoinBuildSide,
    pub(crate) left_keys: &'a [BoundExpr],
    pub(crate) right_keys: &'a [BoundExpr],
    pub(crate) output_swapped: bool,
    pub(crate) build_plan: &'a PhysicalPlan,
}

pub(crate) struct ScanLeafSpec<'a> {
    pub(crate) table_id: zenon_core::TableId,
    pub(crate) bucket_prune: Option<&'a [BoundExpr]>,
    pub(crate) zone_predicates: &'a [zenon_planner::ZonePredicate],
    pub(crate) filter: Option<&'a BoundExpr>,
    pub(crate) projection: &'a [BoundExpr],
    pub(crate) needed_cols: Option<&'a [u16]>,
    pub(crate) output_cols: &'a [zenon_planner::OutputCol],
}

pub(crate) struct LinearJoinChain<'a> {
    pub(crate) leaf: ScanLeafSpec<'a>,
    pub(crate) stages: Vec<JoinStageSpec<'a>>,
}

pub(crate) fn decompose_linear_join_chain<'a>(
    plan: &'a PhysicalPlan,
) -> Option<LinearJoinChain<'a>> {
    let mut stages_rev = Vec::new();
    let mut cur = plan;
    loop {
        match cur {
            PhysicalPlan::HashJoin {
                left,
                right,
                join_type,
                build_side,
                left_keys,
                right_keys,
                on_filter,
                output_swapped,
                ..
            }
            | PhysicalPlan::CoLocatedJoin {
                left,
                right,
                join_type,
                build_side,
                left_keys,
                right_keys,
                on_filter,
                output_swapped,
                ..
            } => {
                if left_keys.is_empty()
                    || *build_side != JoinBuildSide::Right
                    || on_filter.is_some()
                {
                    return None;
                }
                stages_rev.push(JoinStageSpec {
                    join_type: *join_type,
                    build_side: *build_side,
                    left_keys,
                    right_keys,
                    output_swapped: *output_swapped,
                    build_plan: right,
                });
                cur = left;
            }
            PhysicalPlan::ParallelTableScan {
                table_id,
                bucket_prune,
                zone_predicates,
                filter,
                projection,
                needed_cols,
                output_cols,
            } => {
                if stages_rev.is_empty() {
                    return None;
                }
                stages_rev.reverse();
                return Some(LinearJoinChain {
                    leaf: ScanLeafSpec {
                        table_id: *table_id,
                        bucket_prune: bucket_prune.as_deref(),
                        zone_predicates,
                        filter: filter.as_ref(),
                        projection,
                        needed_cols: needed_cols.as_deref(),
                        output_cols,
                    },
                    stages: stages_rev,
                });
            }
            _ => return None,
        }
    }
}

pub(crate) fn is_colref_only(exprs: &[BoundExpr]) -> bool {
    exprs.iter().all(|e| matches!(e, BoundExpr::Col { .. }))
}

fn eval_zone_preds<B: QueryBackend>(
    backend: &B,
    leaf: &ScanLeafSpec<'_>,
    params: &[Value],
) -> Result<(Vec<ColType>, Vec<EvaluatedZonePred>)> {
    let schema = backend
        .table_by_id(leaf.table_id)
        .ok_or_else(|| zenon_core::ZenonError::NotFound(format!("table {:?}", leaf.table_id)))?;
    let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();
    let mut eval_zps = Vec::with_capacity(leaf.zone_predicates.len());
    for zp in leaf.zone_predicates {
        let val = eval_expr(&zp.val, &[], params)?;
        let hi_val = match &zp.hi_val {
            Some(h) => Some(eval_expr(h, &[], params)?),
            None => None,
        };
        eval_zps.push(EvaluatedZonePred {
            col_idx: zp.col_idx,
            op: zp.op,
            val,
            hi_val,
        });
    }
    Ok((col_types, eval_zps))
}

pub(crate) fn open_leaf_scan<'a, B: QueryBackend>(
    backend: &'a B,
    leaf: &ScanLeafSpec<'_>,
    params: &[Value],
) -> Result<(B::ScanCursor<'a>, Vec<ColType>)> {
    let (col_types, eval_zps) = eval_zone_preds(backend, leaf, params)?;
    let cursor = backend.open_scan_projected(leaf.table_id, None, &eval_zps, leaf.needed_cols)?;
    Ok((cursor, col_types))
}

pub(super) fn fill_table_from_scan<B: QueryBackend>(
    backend: &B,
    leaf: &ScanLeafSpec<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<FlatTableBuffer> {
    let is_id = is_identity_proj(leaf.projection);
    if !is_id && !is_colref_only(leaf.projection) {
        let scan_plan = PhysicalPlan::ParallelTableScan {
            table_id: leaf.table_id,
            bucket_prune: leaf.bucket_prune.map(|s| s.to_vec()),
            zone_predicates: leaf.zone_predicates.to_vec(),
            filter: leaf.filter.cloned(),
            projection: leaf.projection.to_vec(),
            needed_cols: leaf.needed_cols.map(|s| s.to_vec()),
            output_cols: leaf.output_cols.to_vec(),
        };
        let rows = exec_read_plan(backend, &scan_plan, params, ctx)?;
        let declared: Vec<ColType> = leaf.output_cols.iter().map(|c| c.col_type).collect();
        return Ok(FlatTableBuffer::from_rows_resolved(&declared, &rows));
    }

    let (mut cursor, col_types) = open_leaf_scan(backend, leaf, params)?;
    let out_types: Vec<ColType> = leaf.output_cols.iter().map(|c| c.col_type).collect();
    let mut table = FlatTableBuffer::with_schema(&out_types, 128);
    let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
    let active_mask = leaf.needed_cols.map(|cols| {
        let mut mask = vec![false; col_types.len()];
        for &c in cols {
            if let Some(s) = mask.get_mut(c as usize) {
                *s = true;
            }
        }
        mask
    });
    while let Some(mut batch) = cursor.next_batch()? {
        if let Some(pred) = leaf.filter {
            apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
        }
        if !batch.is_empty() {
            table.append_from_vector_batch(&batch, active_mask.as_deref());
        }
        ctx.batches_yielded += 1;
        backend.cooperative_yield();
    }
    Ok(table)
}

#[inline]
pub(crate) fn is_identity_proj(proj: &[BoundExpr]) -> bool {
    proj.iter()
        .enumerate()
        .all(|(i, e)| matches!(e, BoundExpr::Col { idx, .. } if *idx as usize == i))
}

pub(super) fn build_arena_from_plan<B: QueryBackend>(
    backend: &B,
    plan: &PhysicalPlan,
    keys: &[BoundExpr],
    track_matched: bool,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Arc<FlatJoinBuildArena>> {
    let build_table = match plan {
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            needed_cols,
            output_cols,
        } if bucket_prune.is_none() => {
            let leaf = ScanLeafSpec {
                table_id: *table_id,
                bucket_prune: bucket_prune.as_deref(),
                zone_predicates,
                filter: filter.as_ref(),
                projection,
                needed_cols: needed_cols.as_deref(),
                output_cols,
            };
            fill_table_from_scan(backend, &leaf, params, ctx)?
        }
        other => {
            let rows = exec_read_plan(backend, other, params, ctx)?;
            let declared: Vec<ColType> = other.output_cols().iter().map(|c| c.col_type).collect();
            FlatTableBuffer::from_rows_resolved(&declared, &rows)
        }
    };

    if keys.len() == 1
        && let BoundExpr::Col { idx: kc, .. } = keys[0]
    {
        let ci = kc as usize;
        if build_table
            .cols
            .get(ci)
            .is_some_and(|c| c.as_i64_slice().is_some() || c.as_i32_slice().is_some())
        {
            return Ok(Arc::new(FlatJoinBuildArena::build_i64_from_table(
                build_table,
                ci,
                track_matched,
                DEFAULT_MAX_JOIN_BUILD_BYTES,
            )?));
        }
    }

    let row_count = build_table.row_count;
    let mut data = Vec::with_capacity(row_count.saturating_mul(16));
    let mut offsets = Vec::with_capacity(row_count + 1);
    offsets.push(0);
    let mut is_null = Vec::with_capacity(row_count);
    let mut row_scratch = Vec::with_capacity(build_table.cols.len());
    let mut kvals = Vec::with_capacity(keys.len());
    for r in 0..row_count {
        build_table.get_row(r, &mut row_scratch);
        kvals.clear();
        let mut any_null = false;
        for ke in keys {
            let v = eval_expr(ke, &row_scratch, params)?;
            if v.is_null() {
                any_null = true;
                break;
            }
            kvals.push(normalize_join_key(v));
        }
        if any_null {
            is_null.push(true);
            offsets.push(data.len() as u32);
        } else {
            encode_key_into(&kvals, &mut data);
            is_null.push(false);
            offsets.push(data.len() as u32);
        }
    }
    Ok(Arc::new(FlatJoinBuildArena::build_bytes_opt(
        build_table,
        data,
        offsets,
        &is_null,
        track_matched,
        DEFAULT_MAX_JOIN_BUILD_BYTES,
    )?))
}

struct PreparedStage {
    mode: u8,
    probe_key_col: Option<usize>,
    probe_keys: Vec<BoundExpr>,
    output_swapped: bool,
    semi_only: bool,
    arena: Arc<FlatJoinBuildArena>,
    out_types: Vec<ColType>,
    is_i64_key: bool,
}

fn prepare_stages<B: QueryBackend>(
    backend: &B,
    chain: &LinearJoinChain<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<PreparedStage>> {
    let mut stages = Vec::with_capacity(chain.stages.len());
    let mut cur_types: Vec<ColType> = chain.leaf.output_cols.iter().map(|c| c.col_type).collect();
    for st in &chain.stages {
        let track_matched =
            st.join_type == JoinType::Right && st.build_side == JoinBuildSide::Right;
        let arena = build_arena_from_plan(
            backend,
            st.build_plan,
            st.right_keys,
            track_matched,
            params,
            ctx,
        )?;
        let mode = join_type_to_mode(st.join_type);
        let semi_only = mode == PROBE_MODE_SEMI || mode == PROBE_MODE_ANTI;
        let probe_key_col = if st.left_keys.len() == 1
            && let BoundExpr::Col { idx: c, .. } = st.left_keys[0]
        {
            Some(c as usize)
        } else {
            None
        };
        let is_i64_key = matches!(&arena.keys, FlatJoinKeys::SingleI64 { .. })
            && probe_key_col.is_some_and(|c| {
                matches!(
                    cur_types.get(c),
                    Some(ColType::Int64 | ColType::Int32 | ColType::Timestamp)
                )
            });
        let out_types = if semi_only {
            cur_types.clone()
        } else if st.output_swapped {
            let mut t = arena.build_table.col_types.clone();
            t.extend_from_slice(&cur_types);
            t
        } else {
            let mut t = cur_types.clone();
            t.extend_from_slice(&arena.build_table.col_types);
            t
        };
        cur_types = out_types.clone();
        stages.push(PreparedStage {
            mode,
            probe_key_col,
            probe_keys: st.left_keys.to_vec(),
            output_swapped: st.output_swapped,
            semi_only,
            arena,
            out_types,
            is_i64_key,
        });
    }
    Ok(stages)
}

fn probe_stage_chunk(
    stage: &PreparedStage,
    probe_buf: &FlatTableBuffer,
    out_buf: &mut FlatTableBuffer,
    params: &[Value],
    scratch: &mut ProbeScratch,
) -> Result<()> {
    out_buf.clear();
    let n = probe_buf.row_count;
    if n == 0 {
        return Ok(());
    }
    let batch_cap = scratch.out_probe.len().max(256);
    if stage.is_i64_key
        && let (Some(kc), FlatJoinKeys::SingleI64 { keys: build_keys }) =
            (stage.probe_key_col, &stage.arena.keys)
    {
        let col = &probe_buf.cols[kc];
        let has_nulls = col.has_nulls();
        scratch.pkeys.clear();
        scratch.porig.clear();
        scratch.null_orig.clear();
        if let Some(vs) = col.as_i64_slice() {
            if !has_nulls {
                scratch.pkeys.extend_from_slice(&vs[..n]);
                scratch.porig.extend(0..n as u32);
            } else {
                for (r, &v) in vs.iter().take(n).enumerate() {
                    if col.is_null(r) {
                        if stage.mode == PROBE_MODE_LEFT || stage.mode == PROBE_MODE_ANTI {
                            scratch.null_orig.push(r as u32);
                        }
                    } else {
                        scratch.pkeys.push(v);
                        scratch.porig.push(r as u32);
                    }
                }
            }
        } else if let Some(vs) = col.as_i32_slice() {
            if !has_nulls {
                scratch.pkeys.extend(vs.iter().take(n).map(|&v| v as i64));
                scratch.porig.extend(0..n as u32);
            } else {
                for (r, &v) in vs.iter().take(n).enumerate() {
                    if col.is_null(r) {
                        if stage.mode == PROBE_MODE_LEFT || stage.mode == PROBE_MODE_ANTI {
                            scratch.null_orig.push(r as u32);
                        }
                    } else {
                        scratch.pkeys.push(v as i64);
                        scratch.porig.push(r as u32);
                    }
                }
            }
        } else {
            return probe_stage_bytes(stage, probe_buf, out_buf, params, scratch);
        }

        scratch.phashes.resize(scratch.pkeys.len(), 0);
        hash_join_keys_i64_asm(&scratch.pkeys, &mut scratch.phashes);
        let bview = FlatHashBuildI64 {
            slots: &stage.arena.slots,
            next: &stage.arena.next,
            hashes: &stage.arena.hashes,
            keys: build_keys,
        };
        let pview = FlatHashProbeI64 {
            hashes: &scratch.phashes,
            keys: &scratch.pkeys,
        };
        let track_matched = !stage.arena.matched_bits.is_empty();
        let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
        let mut null_cursor = 0usize;
        let has_null_emit = !scratch.null_orig.is_empty();
        let remapped = has_nulls || has_null_emit;

        while state[0] < scratch.pkeys.len() {
            let written = probe_flat_hash_i64_l2_asm(
                &bview,
                &pview,
                &mut scratch.out_probe[..batch_cap],
                &mut scratch.out_build[..batch_cap],
                &mut state,
                stage.mode,
            );
            if written == 0 {
                break;
            }
            if track_matched {
                for k in 0..written {
                    stage.arena.mark_matched(scratch.out_build[k]);
                }
            }
            if !remapped {
                out_buf.gather_pairs_into(
                    probe_buf,
                    &stage.arena.build_table,
                    &scratch.out_probe[..written],
                    &scratch.out_build[..written],
                    stage.output_swapped,
                    stage.semi_only,
                );
            } else {
                scratch.emit_probe.clear();
                scratch.emit_build.clear();
                for k in 0..written {
                    let orig_p = scratch.porig[scratch.out_probe[k] as usize];
                    while null_cursor < scratch.null_orig.len()
                        && scratch.null_orig[null_cursor] < orig_p
                    {
                        scratch.emit_probe.push(scratch.null_orig[null_cursor]);
                        scratch.emit_build.push(EMPTY_ROW_IDX);
                        null_cursor += 1;
                    }
                    scratch.emit_probe.push(orig_p);
                    scratch.emit_build.push(scratch.out_build[k]);
                }
                out_buf.gather_pairs_into(
                    probe_buf,
                    &stage.arena.build_table,
                    &scratch.emit_probe,
                    &scratch.emit_build,
                    stage.output_swapped,
                    stage.semi_only,
                );
            }
        }
        if null_cursor < scratch.null_orig.len() {
            scratch.emit_probe.clear();
            scratch.emit_build.clear();
            while null_cursor < scratch.null_orig.len() {
                scratch.emit_probe.push(scratch.null_orig[null_cursor]);
                scratch.emit_build.push(EMPTY_ROW_IDX);
                null_cursor += 1;
            }
            out_buf.gather_pairs_into(
                probe_buf,
                &stage.arena.build_table,
                &scratch.emit_probe,
                &scratch.emit_build,
                stage.output_swapped,
                stage.semi_only,
            );
        }
        return Ok(());
    }

    probe_stage_bytes(stage, probe_buf, out_buf, params, scratch)
}

fn probe_stage_bytes(
    stage: &PreparedStage,
    probe_buf: &FlatTableBuffer,
    out_buf: &mut FlatTableBuffer,
    params: &[Value],
    scratch: &mut ProbeScratch,
) -> Result<()> {
    let n = probe_buf.row_count;
    scratch.pdata.clear();
    scratch.poffsets.clear();
    scratch.poffsets.push(0);
    scratch.phashes.clear();
    scratch.porig.clear();
    scratch.null_orig.clear();

    for r in 0..n {
        probe_buf.get_row(r, &mut scratch.row_tmp);
        scratch.kvals.clear();
        let mut any_null = false;
        for ke in &stage.probe_keys {
            let v = eval_expr(ke, &scratch.row_tmp, params)?;
            if v.is_null() {
                any_null = true;
                break;
            }
            scratch.kvals.push(normalize_join_key(v));
        }
        if any_null {
            if stage.mode == PROBE_MODE_LEFT || stage.mode == PROBE_MODE_ANTI {
                scratch.null_orig.push(r as u32);
            }
        } else {
            let s = scratch.pdata.len();
            encode_key_into(&scratch.kvals, &mut scratch.pdata);
            scratch
                .phashes
                .push(fast_hash_bytes_asm(&scratch.pdata[s..]));
            scratch.poffsets.push(scratch.pdata.len() as u32);
            scratch.porig.push(r as u32);
        }
    }

    let pview = FlatHashProbeBytes {
        hashes: &scratch.phashes,
        data: &scratch.pdata,
        offsets: &scratch.poffsets,
    };
    let track_matched = !stage.arena.matched_bits.is_empty();
    let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
    let mut null_cursor = 0usize;
    while state[0] < scratch.phashes.len() {
        let written = stage.arena.probe_bytes_l2(
            &pview,
            &mut scratch.out_probe,
            &mut scratch.out_build,
            &mut state,
            stage.mode,
        );
        if written == 0 {
            break;
        }
        if track_matched {
            for k in 0..written {
                stage.arena.mark_matched(scratch.out_build[k]);
            }
        }
        scratch.emit_probe.clear();
        scratch.emit_build.clear();
        for k in 0..written {
            let orig_p = scratch.porig[scratch.out_probe[k] as usize];
            while null_cursor < scratch.null_orig.len() && scratch.null_orig[null_cursor] < orig_p {
                scratch.emit_probe.push(scratch.null_orig[null_cursor]);
                scratch.emit_build.push(EMPTY_ROW_IDX);
                null_cursor += 1;
            }
            scratch.emit_probe.push(orig_p);
            scratch.emit_build.push(scratch.out_build[k]);
        }
        out_buf.gather_pairs_into(
            probe_buf,
            &stage.arena.build_table,
            &scratch.emit_probe,
            &scratch.emit_build,
            stage.output_swapped,
            stage.semi_only,
        );
    }
    if null_cursor < scratch.null_orig.len() {
        scratch.emit_probe.clear();
        scratch.emit_build.clear();
        while null_cursor < scratch.null_orig.len() {
            scratch.emit_probe.push(scratch.null_orig[null_cursor]);
            scratch.emit_build.push(EMPTY_ROW_IDX);
            null_cursor += 1;
        }
        out_buf.gather_pairs_into(
            probe_buf,
            &stage.arena.build_table,
            &scratch.emit_probe,
            &scratch.emit_build,
            stage.output_swapped,
            stage.semi_only,
        );
    }
    Ok(())
}

struct ProbeScratch {
    pkeys: Vec<i64>,
    phashes: Vec<u64>,
    porig: Vec<u32>,
    null_orig: Vec<u32>,
    out_probe: Vec<u32>,
    out_build: Vec<u32>,
    emit_probe: Vec<u32>,
    emit_build: Vec<u32>,
    pdata: Vec<u8>,
    poffsets: Vec<u32>,
    row_tmp: Vec<Value>,
    kvals: Vec<Value>,
}

impl ProbeScratch {
    fn new(batch_rows: usize) -> Self {
        Self {
            pkeys: Vec::with_capacity(batch_rows),
            phashes: Vec::with_capacity(batch_rows),
            porig: Vec::with_capacity(batch_rows),
            null_orig: Vec::new(),
            out_probe: vec![0u32; batch_rows],
            out_build: vec![0u32; batch_rows],
            emit_probe: Vec::with_capacity(batch_rows),
            emit_build: Vec::with_capacity(batch_rows),
            pdata: Vec::new(),
            poffsets: Vec::new(),
            row_tmp: Vec::new(),
            kvals: Vec::new(),
        }
    }
}

fn push_chain_through_stages<F>(
    leaf_buf: &FlatTableBuffer,
    stages: &[PreparedStage],
    stage_bufs: &mut [FlatTableBuffer],
    scratch: &mut ProbeScratch,
    params: &[Value],
    mut on_chunk: F,
) -> Result<bool>
where
    F: FnMut(&FlatTableBuffer) -> Result<bool>,
{
    for si in 0..stages.len() {
        let (left, right) = stage_bufs.split_at_mut(si);
        let cur_out = &mut right[0];
        let src = if si == 0 { leaf_buf } else { &left[si - 1] };
        probe_stage_chunk(&stages[si], src, cur_out, params, scratch)?;
        if cur_out.row_count == 0 {
            return Ok(true);
        }
    }
    let last = &stage_bufs[stages.len() - 1];
    on_chunk(last)
}

fn run_chain_cursor<C: BatchCursor, F>(
    mut cursor: C,
    leaf: &ScanLeafSpec<'_>,
    col_types: &[ColType],
    stages: &[PreparedStage],
    params: &[Value],
    mut on_chunk: F,
) -> Result<u64>
where
    F: FnMut(&FlatTableBuffer) -> Result<bool>,
{
    let leaf_out_types: Vec<ColType> = leaf.output_cols.iter().map(|c| c.col_type).collect();
    let batch_rows =
        l2_join_batch_rows(estimate_row_width_bytes(&leaf_out_types)).max(VECTOR_BATCH_SIZE);
    let mut leaf_buf = FlatTableBuffer::with_schema(&leaf_out_types, batch_rows);
    let mut stage_bufs: Vec<FlatTableBuffer> = stages
        .iter()
        .map(|s| FlatTableBuffer::with_schema(&s.out_types, batch_rows))
        .collect();
    let mut scratch = ProbeScratch::new(batch_rows);
    let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
    let active_mask = leaf.needed_cols.map(|cols| {
        let mut mask = vec![false; col_types.len()];
        for &c in cols {
            if let Some(s) = mask.get_mut(c as usize) {
                *s = true;
            }
        }
        mask
    });
    let mut yielded = 0u64;

    while let Some(mut batch) = cursor.next_batch()? {
        if let Some(pred) = leaf.filter {
            apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
        }
        if !batch.is_empty() {
            leaf_buf.clear();
            leaf_buf.append_from_vector_batch(&batch, active_mask.as_deref());
            yielded += 1;
            let keep_going = push_chain_through_stages(
                &leaf_buf,
                stages,
                &mut stage_bufs,
                &mut scratch,
                params,
                &mut on_chunk,
            )?;
            if !keep_going {
                break;
            }
        }
    }
    Ok(yielded)
}

pub(in crate::exec) struct StreamingJoinAggArgs<'a> {
    pub(in crate::exec) input: &'a PhysicalPlan,
    pub(in crate::exec) group_exprs: &'a [BoundExpr],
    pub(in crate::exec) aggs: &'a [zenon_planner::AggSpec],
    pub(in crate::exec) having: Option<&'a BoundExpr>,
    pub(in crate::exec) post_proj: &'a [BoundExpr],
}

pub(in crate::exec) fn try_exec_streaming_join_agg<B: QueryBackend>(
    backend: &B,
    args: StreamingJoinAggArgs<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Option<Vec<Vec<Value>>>> {
    let StreamingJoinAggArgs {
        input,
        group_exprs,
        aggs,
        having,
        post_proj,
    } = args;
    let Some(chain) = decompose_linear_join_chain(input) else {
        return Ok(None);
    };
    if chain.leaf.bucket_prune.is_some() || !is_identity_proj(chain.leaf.projection) {
        return Ok(None);
    }
    let Some(agg_plan) = FlatAggPlan::try_compile(group_exprs, aggs) else {
        return Ok(None);
    };
    let right_count = chain
        .stages
        .iter()
        .filter(|s| s.join_type == JoinType::Right)
        .count();
    if right_count > 1 || (right_count == 1 && chain.stages.len() > 1) {
        return Ok(None);
    }
    if chain
        .stages
        .iter()
        .any(|s| s.join_type == JoinType::Semi || s.join_type == JoinType::Anti)
    {
        return Ok(None);
    }

    let stages = prepare_stages(backend, &chain, params, ctx)?;
    let est_rows = backend.estimated_rows(chain.leaf.table_id).unwrap_or(0) as usize;
    let workers = batch_worker_count();
    let (col_types, eval_zps) = eval_zone_preds(backend, &chain.leaf, params)?;
    let parallel_cursors =
        if backend.supports_partitioned_scan() && workers > 1 && est_rows >= PARALLEL_SCAN_MIN_ROWS
        {
            backend.open_partition_scans(
                chain.leaf.table_id,
                None,
                &eval_zps,
                chain.leaf.needed_cols,
                workers,
            )?
        } else {
            None
        };

    let mut total_agg = FlatGroupAgg::new(agg_plan.clone(), 64);
    let mut fallback = false;

    if let Some(mut cursors) = parallel_cursors
        && cursors.len() > 1
    {
        let leaf_ref = &chain.leaf;
        let col_types_ref = &col_types;
        let stages_ref = &stages;
        let first_cur = cursors.remove(0);
        let parts = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(cursors.len());
            for (offset, cur) in cursors.into_iter().enumerate() {
                let target = CoreId(((offset + 1) % workers) as u16);
                let ap = agg_plan.clone();
                handles.push(scope.spawn(move || -> Result<(FlatGroupAgg, u64, bool)> {
                    let _ = pin_thread_to_core(target);
                    let mut local = FlatGroupAgg::new(ap, 64);
                    let mut ok = true;
                    let y = run_chain_cursor(
                        cur,
                        leaf_ref,
                        col_types_ref,
                        stages_ref,
                        params,
                        |chunk| {
                            if !local.push_chunk(chunk) {
                                ok = false;
                                return Ok(false);
                            }
                            Ok(true)
                        },
                    )?;
                    Ok((local, y, ok))
                }));
            }
            let mut local0 = FlatGroupAgg::new(agg_plan.clone(), 64);
            let mut ok0 = true;
            let y0 = run_chain_cursor(
                first_cur,
                leaf_ref,
                col_types_ref,
                stages_ref,
                params,
                |chunk| {
                    if !local0.push_chunk(chunk) {
                        ok0 = false;
                        return Ok(false);
                    }
                    Ok(true)
                },
            );
            let mut res = Vec::with_capacity(handles.len() + 1);
            res.push(y0.map(|y| (local0, y, ok0)));
            for h in handles {
                res.push(h.join().expect("join agg worker panicked"));
            }
            res
        });

        for part in parts {
            let (local, y, ok) = part?;
            ctx.batches_yielded += y;
            if !ok {
                fallback = true;
                break;
            }
            total_agg.merge(&local);
        }
    } else {
        let cursor = backend.open_scan_projected(
            chain.leaf.table_id,
            None,
            &eval_zps,
            chain.leaf.needed_cols,
        )?;
        let y = run_chain_cursor(cursor, &chain.leaf, &col_types, &stages, params, |chunk| {
            if !total_agg.push_chunk(chunk) {
                fallback = true;
                return Ok(false);
            }
            Ok(true)
        })?;
        ctx.batches_yielded += y;
    }

    if fallback {
        return Ok(None);
    }

    if right_count == 1 {
        let st = &stages[0];
        let unmatched = st.arena.unmatched_build_indices();
        let right_offset = chain.leaf.output_cols.len();
        let right_cols = st.arena.build_table.cols.len();
        for bi in unmatched {
            if !total_agg.push_single_row_cols(
                &st.arena.build_table,
                bi as usize,
                right_offset,
                right_cols,
            ) {
                return Ok(None);
            }
        }
    }

    Ok(Some(total_agg.finalize_rows(having, post_proj, params)?))
}

pub(in crate::exec) fn try_exec_streaming_join_limit<B: QueryBackend>(
    backend: &B,
    input: &PhysicalPlan,
    limit: usize,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Option<Vec<Vec<Value>>>> {
    let (join_plan, proj_exprs) = match input {
        PhysicalPlan::Project {
            input: inner,
            exprs,
            ..
        } => (inner.as_ref(), Some(exprs.as_slice())),
        other => (other, None),
    };
    let Some(chain) = decompose_linear_join_chain(join_plan) else {
        return Ok(None);
    };
    if chain.leaf.bucket_prune.is_some()
        || !is_identity_proj(chain.leaf.projection)
        || chain.stages.iter().any(|s| s.join_type == JoinType::Right)
    {
        return Ok(None);
    }
    if let Some(exprs) = proj_exprs
        && !is_colref_only(exprs)
    {
        return Ok(None);
    }
    if limit == 0 {
        return Ok(Some(Vec::new()));
    }

    let stages = prepare_stages(backend, &chain, params, ctx)?;
    let (cursor, col_types) = open_leaf_scan(backend, &chain.leaf, params)?;
    let mut out = Vec::with_capacity(limit);
    let mut row_tmp = Vec::new();
    let y = run_chain_cursor(cursor, &chain.leaf, &col_types, &stages, params, |chunk| {
        for r in 0..chunk.row_count {
            if out.len() >= limit {
                return Ok(false);
            }
            if let Some(exprs) = proj_exprs {
                let mut row = Vec::with_capacity(exprs.len());
                for e in exprs {
                    if let BoundExpr::Col { idx: c, .. } = e {
                        row.push(chunk.cols[*c as usize].get_value(r));
                    }
                }
                out.push(row);
            } else {
                chunk.get_row(r, &mut row_tmp);
                out.push(row_tmp.clone());
            }
        }
        Ok(out.len() < limit)
    })?;
    ctx.batches_yielded += y;
    Ok(Some(out))
}

#[derive(Clone)]
struct TopKEntry {
    key_is_null: bool,
    key_i64: i64,
    row: Vec<Value>,
}

fn cmp_topk(a: &TopKEntry, b: &TopKEntry, desc: bool, nulls_first: bool) -> Ordering {
    match (a.key_is_null, b.key_is_null) {
        (true, true) => Ordering::Equal,
        (true, false) => {
            if nulls_first {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (false, true) => {
            if nulls_first {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (false, false) => {
            let ord = a.key_i64.cmp(&b.key_i64);
            if desc { ord.reverse() } else { ord }
        }
    }
}

fn push_topk(
    heap: &mut Vec<TopKEntry>,
    cap: usize,
    entry: TopKEntry,
    desc: bool,
    nulls_first: bool,
) {
    if heap.len() < cap {
        heap.push(entry);
        if heap.len() == cap {
            heap.sort_by(|a, b| cmp_topk(a, b, desc, nulls_first));
        }
        return;
    }
    if cmp_topk(&entry, &heap[cap - 1], desc, nulls_first) == Ordering::Less {
        heap[cap - 1] = entry;
        let mut i = cap - 1;
        while i > 0 && cmp_topk(&heap[i], &heap[i - 1], desc, nulls_first) == Ordering::Less {
            heap.swap(i, i - 1);
            i -= 1;
        }
    }
}

pub(in crate::exec) fn try_exec_streaming_join_topk<B: QueryBackend>(
    backend: &B,
    sort_input: &PhysicalPlan,
    keys: &[SortKey],
    limit: usize,
    offset: usize,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Option<Vec<Vec<Value>>>> {
    let top_k = limit.saturating_add(offset);
    if top_k == 0 || top_k > 1024 || keys.len() != 1 {
        return Ok(None);
    }
    let BoundExpr::Col {
        idx: sort_col_u16, ..
    } = keys[0].expr
    else {
        return Ok(None);
    };
    let sort_col = sort_col_u16 as usize;
    let desc = keys[0].desc;
    let nulls_first = keys[0].nulls_first.unwrap_or(desc);

    let (join_plan, proj_exprs) = match sort_input {
        PhysicalPlan::Project {
            input: inner,
            exprs,
            ..
        } => {
            if !is_colref_only(exprs) {
                return Ok(None);
            }
            (inner.as_ref(), Some(exprs.as_slice()))
        }
        other => (other, None),
    };
    let Some(chain) = decompose_linear_join_chain(join_plan) else {
        return Ok(None);
    };
    if chain.leaf.bucket_prune.is_some()
        || !is_identity_proj(chain.leaf.projection)
        || chain.stages.iter().any(|s| s.join_type == JoinType::Right)
    {
        return Ok(None);
    }

    let stages = prepare_stages(backend, &chain, params, ctx)?;
    let last_types = &stages[stages.len() - 1].out_types;
    let key_is_int = proj_exprs.map_or_else(
        || {
            matches!(
                last_types.get(sort_col),
                Some(ColType::Int64 | ColType::Int32 | ColType::Timestamp)
            )
        },
        |exprs| {
            if let Some(BoundExpr::Col { idx: c, .. }) = exprs.get(sort_col) {
                matches!(
                    last_types.get(*c as usize),
                    Some(ColType::Int64 | ColType::Int32 | ColType::Timestamp)
                )
            } else {
                false
            }
        },
    );
    if !key_is_int {
        return Ok(None);
    }

    let actual_key_col = proj_exprs
        .and_then(|exprs| match exprs.get(sort_col) {
            Some(BoundExpr::Col { idx: c, .. }) => Some(*c as usize),
            _ => None,
        })
        .unwrap_or(sort_col);

    let est_rows = backend.estimated_rows(chain.leaf.table_id).unwrap_or(0) as usize;
    let workers = batch_worker_count();
    let (col_types, eval_zps) = eval_zone_preds(backend, &chain.leaf, params)?;
    let parallel_cursors =
        if backend.supports_partitioned_scan() && workers > 1 && est_rows >= PARALLEL_SCAN_MIN_ROWS
        {
            backend.open_partition_scans(
                chain.leaf.table_id,
                None,
                &eval_zps,
                chain.leaf.needed_cols,
                workers,
            )?
        } else {
            None
        };

    let run_topk_on_cursor = |cur: B::ScanCursor<'_>,
                              leaf_ref: &ScanLeafSpec<'_>,
                              ct: &[ColType]| {
        let mut heap: Vec<TopKEntry> = Vec::with_capacity(top_k);
        let y = run_chain_cursor(cur, leaf_ref, ct, &stages, params, |chunk| {
            let kcol = &chunk.cols[actual_key_col];
            let has_nulls = kcol.has_nulls();
            let k_i64 = kcol.as_i64_slice();
            let k_i32 = kcol.as_i32_slice();
            for r in 0..chunk.row_count {
                let (key_is_null, key_i64) = if has_nulls && kcol.is_null(r) {
                    (true, 0)
                } else if let Some(vs) = k_i64 {
                    (false, vs[r])
                } else if let Some(vs) = k_i32 {
                    (false, vs[r] as i64)
                } else {
                    let v = kcol.get_value(r);
                    match extract_i64_key(&v) {
                        Some(n) => (false, n),
                        None => (true, 0),
                    }
                };
                if heap.len() == top_k {
                    let probe_entry = TopKEntry {
                        key_is_null,
                        key_i64,
                        row: Vec::new(),
                    };
                    if cmp_topk(&probe_entry, &heap[top_k - 1], desc, nulls_first) != Ordering::Less
                    {
                        continue;
                    }
                }
                let row = if let Some(exprs) = proj_exprs {
                    let mut rv = Vec::with_capacity(exprs.len());
                    for e in exprs {
                        if let BoundExpr::Col { idx: c, .. } = e {
                            rv.push(chunk.cols[*c as usize].get_value(r));
                        }
                    }
                    rv
                } else {
                    let mut rv = Vec::with_capacity(chunk.cols.len());
                    chunk.get_row(r, &mut rv);
                    rv
                };
                push_topk(
                    &mut heap,
                    top_k,
                    TopKEntry {
                        key_is_null,
                        key_i64,
                        row,
                    },
                    desc,
                    nulls_first,
                );
            }
            Ok(true)
        })?;
        Result::Ok((heap, y))
    };

    let mut merged = Vec::new();
    if let Some(mut cursors) = parallel_cursors
        && cursors.len() > 1
    {
        let first_cur = cursors.remove(0);
        let leaf_ref = &chain.leaf;
        let ct_ref = &col_types;
        let f_ref = &run_topk_on_cursor;
        let parts = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(cursors.len());
            for (offset, cur) in cursors.into_iter().enumerate() {
                let target = CoreId(((offset + 1) % workers) as u16);
                handles.push(scope.spawn(move || {
                    let _ = pin_thread_to_core(target);
                    f_ref(cur, leaf_ref, ct_ref)
                }));
            }
            let first = f_ref(first_cur, leaf_ref, ct_ref);
            let mut out = Vec::with_capacity(handles.len() + 1);
            out.push(first);
            for h in handles {
                out.push(h.join().expect("join topk worker panicked"));
            }
            out
        });
        for part in parts {
            let (local, y) = part?;
            ctx.batches_yielded += y;
            for entry in local {
                push_topk(&mut merged, top_k, entry, desc, nulls_first);
            }
        }
    } else {
        let cur = backend.open_scan_projected(
            chain.leaf.table_id,
            None,
            &eval_zps,
            chain.leaf.needed_cols,
        )?;
        let (local, y) = run_topk_on_cursor(cur, &chain.leaf, &col_types)?;
        ctx.batches_yielded += y;
        merged = local;
    }

    merged.sort_by(|a, b| cmp_topk(a, b, desc, nulls_first));
    let out = merged
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|e| e.row)
        .collect();
    Ok(Some(out))
}
