pub mod flat_agg;
pub mod flat_table;
pub mod hash_table;
pub mod stream;

use zenon_core::{ColType, Result, Value, fast_hash_bytes_asm, types::schema::encode_key_into};
use zenon_planner::{BoundExpr, JoinBuildSide, JoinSink, JoinType, PhysicalPlan};

use super::{ExecCtx, QueryBackend, eval_expr, eval_pred, exec_read_plan};
use crate::parallel::{PARALLEL_SCAN_MIN_ROWS, batch_worker_count, parallel_map_pages};

use self::flat_table::{
    DEFAULT_MAX_JOIN_BUILD_BYTES, EMPTY_ROW_IDX, FlatTableBuffer, estimate_row_width_bytes,
    l2_join_batch_rows,
};
use self::hash_table::{
    EMPTY_SLOT, FlatHashBuildI64, FlatHashProbeBytes, FlatHashProbeI64, FlatJoinBuildArena,
    FlatJoinKeys, PROBE_MODE_ANTI, PROBE_MODE_INNER, PROBE_MODE_LEFT, PROBE_MODE_SEMI,
    hash_join_keys_i64_asm, probe_flat_hash_i64_l2_asm,
};

pub(super) struct FlatJoinArgs<'a> {
    pub(super) left: &'a PhysicalPlan,
    pub(super) right: &'a PhysicalPlan,
    pub(super) join_type: JoinType,
    pub(super) build_side: JoinBuildSide,
    pub(super) left_keys: &'a [BoundExpr],
    pub(super) right_keys: &'a [BoundExpr],
    pub(super) on_filter: Option<&'a BoundExpr>,
    pub(super) sink: JoinSink,
    pub(super) output_swapped: bool,
    pub(super) limit_hint: Option<usize>,
    pub(super) max_build_bytes: usize,
}

#[derive(Clone, Copy)]
struct ProbeExecSpec<'a> {
    probe_keys: &'a [BoundExpr],
    on_filter: Option<&'a BoundExpr>,
    params: &'a [Value],
    mode: u8,
    emit_build_first: bool,
    single_i64_key: bool,
    batch_rows: usize,
    limit_hint: Option<usize>,
    out_types: &'a [ColType],
}

pub(super) fn exec_flat_hash_join<B: QueryBackend>(
    backend: &B,
    args: FlatJoinArgs<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let FlatJoinArgs {
        left,
        right,
        join_type,
        build_side,
        left_keys,
        right_keys,
        on_filter,
        sink,
        output_swapped,
        limit_hint,
        max_build_bytes,
    } = args;

    let left_rows = exec_read_plan(backend, left, params, ctx)?;
    let right_rows = exec_read_plan(backend, right, params, ctx)?;
    let left_declared: Vec<ColType> = left.output_cols().iter().map(|c| c.col_type).collect();
    let right_declared: Vec<ColType> = right.output_cols().iter().map(|c| c.col_type).collect();

    let effective_limit = if sink == JoinSink::StreamChunks && on_filter.is_none() {
        limit_hint
    } else {
        None
    };
    if matches!(effective_limit, Some(0)) {
        return Ok(Vec::new());
    }

    let max_bytes = if max_build_bytes == 0 {
        DEFAULT_MAX_JOIN_BUILD_BYTES
    } else {
        max_build_bytes
    };

    if left_keys.is_empty() {
        let cross = CrossJoinInput {
            left_rows: &left_rows,
            right_rows: &right_rows,
            left_declared: &left_declared,
            right_declared: &right_declared,
            join_type,
            on_filter,
            output_swapped,
            limit_hint: effective_limit,
            params,
        };
        return exec_cross_join(backend, &cross, ctx);
    }

    let track_right_matched = join_type == JoinType::Right;
    let swap_for_inner = join_type == JoinType::Inner
        && (build_side == JoinBuildSide::Left || left_rows.len() < right_rows.len());
    let (
        build_rows,
        probe_rows,
        build_declared,
        probe_declared,
        build_keys,
        probe_keys,
        emit_build_first,
    ) = if swap_for_inner {
        (
            &left_rows,
            &right_rows,
            &left_declared,
            &right_declared,
            left_keys,
            right_keys,
            !output_swapped,
        )
    } else {
        (
            &right_rows,
            &left_rows,
            &right_declared,
            &left_declared,
            right_keys,
            left_keys,
            output_swapped,
        )
    };

    let build_table = FlatTableBuffer::from_rows_resolved(build_declared, build_rows);
    let probe_table = FlatTableBuffer::from_rows_resolved(probe_declared, probe_rows);
    let mode = join_type_to_mode(join_type);
    let semi_only = mode == PROBE_MODE_SEMI || mode == PROBE_MODE_ANTI;

    let single_i64_key =
        can_use_single_i64(build_keys, probe_keys, build_rows, probe_rows, params)?;
    let arena = if single_i64_key {
        let mut bkeys = Vec::with_capacity(build_rows.len());
        let mut bnulls = Vec::with_capacity(build_rows.len());
        for row in build_rows {
            let v = eval_expr(&build_keys[0], row, params)?;
            match extract_i64_key(&v) {
                Some(k) => {
                    bkeys.push(k);
                    bnulls.push(false);
                }
                None => {
                    bkeys.push(0);
                    bnulls.push(true);
                }
            }
        }
        FlatJoinBuildArena::build_i64_opt(
            build_table,
            bkeys,
            &bnulls,
            track_right_matched,
            max_bytes,
        )?
    } else {
        let mut data = Vec::with_capacity(build_rows.len().saturating_mul(16));
        let mut offsets = Vec::with_capacity(build_rows.len() + 1);
        offsets.push(0);
        let mut bnulls = Vec::with_capacity(build_rows.len());
        let mut kvals = Vec::with_capacity(build_keys.len());
        for row in build_rows {
            kvals.clear();
            let mut any_null = false;
            for ke in build_keys {
                let v = eval_expr(ke, row, params)?;
                if v.is_null() {
                    any_null = true;
                    break;
                }
                kvals.push(normalize_join_key(v));
            }
            if any_null {
                bnulls.push(true);
                offsets.push(data.len() as u32);
            } else {
                encode_key_into(&kvals, &mut data);
                bnulls.push(false);
                offsets.push(data.len() as u32);
            }
        }
        FlatJoinBuildArena::build_bytes_opt(
            build_table,
            data,
            offsets,
            &bnulls,
            track_right_matched,
            max_bytes,
        )?
    };

    let out_types = if semi_only {
        probe_table.col_types.clone()
    } else if emit_build_first {
        let mut t = arena.build_table.col_types.clone();
        t.extend_from_slice(&probe_table.col_types);
        t
    } else {
        let mut t = probe_table.col_types.clone();
        t.extend_from_slice(&arena.build_table.col_types);
        t
    };

    let out_width = estimate_row_width_bytes(&out_types);
    let batch_rows = l2_join_batch_rows(out_width);
    let spec = ProbeExecSpec {
        probe_keys,
        on_filter,
        params,
        mode,
        emit_build_first,
        single_i64_key,
        batch_rows,
        limit_hint: effective_limit,
        out_types: &out_types,
    };

    let use_parallel = probe_rows.len() >= PARALLEL_SCAN_MIN_ROWS
        && batch_worker_count() > 1
        && effective_limit.is_none();

    if use_parallel {
        let workers = batch_worker_count();
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut pos = 0usize;
        while pos < probe_rows.len() {
            let end = (pos + batch_rows).min(probe_rows.len());
            ranges.push((pos, end));
            pos = end;
        }
        let chunk_results = parallel_map_pages(&ranges, workers, |slice| {
            let mut local_out = Vec::new();
            let mut local_chunk = FlatTableBuffer::with_schema(spec.out_types, spec.batch_rows);
            for &(start, end) in slice {
                probe_range(
                    &ProbeRangeCtx {
                        arena: &arena,
                        probe_table: &probe_table,
                        probe_rows,
                        start,
                        end,
                        spec,
                    },
                    &mut local_chunk,
                    &mut local_out,
                )?;
            }
            Result::Ok(local_out)
        });
        let mut total = 0usize;
        for rows in chunk_results.iter().flatten() {
            total += rows.len();
        }
        let mut out = Vec::with_capacity(total);
        for part in chunk_results {
            out.extend(part?);
        }
        ctx.batches_yielded += ranges.len() as u64;
        if track_right_matched {
            let unmatched = arena.unmatched_build_indices();
            if !unmatched.is_empty() {
                let mut tail_buf = FlatTableBuffer::with_schema(&out_types, batch_rows);
                let p_nulls = vec![EMPTY_ROW_IDX; unmatched.len()];
                let fctx = FlushCtx {
                    probe_table: &probe_table,
                    build_table: &arena.build_table,
                    emit_build_first,
                    semi_only,
                };
                flush_pairs(&mut tail_buf, &fctx, &p_nulls, &unmatched, &mut out);
            }
        }
        return Ok(out);
    }

    let mut out = Vec::new();
    let mut chunk_buf = FlatTableBuffer::with_schema(&out_types, batch_rows);
    let mut start = 0usize;
    while start < probe_rows.len() {
        let end = (start + batch_rows).min(probe_rows.len());
        probe_range(
            &ProbeRangeCtx {
                arena: &arena,
                probe_table: &probe_table,
                probe_rows,
                start,
                end,
                spec,
            },
            &mut chunk_buf,
            &mut out,
        )?;
        ctx.batches_yielded += 1;
        backend.cooperative_yield();
        if let Some(lim) = effective_limit
            && out.len() >= lim
        {
            out.truncate(lim);
            break;
        }
        start = end;
    }

    if track_right_matched {
        let unmatched = arena.unmatched_build_indices();
        if !unmatched.is_empty() {
            let p_nulls = vec![EMPTY_ROW_IDX; unmatched.len()];
            let fctx = FlushCtx {
                probe_table: &probe_table,
                build_table: &arena.build_table,
                emit_build_first,
                semi_only,
            };
            flush_pairs(&mut chunk_buf, &fctx, &p_nulls, &unmatched, &mut out);
        }
    }

    Ok(out)
}

struct ProbeRangeCtx<'a> {
    arena: &'a FlatJoinBuildArena,
    probe_table: &'a FlatTableBuffer,
    probe_rows: &'a [Vec<Value>],
    start: usize,
    end: usize,
    spec: ProbeExecSpec<'a>,
}

struct FlushCtx<'a> {
    probe_table: &'a FlatTableBuffer,
    build_table: &'a FlatTableBuffer,
    emit_build_first: bool,
    semi_only: bool,
}

struct OnFilterCtx<'a> {
    pred: &'a BoundExpr,
    probe_table: &'a FlatTableBuffer,
    build_table: &'a FlatTableBuffer,
    emit_build_first: bool,
    params: &'a [Value],
}

struct CrossJoinInput<'a> {
    left_rows: &'a [Vec<Value>],
    right_rows: &'a [Vec<Value>],
    left_declared: &'a [ColType],
    right_declared: &'a [ColType],
    join_type: JoinType,
    on_filter: Option<&'a BoundExpr>,
    output_swapped: bool,
    limit_hint: Option<usize>,
    params: &'a [Value],
}

fn probe_range(
    pctx: &ProbeRangeCtx<'_>,
    chunk_buf: &mut FlatTableBuffer,
    out: &mut Vec<Vec<Value>>,
) -> Result<()> {
    let ProbeRangeCtx {
        arena,
        probe_table,
        probe_rows,
        start,
        end,
        spec,
    } = *pctx;
    let range_len = end - start;
    if range_len == 0 {
        return Ok(());
    }
    let semi_only = spec.mode == PROBE_MODE_SEMI || spec.mode == PROBE_MODE_ANTI;
    let fctx = FlushCtx {
        probe_table,
        build_table: &arena.build_table,
        emit_build_first: spec.emit_build_first,
        semi_only,
    };
    let on_ctx = spec.on_filter.map(|pred| OnFilterCtx {
        pred,
        probe_table,
        build_table: &arena.build_table,
        emit_build_first: spec.emit_build_first,
        params: spec.params,
    });
    let probe_mode = if spec.on_filter.is_some() {
        PROBE_MODE_INNER
    } else {
        spec.mode
    };
    let mut out_probe = vec![0u32; spec.batch_rows];
    let mut out_build = vec![0u32; spec.batch_rows];
    let mut emit_probe = Vec::with_capacity(spec.batch_rows);
    let mut emit_build = Vec::with_capacity(spec.batch_rows);
    let mut matched_flags = if spec.on_filter.is_some() {
        vec![false; range_len]
    } else {
        Vec::new()
    };
    let mut eval_row = Vec::new();
    let mut null_emit_orig = Vec::new();

    if spec.single_i64_key
        && let FlatJoinKeys::SingleI64 { keys: build_keys } = &arena.keys
    {
        let mut pkeys = Vec::with_capacity(range_len);
        let mut porig = Vec::with_capacity(range_len);
        for (offset, row) in probe_rows[start..end].iter().enumerate() {
            let v = eval_expr(&spec.probe_keys[0], row, spec.params)?;
            match extract_i64_key(&v) {
                Some(k) => {
                    pkeys.push(k);
                    porig.push((start + offset) as u32);
                }
                None => {
                    if spec.mode == PROBE_MODE_LEFT || spec.mode == PROBE_MODE_ANTI {
                        null_emit_orig.push((start + offset) as u32);
                    }
                }
            }
        }

        let mut phashes = vec![0u64; pkeys.len()];
        hash_join_keys_i64_asm(&pkeys, &mut phashes);
        let build_view = FlatHashBuildI64 {
            slots: &arena.slots,
            next: &arena.next,
            hashes: &arena.hashes,
            keys: build_keys,
        };
        let probe_view = FlatHashProbeI64 {
            hashes: &phashes,
            keys: &pkeys,
        };
        let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
        let mut null_cursor = 0usize;

        while state[0] < pkeys.len() {
            let written = probe_flat_hash_i64_l2_asm(
                &build_view,
                &probe_view,
                &mut out_probe,
                &mut out_build,
                &mut state,
                probe_mode,
            );
            if written == 0 {
                break;
            }
            emit_probe.clear();
            emit_build.clear();
            for k in 0..written {
                let local_p = out_probe[k] as usize;
                let orig_p = porig[local_p];
                let orig_b = out_build[k];

                if let Some(ref octx) = on_ctx {
                    let rel_p = orig_p as usize - start;
                    if spec.mode == PROBE_MODE_SEMI && matched_flags[rel_p] {
                        continue;
                    }
                    if eval_on_filter(octx, orig_p, orig_b, &mut eval_row)? {
                        matched_flags[rel_p] = true;
                        arena.mark_matched(orig_b);
                        if spec.mode != PROBE_MODE_ANTI {
                            emit_probe.push(orig_p);
                            emit_build.push(orig_b);
                        }
                    }
                    continue;
                }

                arena.mark_matched(orig_b);
                while null_cursor < null_emit_orig.len() && null_emit_orig[null_cursor] < orig_p {
                    emit_probe.push(null_emit_orig[null_cursor]);
                    emit_build.push(EMPTY_ROW_IDX);
                    null_cursor += 1;
                }
                emit_probe.push(orig_p);
                emit_build.push(orig_b);
            }
            if !emit_probe.is_empty() {
                flush_pairs(chunk_buf, &fctx, &emit_probe, &emit_build, out);
                if let Some(lim) = spec.limit_hint
                    && out.len() >= lim
                {
                    return Ok(());
                }
            }
        }

        if on_ctx.is_none() {
            emit_probe.clear();
            emit_build.clear();
            while null_cursor < null_emit_orig.len() {
                emit_probe.push(null_emit_orig[null_cursor]);
                emit_build.push(EMPTY_ROW_IDX);
                null_cursor += 1;
            }
            if !emit_probe.is_empty() {
                flush_pairs(chunk_buf, &fctx, &emit_probe, &emit_build, out);
            }
        } else if spec.mode == PROBE_MODE_LEFT || spec.mode == PROBE_MODE_ANTI {
            emit_probe.clear();
            emit_build.clear();
            for (rel_p, &matched) in matched_flags.iter().enumerate() {
                if !matched {
                    emit_probe.push((start + rel_p) as u32);
                    emit_build.push(EMPTY_ROW_IDX);
                }
            }
            if !emit_probe.is_empty() {
                flush_pairs(chunk_buf, &fctx, &emit_probe, &emit_build, out);
            }
        }
        return Ok(());
    }

    let mut pdata = Vec::with_capacity(range_len.saturating_mul(16));
    let mut poffsets = Vec::with_capacity(range_len + 1);
    poffsets.push(0);
    let mut phashes = Vec::with_capacity(range_len);
    let mut porig = Vec::with_capacity(range_len);
    let mut kvals = Vec::with_capacity(spec.probe_keys.len());

    for (offset, row) in probe_rows[start..end].iter().enumerate() {
        kvals.clear();
        let mut any_null = false;
        for ke in spec.probe_keys {
            let v = eval_expr(ke, row, spec.params)?;
            if v.is_null() {
                any_null = true;
                break;
            }
            kvals.push(normalize_join_key(v));
        }
        if any_null {
            if spec.mode == PROBE_MODE_LEFT || spec.mode == PROBE_MODE_ANTI {
                null_emit_orig.push((start + offset) as u32);
            }
        } else {
            let s = pdata.len();
            encode_key_into(&kvals, &mut pdata);
            phashes.push(fast_hash_bytes_asm(&pdata[s..]));
            poffsets.push(pdata.len() as u32);
            porig.push((start + offset) as u32);
        }
    }

    let probe_view = FlatHashProbeBytes {
        hashes: &phashes,
        data: &pdata,
        offsets: &poffsets,
    };
    let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
    let mut null_cursor = 0usize;

    while state[0] < phashes.len() {
        let written = arena.probe_bytes_l2(
            &probe_view,
            &mut out_probe,
            &mut out_build,
            &mut state,
            probe_mode,
        );
        if written == 0 {
            break;
        }
        emit_probe.clear();
        emit_build.clear();
        for k in 0..written {
            let local_p = out_probe[k] as usize;
            let orig_p = porig[local_p];
            let orig_b = out_build[k];

            if let Some(ref octx) = on_ctx {
                let rel_p = orig_p as usize - start;
                if spec.mode == PROBE_MODE_SEMI && matched_flags[rel_p] {
                    continue;
                }
                if eval_on_filter(octx, orig_p, orig_b, &mut eval_row)? {
                    matched_flags[rel_p] = true;
                    arena.mark_matched(orig_b);
                    if spec.mode != PROBE_MODE_ANTI {
                        emit_probe.push(orig_p);
                        emit_build.push(orig_b);
                    }
                }
                continue;
            }

            arena.mark_matched(orig_b);
            while null_cursor < null_emit_orig.len() && null_emit_orig[null_cursor] < orig_p {
                emit_probe.push(null_emit_orig[null_cursor]);
                emit_build.push(EMPTY_ROW_IDX);
                null_cursor += 1;
            }
            emit_probe.push(orig_p);
            emit_build.push(orig_b);
        }
        if !emit_probe.is_empty() {
            flush_pairs(chunk_buf, &fctx, &emit_probe, &emit_build, out);
            if let Some(lim) = spec.limit_hint
                && out.len() >= lim
            {
                return Ok(());
            }
        }
    }

    if on_ctx.is_none() {
        emit_probe.clear();
        emit_build.clear();
        while null_cursor < null_emit_orig.len() {
            emit_probe.push(null_emit_orig[null_cursor]);
            emit_build.push(EMPTY_ROW_IDX);
            null_cursor += 1;
        }
        if !emit_probe.is_empty() {
            flush_pairs(chunk_buf, &fctx, &emit_probe, &emit_build, out);
        }
    } else if spec.mode == PROBE_MODE_LEFT || spec.mode == PROBE_MODE_ANTI {
        emit_probe.clear();
        emit_build.clear();
        for (rel_p, &matched) in matched_flags.iter().enumerate() {
            if !matched {
                emit_probe.push((start + rel_p) as u32);
                emit_build.push(EMPTY_ROW_IDX);
            }
        }
        if !emit_probe.is_empty() {
            flush_pairs(chunk_buf, &fctx, &emit_probe, &emit_build, out);
        }
    }

    Ok(())
}

fn flush_pairs(
    chunk_buf: &mut FlatTableBuffer,
    fctx: &FlushCtx<'_>,
    probe_idxs: &[u32],
    build_idxs: &[u32],
    out: &mut Vec<Vec<Value>>,
) {
    chunk_buf.clear();
    chunk_buf.gather_pairs_into(
        fctx.probe_table,
        fctx.build_table,
        probe_idxs,
        build_idxs,
        fctx.emit_build_first,
        fctx.semi_only,
    );
    chunk_buf.drain_to_rows(out);
}

fn eval_on_filter(
    octx: &OnFilterCtx<'_>,
    probe_idx: u32,
    build_idx: u32,
    scratch: &mut Vec<Value>,
) -> Result<bool> {
    scratch.clear();
    scratch.reserve(octx.probe_table.cols.len() + octx.build_table.cols.len());
    if octx.emit_build_first {
        for col in &octx.build_table.cols {
            scratch.push(col.get_value(build_idx as usize));
        }
        for col in &octx.probe_table.cols {
            scratch.push(col.get_value(probe_idx as usize));
        }
    } else {
        for col in &octx.probe_table.cols {
            scratch.push(col.get_value(probe_idx as usize));
        }
        for col in &octx.build_table.cols {
            scratch.push(col.get_value(build_idx as usize));
        }
    }
    eval_pred(octx.pred, scratch, octx.params)
}

fn exec_cross_join<B: QueryBackend>(
    backend: &B,
    input: &CrossJoinInput<'_>,
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let CrossJoinInput {
        left_rows,
        right_rows,
        left_declared,
        right_declared,
        join_type,
        on_filter,
        output_swapped,
        limit_hint,
        params,
    } = *input;
    let left_table = FlatTableBuffer::from_rows_resolved(left_declared, left_rows);
    let right_table = FlatTableBuffer::from_rows_resolved(right_declared, right_rows);
    let mode = join_type_to_mode(join_type);
    let semi_only = mode == PROBE_MODE_SEMI || mode == PROBE_MODE_ANTI;
    let fctx = FlushCtx {
        probe_table: &left_table,
        build_table: &right_table,
        emit_build_first: output_swapped,
        semi_only,
    };
    let on_ctx = on_filter.map(|pred| OnFilterCtx {
        pred,
        probe_table: &left_table,
        build_table: &right_table,
        emit_build_first: output_swapped,
        params,
    });
    let out_types = if semi_only {
        left_table.col_types.clone()
    } else if output_swapped {
        let mut t = right_table.col_types.clone();
        t.extend_from_slice(&left_table.col_types);
        t
    } else {
        let mut t = left_table.col_types.clone();
        t.extend_from_slice(&right_table.col_types);
        t
    };
    let batch_rows = l2_join_batch_rows(estimate_row_width_bytes(&out_types));
    let mut chunk_buf = FlatTableBuffer::with_schema(&out_types, batch_rows);
    let mut p_idxs = Vec::with_capacity(batch_rows);
    let mut b_idxs = Vec::with_capacity(batch_rows);
    let mut eval_row = Vec::new();
    let mut out = Vec::new();

    for li in 0..left_rows.len() {
        let mut matched = false;
        for ri in 0..right_rows.len() {
            let ok = match on_ctx {
                Some(ref octx) => eval_on_filter(octx, li as u32, ri as u32, &mut eval_row)?,
                None => true,
            };
            if ok {
                matched = true;
                if mode == PROBE_MODE_ANTI {
                    break;
                }
                p_idxs.push(li as u32);
                b_idxs.push(ri as u32);
                if p_idxs.len() >= batch_rows {
                    flush_pairs(&mut chunk_buf, &fctx, &p_idxs, &b_idxs, &mut out);
                    p_idxs.clear();
                    b_idxs.clear();
                    ctx.batches_yielded += 1;
                    backend.cooperative_yield();
                    if let Some(lim) = limit_hint
                        && out.len() >= lim
                    {
                        out.truncate(lim);
                        return Ok(out);
                    }
                }
                if mode == PROBE_MODE_SEMI {
                    break;
                }
            }
        }
        if !matched && (mode == PROBE_MODE_LEFT || mode == PROBE_MODE_ANTI) {
            p_idxs.push(li as u32);
            b_idxs.push(EMPTY_ROW_IDX);
            if p_idxs.len() >= batch_rows {
                flush_pairs(&mut chunk_buf, &fctx, &p_idxs, &b_idxs, &mut out);
                p_idxs.clear();
                b_idxs.clear();
                ctx.batches_yielded += 1;
                backend.cooperative_yield();
            }
        }
    }

    if !p_idxs.is_empty() {
        flush_pairs(&mut chunk_buf, &fctx, &p_idxs, &b_idxs, &mut out);
    }
    if let Some(lim) = limit_hint
        && out.len() > lim
    {
        out.truncate(lim);
    }
    Ok(out)
}

#[inline(always)]
pub(super) fn join_type_to_mode(jt: JoinType) -> u8 {
    match jt {
        JoinType::Inner | JoinType::Right => PROBE_MODE_INNER,
        JoinType::Left => PROBE_MODE_LEFT,
        JoinType::Semi => PROBE_MODE_SEMI,
        JoinType::Anti => PROBE_MODE_ANTI,
    }
}

#[inline(always)]
pub(super) fn normalize_join_key(v: Value) -> Value {
    match v {
        Value::Int32(n) => Value::Int64(n as i64),
        other => other,
    }
}

#[inline(always)]
pub(super) fn extract_i64_key(v: &Value) -> Option<i64> {
    match v {
        Value::Int64(n) => Some(*n),
        Value::Int32(n) => Some(*n as i64),
        Value::Timestamp(n) => Some(*n),
        _ => None,
    }
}

fn can_use_single_i64(
    build_keys: &[BoundExpr],
    probe_keys: &[BoundExpr],
    build_rows: &[Vec<Value>],
    probe_rows: &[Vec<Value>],
    params: &[Value],
) -> Result<bool> {
    if build_keys.len() != 1 || probe_keys.len() != 1 {
        return Ok(false);
    }
    for row in build_rows.iter().take(64) {
        let v = eval_expr(&build_keys[0], row, params)?;
        if !v.is_null() && extract_i64_key(&v).is_none() {
            return Ok(false);
        }
    }
    for row in probe_rows.iter().take(64) {
        let v = eval_expr(&probe_keys[0], row, params)?;
        if !v.is_null() && extract_i64_key(&v).is_none() {
            return Ok(false);
        }
    }
    for row in build_rows.iter().skip(64) {
        let v = eval_expr(&build_keys[0], row, params)?;
        if !v.is_null() && extract_i64_key(&v).is_none() {
            return Ok(false);
        }
    }
    for row in probe_rows.iter().skip(64) {
        let v = eval_expr(&probe_keys[0], row, params)?;
        if !v.is_null() && extract_i64_key(&v).is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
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
        use zenon_planner::{AggFuncAst, AggSpec, BinOpAst};
        let plan = flat_agg::FlatAggPlan::try_compile(
            &[BoundExpr::Col {
                idx: 2,
                col_type: ColType::Int32,
            }],
            &[
                AggSpec {
                    func: AggFuncAst::Count,
                    arg: None,
                    distinct: false,
                    col_type: ColType::Int64,
                },
                AggSpec {
                    func: AggFuncAst::Sum,
                    arg: Some(BoundExpr::Binary {
                        op: BinOpAst::Add,
                        left: Box::new(BoundExpr::Col {
                            idx: 0,
                            col_type: ColType::Int64,
                        }),
                        right: Box::new(BoundExpr::Col {
                            idx: 1,
                            col_type: ColType::Int64,
                        }),
                    }),
                    distinct: false,
                    col_type: ColType::Int64,
                },
            ],
        )
        .unwrap();
        let chunk = FlatTableBuffer::from_rows(
            &[ColType::Int64, ColType::Int64, ColType::Int32],
            &[
                vec![Value::Int64(10), Value::Int64(5), Value::Int32(1)],
                vec![Value::Int64(20), Value::Int64(7), Value::Int32(1)],
                vec![Value::Int64(3), Value::Int64(4), Value::Null],
            ],
        );
        let mut agg = flat_agg::FlatGroupAgg::new(plan, 8);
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
                crate::batch::VectorBatch::from_rows(&[ColType::Int64, ColType::Int64], &rows)
                    .map(Some)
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
            fn index_lookup(
                &self,
                _: TableId,
                _: zenon_core::IndexId,
                _: bool,
                _: Option<zenon_core::BucketId>,
                _: &[Value],
            ) -> Result<Vec<Vec<Value>>> {
                Ok(Vec::new())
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
            },
            ColDef {
                name: "v".into(),
                col_type: ColType::Int64,
                nullable: false,
                auto_id: zenon_core::AutoIdKind::None,
                fixed_offset: 8,
                var_slot: u16::MAX,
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
        let res = crate::exec::execute_plan(&mut backend, &plan, &[]).unwrap();
        assert_eq!(res.rows.len(), 5);
        assert_eq!(pulled.load(Ordering::Relaxed), 1);
    }
}
