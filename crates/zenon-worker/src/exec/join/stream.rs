use std::cmp::Ordering;
use std::sync::Arc;

use zenon_core::{
    ColType, CoreClock, CoreId, Result, VECTOR_BATCH_SIZE, Value, ZenonError, encode_key_into,
    fast_hash_bytes_asm, pin_thread_to_core,
};
use zenon_observability::{
    ActiveTapeProbe, AnalyzeMode, NoopProbe, PmuSession, QueryAnalyzeReport, TapeProbe,
    WorkerAnalyzeStats,
};
use zenon_planner::{
    BatchPipelinePlan, BoundExpr, BuildTableSpec, FinalizeOp, PROBE_OP_NOT_EXISTS,
    PROBE_OP_PRESERVE_PROBE, PhysicalPlan, ScanTaskSpec, WorkerBatchOp,
};

use super::flat_agg::FlatGroupAgg;
use super::flat_table::{
    DEFAULT_MAX_JOIN_BUILD_BYTES, EMPTY_ROW_IDX, FlatTableBuffer, estimate_row_width_bytes,
    l2_join_batch_rows,
};
use super::hash_table::{
    EMPTY_SLOT, FlatHashBuildI64, FlatHashProbeBytes, FlatHashProbeI64, FlatJoinBuildArena,
    FlatJoinKeys, hash_join_keys_i64_asm, probe_flat_hash_i64_l2_asm,
};
use super::{extract_i64_key, normalize_join_key};
use crate::exec::scan::{BatchCursor, EvaluatedZonePred, apply_vectorized_filter};
use crate::exec::{ExecCtx, ExecResult, QueryBackend, eval_expr, eval_pred, exec_read_plan};
use crate::parallel::batch_worker_count;

#[derive(Clone)]
struct TopKEntry {
    key_is_null: bool,
    key_i64: i64,
    row: Vec<Value>,
}

enum WorkerPartialResult {
    GroupAgg(FlatGroupAgg),
    TopK(Vec<TopKEntry>),
    Rows(Vec<Vec<Value>>),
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
    kept_rows: Vec<u32>,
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
            kept_rows: Vec::with_capacity(batch_rows),
        }
    }
}

struct ProbeExecArgs<'a> {
    arena: &'a FlatJoinBuildArena,
    mode: u8,
    probe_key_col: Option<u16>,
    probe_keys: &'a [BoundExpr],
    output_swapped: bool,
    semi_only: bool,
    is_i64_probe_col: bool,
}

fn eval_zone_preds<B: QueryBackend>(
    backend: &B,
    leaf: &ScanTaskSpec,
    params: &[Value],
) -> Result<(Vec<ColType>, Vec<EvaluatedZonePred>)> {
    let schema = backend
        .table_by_id(leaf.table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?}", leaf.table_id)))?;
    let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();
    let mut eval_zps = Vec::with_capacity(leaf.zone_predicates.len());
    for zp in &leaf.zone_predicates {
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

fn build_arenas<B: QueryBackend>(
    backend: &B,
    specs: &[BuildTableSpec],
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Arc<FlatJoinBuildArena>>> {
    let mut arenas = Vec::with_capacity(specs.len());
    for spec in specs {
        let build_table = match &spec.plan {
            PhysicalPlan::ParallelTableScan {
                table_id,
                bucket_prune,
                zone_predicates,
                filter,
                projection,
                needed_cols,
                output_cols,
            } if bucket_prune.is_none()
                && projection.iter().enumerate().all(
                    |(i, e)| matches!(e, BoundExpr::Col { idx, .. } if *idx as usize == i),
                ) =>
            {
                let scan_spec = ScanTaskSpec {
                    table_id: *table_id,
                    zone_predicates: zone_predicates.clone(),
                    filter: filter.clone(),
                    needed_cols: needed_cols.clone(),
                    output_cols: output_cols.clone(),
                };
                let (col_types, eval_zps) = eval_zone_preds(backend, &scan_spec, params)?;
                let mut cursor = backend.open_scan_projected(
                    *table_id,
                    None,
                    &eval_zps,
                    needed_cols.as_deref(),
                )?;
                let out_types: Vec<ColType> = output_cols.iter().map(|c| c.col_type).collect();
                let mut table = FlatTableBuffer::with_schema(&out_types, 128);
                let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
                let active_mask = needed_cols.as_deref().map(|cols| {
                    let mut mask = vec![false; col_types.len()];
                    for &c in cols {
                        if let Some(s) = mask.get_mut(c as usize) {
                            *s = true;
                        }
                    }
                    mask
                });
                while let Some(mut batch) = cursor.next_batch()? {
                    if let Some(pred) = filter {
                        apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
                    }
                    if !batch.is_empty() {
                        table.append_from_vector_batch(&batch, active_mask.as_deref());
                    }
                    ctx.batches_yielded += 1;
                    backend.cooperative_yield();
                }
                table
            }
            other => {
                let rows = exec_read_plan(backend, other, params, ctx)?;
                let declared: Vec<ColType> =
                    other.output_cols().iter().map(|c| c.col_type).collect();
                FlatTableBuffer::from_rows_resolved(&declared, &rows)
            }
        };

        if let Some(kc) = spec.key_col {
            let ci = kc as usize;
            if build_table
                .cols
                .get(ci)
                .is_some_and(|c| c.as_i64_slice().is_some() || c.as_i32_slice().is_some())
            {
                arenas.push(Arc::new(FlatJoinBuildArena::build_i64_from_table(
                    build_table,
                    ci,
                    spec.track_matched,
                    DEFAULT_MAX_JOIN_BUILD_BYTES,
                )?));
                continue;
            }
        }

        let row_count = build_table.row_count;
        let mut data = Vec::with_capacity(row_count.saturating_mul(16));
        let mut offsets = Vec::with_capacity(row_count + 1);
        offsets.push(0);
        let mut is_null = Vec::with_capacity(row_count);
        let mut row_scratch = Vec::with_capacity(build_table.cols.len());
        let mut kvals = Vec::with_capacity(spec.keys.len());
        for r in 0..row_count {
            build_table.get_row(r, &mut row_scratch);
            kvals.clear();
            let mut any_null = false;
            for ke in &spec.keys {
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
        arenas.push(Arc::new(FlatJoinBuildArena::build_bytes_opt(
            build_table,
            data,
            offsets,
            &is_null,
            spec.track_matched,
            DEFAULT_MAX_JOIN_BUILD_BYTES,
        )?));
    }
    Ok(arenas)
}

fn probe_chunk_op(
    args: &ProbeExecArgs<'_>,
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
    if args.is_i64_probe_col
        && let (Some(kc), FlatJoinKeys::SingleI64 { keys: build_keys }) =
            (args.probe_key_col, &args.arena.keys)
    {
        let col = &probe_buf.cols[kc as usize];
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
                        if args.mode == PROBE_OP_PRESERVE_PROBE || args.mode == PROBE_OP_NOT_EXISTS
                        {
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
                        if args.mode == PROBE_OP_PRESERVE_PROBE || args.mode == PROBE_OP_NOT_EXISTS
                        {
                            scratch.null_orig.push(r as u32);
                        }
                    } else {
                        scratch.pkeys.push(v as i64);
                        scratch.porig.push(r as u32);
                    }
                }
            }
        } else {
            return probe_chunk_bytes(args, probe_buf, out_buf, params, scratch);
        }

        scratch.phashes.resize(scratch.pkeys.len(), 0);
        hash_join_keys_i64_asm(&scratch.pkeys, &mut scratch.phashes);
        let bview = FlatHashBuildI64 {
            slots: &args.arena.slots,
            next: &args.arena.next,
            hashes: &args.arena.hashes,
            keys: build_keys,
        };
        let pview = FlatHashProbeI64 {
            hashes: &scratch.phashes,
            keys: &scratch.pkeys,
        };
        let track_matched = !args.arena.matched_bits.is_empty();
        let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
        let mut null_cursor = 0usize;
        let remapped = has_nulls || !scratch.null_orig.is_empty();

        while state[0] < scratch.pkeys.len() {
            let written = probe_flat_hash_i64_l2_asm(
                &bview,
                &pview,
                &mut scratch.out_probe[..batch_cap],
                &mut scratch.out_build[..batch_cap],
                &mut state,
                args.mode,
            );
            if written == 0 {
                break;
            }
            if track_matched {
                for k in 0..written {
                    args.arena.mark_matched(scratch.out_build[k]);
                }
            }
            if !remapped {
                out_buf.gather_pairs_into(
                    probe_buf,
                    &args.arena.build_table,
                    &scratch.out_probe[..written],
                    &scratch.out_build[..written],
                    args.output_swapped,
                    args.semi_only,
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
                    &args.arena.build_table,
                    &scratch.emit_probe,
                    &scratch.emit_build,
                    args.output_swapped,
                    args.semi_only,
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
                &args.arena.build_table,
                &scratch.emit_probe,
                &scratch.emit_build,
                args.output_swapped,
                args.semi_only,
            );
        }
        return Ok(());
    }

    probe_chunk_bytes(args, probe_buf, out_buf, params, scratch)
}

fn probe_chunk_bytes(
    args: &ProbeExecArgs<'_>,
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
        for ke in args.probe_keys {
            let v = eval_expr(ke, &scratch.row_tmp, params)?;
            if v.is_null() {
                any_null = true;
                break;
            }
            scratch.kvals.push(normalize_join_key(v));
        }
        if any_null {
            if args.mode == PROBE_OP_PRESERVE_PROBE || args.mode == PROBE_OP_NOT_EXISTS {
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
    let track_matched = !args.arena.matched_bits.is_empty();
    let mut state = [0usize, EMPTY_SLOT as usize, 0usize];
    let mut null_cursor = 0usize;
    while state[0] < scratch.phashes.len() {
        let written = args.arena.probe_bytes_l2(
            &pview,
            &mut scratch.out_probe,
            &mut scratch.out_build,
            &mut state,
            args.mode,
        );
        if written == 0 {
            break;
        }
        if track_matched {
            for k in 0..written {
                args.arena.mark_matched(scratch.out_build[k]);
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
            &args.arena.build_table,
            &scratch.emit_probe,
            &scratch.emit_build,
            args.output_swapped,
            args.semi_only,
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
            &args.arena.build_table,
            &scratch.emit_probe,
            &scratch.emit_build,
            args.output_swapped,
            args.semi_only,
        );
    }
    Ok(())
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

fn extract_row_projected(
    chunk: &FlatTableBuffer,
    r: usize,
    proj_cols: Option<&[u16]>,
    row_tmp: &mut Vec<Value>,
) -> Vec<Value> {
    if let Some(cols) = proj_cols {
        let mut rv = Vec::with_capacity(cols.len());
        for &c in cols {
            rv.push(chunk.cols[c as usize].get_value(r));
        }
        rv
    } else {
        chunk.get_row(r, row_tmp);
        row_tmp.clone()
    }
}

fn run_worker_tape<C: BatchCursor, P: TapeProbe>(
    mut cursor: C,
    leaf: &ScanTaskSpec,
    col_types: &[ColType],
    arenas: &[Arc<FlatJoinBuildArena>],
    ops: &[WorkerBatchOp],
    params: &[Value],
    probe: &mut P,
) -> Result<(WorkerPartialResult, u64)> {
    let leaf_out_types: Vec<ColType> = leaf.output_cols.iter().map(|c| c.col_type).collect();
    let batch_rows =
        l2_join_batch_rows(estimate_row_width_bytes(&leaf_out_types)).max(VECTOR_BATCH_SIZE);

    let mut stage_bufs: Vec<FlatTableBuffer> = Vec::with_capacity(ops.len() + 1);
    stage_bufs.push(FlatTableBuffer::with_schema(&leaf_out_types, batch_rows));
    let mut prev_types = leaf_out_types;
    for op in ops {
        match op {
            WorkerBatchOp::ProbeTable { out_types, .. } => {
                stage_bufs.push(FlatTableBuffer::with_schema(out_types, batch_rows));
                prev_types = out_types.clone();
            }
            WorkerBatchOp::FilterChunk { .. } => {
                stage_bufs.push(FlatTableBuffer::with_schema(&prev_types, batch_rows));
            }
            _ => {}
        }
    }

    let mut partial = match ops.last() {
        Some(WorkerBatchOp::LocalGroupAgg(spec)) => {
            WorkerPartialResult::GroupAgg(FlatGroupAgg::new(spec.clone(), 64))
        }
        Some(WorkerBatchOp::LocalTopK { cap, .. }) => {
            WorkerPartialResult::TopK(Vec::with_capacity(*cap))
        }
        Some(WorkerBatchOp::TakeFirst { max_rows, .. }) => {
            WorkerPartialResult::Rows(Vec::with_capacity((*max_rows).min(4096)))
        }
        Some(WorkerBatchOp::EmitRows { .. }) => WorkerPartialResult::Rows(Vec::new()),
        _ => {
            return Err(ZenonError::InvalidArg(
                "batch pipeline missing terminal worker op".into(),
            ));
        }
    };

    let mut scratch = ProbeScratch::new(batch_rows);
    let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
    let active_mask = leaf.needed_cols.as_deref().map(|cols| {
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
        if let Some(pred) = &leaf.filter {
            apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
        }
        if batch.is_empty() {
            continue;
        }
        stage_bufs[0].clear();
        stage_bufs[0].append_from_vector_batch(&batch, active_mask.as_deref());
        probe.on_scan_batch(stage_bufs[0].row_count);
        yielded += 1;

        let mut cur_buf_idx = 0usize;
        let mut empty_chunk = false;
        let mut stop_early = false;

        for (op_idx, op) in ops.iter().enumerate() {
            let op_t0 = probe.on_op_start(op_idx);
            match op {
                WorkerBatchOp::ProbeTable {
                    arena_idx,
                    mode,
                    probe_key_col,
                    probe_keys,
                    output_swapped,
                    semi_only,
                    is_i64_probe_col,
                    ..
                } => {
                    let next_idx = cur_buf_idx + 1;
                    let (left, right) = stage_bufs.split_at_mut(next_idx);
                    let src = &left[cur_buf_idx];
                    let rows_in = src.row_count;
                    let dst = &mut right[0];
                    let args = ProbeExecArgs {
                        arena: &arenas[*arena_idx as usize],
                        mode: *mode,
                        probe_key_col: *probe_key_col,
                        probe_keys,
                        output_swapped: *output_swapped,
                        semi_only: *semi_only,
                        is_i64_probe_col: *is_i64_probe_col,
                    };
                    probe_chunk_op(&args, src, dst, params, &mut scratch)?;
                    let rows_out = dst.row_count;
                    probe.on_op_end(op_idx, "ProbeTable", rows_in, rows_out, op_t0);
                    cur_buf_idx = next_idx;
                    if stage_bufs[cur_buf_idx].row_count == 0 {
                        empty_chunk = true;
                        break;
                    }
                }
                WorkerBatchOp::FilterChunk { predicate } => {
                    let next_idx = cur_buf_idx + 1;
                    let (left, right) = stage_bufs.split_at_mut(next_idx);
                    let src = &left[cur_buf_idx];
                    let rows_in = src.row_count;
                    let dst = &mut right[0];
                    dst.clear();
                    scratch.kept_rows.clear();
                    for r in 0..src.row_count {
                        src.get_row(r, &mut scratch.row_tmp);
                        if eval_pred(predicate, &scratch.row_tmp, params)? {
                            scratch.kept_rows.push(r as u32);
                        }
                    }
                    if !scratch.kept_rows.is_empty() {
                        dst.gather_pairs_into(
                            src,
                            src,
                            &scratch.kept_rows,
                            &scratch.kept_rows,
                            false,
                            true,
                        );
                    }
                    let rows_out = dst.row_count;
                    probe.on_op_end(op_idx, "FilterChunk", rows_in, rows_out, op_t0);
                    cur_buf_idx = next_idx;
                    if stage_bufs[cur_buf_idx].row_count == 0 {
                        empty_chunk = true;
                        break;
                    }
                }
                WorkerBatchOp::LocalGroupAgg(_) => {
                    let rows_in = stage_bufs[cur_buf_idx].row_count;
                    if let WorkerPartialResult::GroupAgg(ref mut agg) = partial
                        && !agg.push_chunk(&stage_bufs[cur_buf_idx])
                    {
                        return Err(ZenonError::InvalidArg(
                            "unexpected non-integer group column in flat agg".into(),
                        ));
                    }
                    probe.on_op_end(op_idx, "LocalGroupAgg", rows_in, 0, op_t0);
                }
                WorkerBatchOp::LocalTopK {
                    key_col,
                    desc,
                    nulls_first,
                    cap,
                    proj_cols,
                } => {
                    let rows_in = stage_bufs[cur_buf_idx].row_count;
                    if let WorkerPartialResult::TopK(ref mut heap) = partial {
                        let chunk = &stage_bufs[cur_buf_idx];
                        let kcol = &chunk.cols[*key_col as usize];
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
                            if heap.len() == *cap {
                                let probe_entry = TopKEntry {
                                    key_is_null,
                                    key_i64,
                                    row: Vec::new(),
                                };
                                if cmp_topk(&probe_entry, &heap[*cap - 1], *desc, *nulls_first)
                                    != Ordering::Less
                                {
                                    continue;
                                }
                            }
                            let row = extract_row_projected(
                                chunk,
                                r,
                                proj_cols.as_deref(),
                                &mut scratch.row_tmp,
                            );
                            push_topk(
                                heap,
                                *cap,
                                TopKEntry {
                                    key_is_null,
                                    key_i64,
                                    row,
                                },
                                *desc,
                                *nulls_first,
                            );
                        }
                        probe.on_op_end(op_idx, "LocalTopK", rows_in, heap.len(), op_t0);
                    }
                }
                WorkerBatchOp::TakeFirst {
                    max_rows,
                    proj_cols,
                } => {
                    let rows_in = stage_bufs[cur_buf_idx].row_count;
                    let mut pushed = 0usize;
                    if let WorkerPartialResult::Rows(ref mut rows) = partial {
                        let chunk = &stage_bufs[cur_buf_idx];
                        for r in 0..chunk.row_count {
                            if rows.len() >= *max_rows {
                                stop_early = true;
                                break;
                            }
                            rows.push(extract_row_projected(
                                chunk,
                                r,
                                proj_cols.as_deref(),
                                &mut scratch.row_tmp,
                            ));
                            pushed += 1;
                        }
                        if rows.len() >= *max_rows {
                            stop_early = true;
                        }
                    }
                    probe.on_op_end(op_idx, "TakeFirst", rows_in, pushed, op_t0);
                }
                WorkerBatchOp::EmitRows { proj_cols } => {
                    let rows_in = stage_bufs[cur_buf_idx].row_count;
                    if let WorkerPartialResult::Rows(ref mut rows) = partial {
                        let chunk = &stage_bufs[cur_buf_idx];
                        rows.reserve(chunk.row_count);
                        for r in 0..chunk.row_count {
                            rows.push(extract_row_projected(
                                chunk,
                                r,
                                proj_cols.as_deref(),
                                &mut scratch.row_tmp,
                            ));
                        }
                    }
                    probe.on_op_end(op_idx, "EmitRows", rows_in, rows_in, op_t0);
                }
            }
        }

        if empty_chunk {
            continue;
        }
        if stop_early {
            break;
        }
    }

    Ok((partial, yielded))
}

fn finalize_pipeline_result(
    partials: Vec<WorkerPartialResult>,
    arenas: &[Arc<FlatJoinBuildArena>],
    finalize: &FinalizeOp,
    params: &[Value],
) -> Result<Vec<Vec<Value>>> {
    match finalize {
        FinalizeOp::MergeGroupAgg {
            agg,
            unmatched_arena,
            having,
            post_proj,
        } => {
            let mut merged = FlatGroupAgg::new(agg.clone(), 64);
            for p in partials {
                if let WorkerPartialResult::GroupAgg(local) = p {
                    merged.merge(&local);
                }
            }
            if let Some((arena_idx, right_offset)) = *unmatched_arena {
                let arena = &arenas[arena_idx as usize];
                let unmatched = arena.unmatched_build_indices();
                let right_cols = arena.build_table.cols.len();
                for bi in unmatched {
                    if !merged.push_single_row_cols(
                        &arena.build_table,
                        bi as usize,
                        right_offset,
                        right_cols,
                    ) {
                        return Err(ZenonError::InvalidArg(
                            "failed folding unmatched build row into flat agg".into(),
                        ));
                    }
                }
            }
            merged.finalize_rows(having.as_ref(), post_proj, params)
        }
        FinalizeOp::MergeTopK {
            desc,
            nulls_first,
            offset,
            limit,
        } => {
            let cap = limit.saturating_add(*offset);
            let mut merged = Vec::with_capacity(cap);
            for p in partials {
                if let WorkerPartialResult::TopK(local) = p {
                    for entry in local {
                        push_topk(&mut merged, cap, entry, *desc, *nulls_first);
                    }
                }
            }
            merged.sort_by(|a, b| cmp_topk(a, b, *desc, *nulls_first));
            Ok(merged
                .into_iter()
                .skip(*offset)
                .take(*limit)
                .map(|e| e.row)
                .collect())
        }
        FinalizeOp::CollectRows { offset, limit } => {
            let mut all = Vec::new();
            for p in partials {
                if let WorkerPartialResult::Rows(mut rows) = p {
                    if all.is_empty() {
                        all = rows;
                    } else {
                        all.append(&mut rows);
                    }
                }
            }
            if *offset == 0 {
                if let Some(lim) = *limit
                    && all.len() > lim
                {
                    all.truncate(lim);
                }
                Ok(all)
            } else {
                let iter = all.into_iter().skip(*offset);
                Ok(match *limit {
                    Some(lim) => iter.take(lim).collect(),
                    None => iter.collect(),
                })
            }
        }
    }
}

pub(in crate::exec) fn execute_batch_pipeline<B: QueryBackend>(
    backend: &B,
    pipeline: &BatchPipelinePlan,
    params: &[Value],
) -> Result<ExecResult> {
    if matches!(
        pipeline.finalize,
        FinalizeOp::CollectRows { limit: Some(0), .. } | FinalizeOp::MergeTopK { limit: 0, .. }
    ) {
        return Ok(ExecResult {
            columns: pipeline.output_cols.clone(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: "SELECT 0".into(),
            batches_yielded: 0,
        });
    }

    let mut ctx = ExecCtx {
        ctes: Vec::new(),
        batches_yielded: 0,
        limits: backend.exec_limits(),
        jit_filter: None,
    };
    let arenas = build_arenas(backend, &pipeline.build_tables, params, &mut ctx)?;
    let (col_types, eval_zps) = eval_zone_preds(backend, &pipeline.leaf, params)?;

    let workers = batch_worker_count();
    let parallel_cursors = if let Some(min_rows) = pipeline.parallel_min_rows
        && backend.supports_partitioned_scan()
        && workers > 1
        && backend.estimated_rows(pipeline.leaf.table_id).unwrap_or(0) >= min_rows
    {
        backend.open_partition_scans(
            pipeline.leaf.table_id,
            None,
            &eval_zps,
            pipeline.leaf.needed_cols.as_deref(),
            workers,
        )?
    } else {
        None
    };

    let mut partials = Vec::new();
    if let Some(mut cursors) = parallel_cursors
        && cursors.len() > 1
    {
        let first_cur = cursors.remove(0);
        let leaf_ref = &pipeline.leaf;
        let col_types_ref = &col_types;
        let arenas_ref = &arenas;
        let ops_ref = &pipeline.worker_ops;

        let results = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(cursors.len());
            for (offset, cur) in cursors.into_iter().enumerate() {
                let target = CoreId(((offset + 1) % workers) as u16);
                handles.push(scope.spawn(move || {
                    let _ = pin_thread_to_core(target);
                    let mut noop = NoopProbe;
                    run_worker_tape(
                        cur,
                        leaf_ref,
                        col_types_ref,
                        arenas_ref,
                        ops_ref,
                        params,
                        &mut noop,
                    )
                }));
            }
            let mut noop0 = NoopProbe;
            let first = run_worker_tape(
                first_cur,
                leaf_ref,
                col_types_ref,
                arenas_ref,
                ops_ref,
                params,
                &mut noop0,
            );
            let mut out = Vec::with_capacity(handles.len() + 1);
            out.push(first);
            for h in handles {
                out.push(h.join().expect("batch pipeline worker panicked"));
            }
            out
        });

        for res in results {
            let (partial, y) = res?;
            ctx.batches_yielded += y;
            partials.push(partial);
        }
    } else {
        let cur = backend.open_scan_projected(
            pipeline.leaf.table_id,
            None,
            &eval_zps,
            pipeline.leaf.needed_cols.as_deref(),
        )?;
        let mut noop = NoopProbe;
        let (partial, y) = run_worker_tape(
            cur,
            &pipeline.leaf,
            &col_types,
            &arenas,
            &pipeline.worker_ops,
            params,
            &mut noop,
        )?;
        ctx.batches_yielded += y;
        partials.push(partial);
    }

    let rows = finalize_pipeline_result(partials, &arenas, &pipeline.finalize, params)?;
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: pipeline.output_cols.clone(),
        rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: ctx.batches_yielded,
    })
}

pub(in crate::exec) fn execute_batch_pipeline_analyzed<B: QueryBackend>(
    backend: &B,
    pipeline: &BatchPipelinePlan,
    params: &[Value],
    mode: AnalyzeMode,
) -> Result<(ExecResult, QueryAnalyzeReport)> {
    let t_total = CoreClock::now_ns();
    if matches!(
        pipeline.finalize,
        FinalizeOp::CollectRows { limit: Some(0), .. } | FinalizeOp::MergeTopK { limit: 0, .. }
    ) {
        let res = ExecResult {
            columns: pipeline.output_cols.clone(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: "SELECT 0".into(),
            batches_yielded: 0,
        };
        let report = QueryAnalyzeReport {
            mode,
            total_us: CoreClock::now_ns().saturating_sub(t_total) / 1000,
            build_arena_us: 0,
            worker_exec_us: 0,
            finalize_us: 0,
            dop: 0,
            arena_bytes: 0,
            rows_returned: 0,
            batches_yielded: 0,
            workers: Vec::new(),
            coordinator_pmu: None,
        };
        return Ok((res, report));
    }

    let coord_pmu = if mode == AnalyzeMode::Perf {
        Some(PmuSession::start(true))
    } else {
        None
    };

    let mut ctx = ExecCtx {
        ctes: Vec::new(),
        batches_yielded: 0,
        limits: backend.exec_limits(),
        jit_filter: None,
    };
    let t_build = CoreClock::now_ns();
    let arenas = build_arenas(backend, &pipeline.build_tables, params, &mut ctx)?;
    let build_arena_us = CoreClock::now_ns().saturating_sub(t_build) / 1000;
    let arena_bytes: usize = arenas.iter().map(|a| a.estimated_bytes()).sum();
    let (col_types, eval_zps) = eval_zone_preds(backend, &pipeline.leaf, params)?;

    let workers = batch_worker_count();
    let parallel_cursors = if let Some(min_rows) = pipeline.parallel_min_rows
        && backend.supports_partitioned_scan()
        && workers > 1
        && backend.estimated_rows(pipeline.leaf.table_id).unwrap_or(0) >= min_rows
    {
        backend.open_partition_scans(
            pipeline.leaf.table_id,
            None,
            &eval_zps,
            pipeline.leaf.needed_cols.as_deref(),
            workers,
        )?
    } else {
        None
    };

    let t_workers = CoreClock::now_ns();
    let mut partials = Vec::new();
    let mut worker_stats: Vec<WorkerAnalyzeStats> = Vec::new();
    let dop;

    if let Some(mut cursors) = parallel_cursors
        && cursors.len() > 1
    {
        dop = cursors.len();
        let first_cur = cursors.remove(0);
        let leaf_ref = &pipeline.leaf;
        let col_types_ref = &col_types;
        let arenas_ref = &arenas;
        let ops_ref = &pipeline.worker_ops;

        let results = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(cursors.len());
            for (offset, cur) in cursors.into_iter().enumerate() {
                let wid = (offset + 1) as u16;
                let target = CoreId(((offset + 1) % workers) as u16);
                handles.push(scope.spawn(move || {
                    let _ = pin_thread_to_core(target);
                    let mut probe = ActiveTapeProbe::start(wid, ops_ref.len(), mode);
                    let res = run_worker_tape(
                        cur,
                        leaf_ref,
                        col_types_ref,
                        arenas_ref,
                        ops_ref,
                        params,
                        &mut probe,
                    );
                    res.map(|(p, y)| (p, y, probe.finish()))
                }));
            }
            let mut probe0 = ActiveTapeProbe::start(0, ops_ref.len(), mode);
            let first = run_worker_tape(
                first_cur,
                leaf_ref,
                col_types_ref,
                arenas_ref,
                ops_ref,
                params,
                &mut probe0,
            )
            .map(|(p, y)| (p, y, probe0.finish()));
            let mut out = Vec::with_capacity(handles.len() + 1);
            out.push(first);
            for h in handles {
                out.push(h.join().expect("batch pipeline worker panicked"));
            }
            out
        });

        for res in results {
            let (partial, y, ws) = res?;
            ctx.batches_yielded += y;
            partials.push(partial);
            worker_stats.push(ws);
        }
    } else {
        dop = 1;
        let cur = backend.open_scan_projected(
            pipeline.leaf.table_id,
            None,
            &eval_zps,
            pipeline.leaf.needed_cols.as_deref(),
        )?;
        let mut probe = ActiveTapeProbe::start(0, pipeline.worker_ops.len(), mode);
        let (partial, y) = run_worker_tape(
            cur,
            &pipeline.leaf,
            &col_types,
            &arenas,
            &pipeline.worker_ops,
            params,
            &mut probe,
        )?;
        ctx.batches_yielded += y;
        partials.push(partial);
        worker_stats.push(probe.finish());
    }
    let worker_exec_us = CoreClock::now_ns().saturating_sub(t_workers) / 1000;

    let t_fin = CoreClock::now_ns();
    let rows = finalize_pipeline_result(partials, &arenas, &pipeline.finalize, params)?;
    let finalize_us = CoreClock::now_ns().saturating_sub(t_fin) / 1000;
    let total_us = CoreClock::now_ns().saturating_sub(t_total) / 1000;
    let coordinator_pmu = coord_pmu.map(PmuSession::finish);

    let count = rows.len() as u64;
    let report = QueryAnalyzeReport {
        mode,
        total_us,
        build_arena_us,
        worker_exec_us,
        finalize_us,
        dop,
        arena_bytes,
        rows_returned: rows.len(),
        batches_yielded: ctx.batches_yielded,
        workers: worker_stats,
        coordinator_pmu,
    };
    let res = ExecResult {
        columns: pipeline.output_cols.clone(),
        rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: ctx.batches_yielded,
    };
    Ok((res, report))
}
