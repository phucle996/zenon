use std::sync::atomic::Ordering;

use hashbrown::HashMap;
use zenon_core::{ColType, CoreClock, NamespaceId, Value, ZenonError};
use zenon_observability::{LogLevel, LogProducer, ObservabilityRuntime};
use zenon_planner::{
    OutputCol, PhysicalPlan, PlanCache, SqlFirstKeyword, TxControlPlan, classify_first_keyword,
    plan_sql_cached_arc,
};
use zenon_worker::{ExecResult, execute_compiled_plan};

use crate::boxes::looks_like_box_ddl;
use crate::locks::{sql_mentions_lock_builtin, sql_sets_lock_timeout};
use crate::pax::agg::try_exec_pax_hash_aggregate;
use crate::pax::scan::try_select_rollup_snapshot;
use crate::session::{
    default_session_var, exec_limits_from_session, strip_trailing_semis, try_lenient_set_map,
    try_probe_query_common,
};
use crate::state::snapshot::backend::SnapshotBackend;
use crate::state::snapshot::{NsSnapshotView, ReadSnapshot};
use crate::{LocalTryResult, ReadGate, WorkerReadMetrics};

pub struct LocalReadCtx<'a> {
    pub worker_id: usize,
    pub snap: &'a ReadSnapshot,
    pub ns_id: NamespaceId,
    pub plan_cache: &'a mut PlanCache,
    pub session_vars: &'a mut HashMap<String, String>,
    pub metrics: &'a WorkerReadMetrics,
    pub observability: &'a ObservabilityRuntime,
    pub log_tx: &'a LogProducer,
    pub gate: ReadGate,
}

pub fn try_execute_local(
    ctx: &mut LocalReadCtx<'_>,
    sql: &str,
    params: &[Value],
) -> LocalTryResult {
    let LocalReadCtx {
        worker_id,
        snap,
        ns_id,
        plan_cache,
        session_vars,
        metrics,
        observability,
        log_tx,
        gate,
    } = ctx;
    let worker_id = *worker_id;
    let snap = *snap;
    let ns_id = *ns_id;
    let metrics = *metrics;
    let observability = *observability;
    let log_tx = *log_tx;
    let gate = *gate;
    let trimmed = strip_trailing_semis(sql);
    if trimmed.is_empty() {
        return LocalTryResult::Handled(Ok(ExecResult {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: String::new(),
            batches_yielded: 0,
        }));
    }

    let first_kw = classify_first_keyword(trimmed);
    match first_kw {
        SqlFirstKeyword::Insert
        | SqlFirstKeyword::Update
        | SqlFirstKeyword::Delete
        | SqlFirstKeyword::Begin
        | SqlFirstKeyword::Commit
        | SqlFirstKeyword::Rollback
        | SqlFirstKeyword::Savepoint
        | SqlFirstKeyword::Release
        | SqlFirstKeyword::Create
        | SqlFirstKeyword::Alter
        | SqlFirstKeyword::Drop
        | SqlFirstKeyword::Copy => return LocalTryResult::NeedsWriter,
        SqlFirstKeyword::ControlOther => {
            if let Some(probe_res) = try_probe_query_common(trimmed, None, snap.last_tx_id) {
                metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
                return LocalTryResult::Handled(Ok(probe_res));
            }
            return LocalTryResult::NeedsWriter;
        }
        SqlFirstKeyword::Other => {
            if let Some(probe_res) = try_probe_query_common(trimmed, None, snap.last_tx_id) {
                metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
                return LocalTryResult::Handled(Ok(probe_res));
            }
        }
        SqlFirstKeyword::Select => {
            if let Some(probe_res) = try_probe_query_common(trimmed, None, snap.last_tx_id) {
                metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
                return LocalTryResult::Handled(Ok(probe_res));
            }
            if (trimmed.as_bytes().contains(&b'(') || trimmed.len() >= 11)
                && sql_mentions_lock_builtin(trimmed)
            {
                return LocalTryResult::NeedsWriter;
            }
        }
        SqlFirstKeyword::Set if sql_sets_lock_timeout(trimmed) => {
            return LocalTryResult::NeedsWriter;
        }
        SqlFirstKeyword::Show if looks_like_box_ddl(trimmed) => {
            return LocalTryResult::NeedsWriter;
        }
        _ => {}
    }

    if !ns_id.is_system() && !snap.active_namespaces.contains(&ns_id.0) {
        return LocalTryResult::NeedsWriter;
    }

    if first_kw == SqlFirstKeyword::Select
        && !snap.rollups.is_empty()
        && let Some(rollup_res) = try_select_rollup_snapshot(snap, ns_id, trimmed)
    {
        if let Some(early) = check_read_gate(gate) {
            return early;
        }
        metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
        return LocalTryResult::Handled(Ok(rollup_res));
    }

    let view = NsSnapshotView { ns_id, snap };
    let compiled = match plan_sql_cached_arc(&view, plan_cache, trimmed) {
        Ok(c) => {
            sync_plan_cache_metrics(plan_cache, metrics);
            c
        }
        Err(e) => {
            sync_plan_cache_metrics(plan_cache, metrics);
            if let Some(set_res) = try_lenient_set_map(session_vars, trimmed) {
                metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
                return LocalTryResult::Handled(Ok(set_res));
            }
            if let ReadGate::Cluster { is_leader, .. } = gate
                && !is_leader
                && looks_like_write_sql(trimmed)
            {
                return LocalTryResult::NeedsWriter;
            }
            return LocalTryResult::Handled(Err(e));
        }
    };

    match &compiled.plan {
        PhysicalPlan::TxControl(TxControlPlan::Set { key, value }) => {
            metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
            session_vars.insert(key.to_ascii_lowercase(), value.clone());
            return LocalTryResult::Handled(Ok(ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: "SET".into(),
                batches_yielded: 0,
            }));
        }
        PhysicalPlan::TxControl(TxControlPlan::Show { key }) => {
            metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
            let lower = key.to_ascii_lowercase();
            let val = session_vars
                .get(&lower)
                .cloned()
                .or_else(|| default_session_var(&lower).map(str::to_owned))
                .unwrap_or_else(|| "off".into());
            return LocalTryResult::Handled(Ok(ExecResult {
                columns: vec![OutputCol {
                    name: lower,
                    col_type: ColType::Text,
                }],
                rows: vec![vec![Value::Text(val)]],
                rows_affected: 1,
                command_tag: "SHOW".into(),
                batches_yielded: 0,
            }));
        }
        _ => {}
    }

    if !is_read_only_plan(&compiled.plan) {
        return LocalTryResult::NeedsWriter;
    }

    if let Some(early) = check_read_gate(gate) {
        return early;
    }

    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
    let shard = observability.metrics.shard(worker_id);
    shard.queries_total.fetch_add(1, Ordering::Relaxed);
    match &compiled.plan {
        PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::PkMultiLookup { .. }
        | PhysicalPlan::IndexLookup { .. } => {
            shard.queries_point.fetch_add(1, Ordering::Relaxed);
        }
        PhysicalPlan::Explain {
            analyze: true,
            perf: true,
            ..
        } => {
            shard.queries_explain_perf.fetch_add(1, Ordering::Relaxed);
        }
        PhysicalPlan::Explain {
            analyze: true,
            perf: false,
            ..
        } => {
            shard
                .queries_explain_analyze
                .fetch_add(1, Ordering::Relaxed);
        }
        _ if compiled.batch_pipeline.is_some() => {
            shard.queries_batch_pipeline.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            shard.queries_scan.fetch_add(1, Ordering::Relaxed);
        }
    }

    let t0_ns = CoreClock::now_ns();
    if let Some(fast_res) = try_exec_pax_hash_aggregate(snap, &compiled.plan, params, metrics) {
        let elapsed_us = CoreClock::now_ns().saturating_sub(t0_ns) / 1000;
        shard.record_latency_us(elapsed_us);
        if let Ok(ref r) = fast_res {
            shard
                .rows_returned
                .fetch_add(r.rows.len() as u64, Ordering::Relaxed);
            if observability.slowlog.maybe_record(
                elapsed_us,
                r.rows.len() as u64,
                ns_id.0,
                &compiled.fingerprint,
            ) {
                shard.slow_queries.fetch_add(1, Ordering::Relaxed);
                let _ = log_tx.emit(LogLevel::Warn, ns_id.0, 1, compiled.fingerprint.as_bytes());
            }
        }
        return LocalTryResult::Handled(fast_res);
    }

    let mut backend = SnapshotBackend {
        ns_id,
        snap,
        metrics,
        exec_limits: exec_limits_from_session(session_vars),
    };
    let res = execute_compiled_plan(&mut backend, &compiled, params);
    let elapsed_us = CoreClock::now_ns().saturating_sub(t0_ns) / 1000;
    shard.record_latency_us(elapsed_us);
    if let Ok(ref r) = res {
        shard
            .rows_returned
            .fetch_add(r.rows.len() as u64, Ordering::Relaxed);
        shard
            .batches_yielded
            .fetch_add(r.batches_yielded, Ordering::Relaxed);
        if observability.slowlog.maybe_record(
            elapsed_us,
            r.rows.len() as u64,
            ns_id.0,
            &compiled.fingerprint,
        ) {
            shard.slow_queries.fetch_add(1, Ordering::Relaxed);
            let _ = log_tx.emit(LogLevel::Warn, ns_id.0, 1, compiled.fingerprint.as_bytes());
        }
    }
    LocalTryResult::Handled(res)
}

#[inline]
pub(super) fn check_read_gate(gate: ReadGate) -> Option<LocalTryResult> {
    let ReadGate::Cluster {
        is_leader,
        lease_valid,
        within_staleness,
    } = gate
    else {
        return None;
    };
    if is_leader {
        if !lease_valid {
            return Some(LocalTryResult::NeedsWriter);
        }
    } else if !within_staleness {
        return Some(LocalTryResult::Handled(Err(ZenonError::Timeout(
            "replica exceeds max_staleness_ms".into(),
        ))));
    }
    None
}

pub(super) fn looks_like_write_sql(sql: &str) -> bool {
    match classify_first_keyword(sql) {
        SqlFirstKeyword::Insert
        | SqlFirstKeyword::Update
        | SqlFirstKeyword::Delete
        | SqlFirstKeyword::Create
        | SqlFirstKeyword::Drop
        | SqlFirstKeyword::Alter
        | SqlFirstKeyword::ControlOther => true,
        SqlFirstKeyword::With => {
            let lower = sql.to_ascii_lowercase();
            lower.contains("insert ") || lower.contains("update ") || lower.contains("delete ")
        }
        _ => false,
    }
}

#[inline]
fn sync_plan_cache_metrics(plan_cache: &PlanCache, metrics: &WorkerReadMetrics) {
    let micro = plan_cache.micro_cache_stats();
    metrics
        .plan_cache_hits
        .store(plan_cache.hits(), Ordering::Relaxed);
    metrics
        .plan_cache_misses
        .store(plan_cache.misses(), Ordering::Relaxed);
    metrics
        .plan_cache_entries
        .store(plan_cache.len(), Ordering::Relaxed);
    metrics
        .micro_plan_cache_hits
        .store(micro.hits, Ordering::Relaxed);
    metrics
        .micro_plan_cache_misses
        .store(micro.misses, Ordering::Relaxed);
    metrics
        .micro_plan_cache_entries
        .store(micro.entries, Ordering::Relaxed);
}

pub(super) fn is_read_only_plan(plan: &PhysicalPlan) -> bool {
    match plan {
        PhysicalPlan::Values { .. }
        | PhysicalPlan::PreAggregateShortcut { .. }
        | PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::PkMultiLookup { .. }
        | PhysicalPlan::IndexLookup { .. }
        | PhysicalPlan::ParallelTableScan { .. }
        | PhysicalPlan::CteScan { .. } => true,
        PhysicalPlan::WithCte { ctes, main, .. } => {
            ctes.iter().all(|c| is_read_only_plan(&c.plan)) && is_read_only_plan(main)
        }
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            is_read_only_plan(left) && is_read_only_plan(right)
        }
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. } => is_read_only_plan(input),
        PhysicalPlan::Explain { analyze, inner, .. } => !*analyze || is_read_only_plan(inner),
        PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::RowLock { .. }
        | PhysicalPlan::WriteCtePipeline(_)
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => false,
    }
}
