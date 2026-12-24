use hashbrown::HashSet;
use zenon_core::{
    ColType, CoreClock, LockOwner, NamespaceId, ProducerId, Result, RowLockMode, RowLockPolicy,
    StorageEnv, TableId, TxId, Value, ZenonError,
};
use zenon_lock::{
    LockAcquireOutcome, LockKey, LockManager, LockRequest, LockSnapshotEntry, LockWakeup,
    RowBitUpdate, RowLockBits, WaiterId,
};
use zenon_planner::{CatalogProvider, OutputCol};
use zenon_worker::ExecResult;

use super::{DeferredExecOutcome, ZenonEngine, collapse_ws_lower};

#[derive(Debug, Clone, Copy)]
pub struct ProducerLockAcquire {
    pub ns_id: NamespaceId,
    pub producer: ProducerId,
    pub key: i64,
    pub mode: RowLockMode,
    pub policy: RowLockPolicy,
    pub timeout_ms: u64,
    pub lease_ms: u64,
}

impl<E: StorageEnv> ZenonEngine<E> {
    #[inline(always)]
    pub fn lock_manager(&self) -> &LockManager {
        &self.lock_mgr
    }

    #[inline(always)]
    pub fn lock_manager_mut(&mut self) -> &mut LockManager {
        &mut self.lock_mgr
    }

    #[inline(always)]
    pub fn set_active_producer(&mut self, producer: Option<(NamespaceId, ProducerId)>) {
        self.active_producer = producer;
    }

    #[inline(always)]
    pub fn take_lock_wakeups(&mut self) -> Vec<LockWakeup> {
        std::mem::take(&mut self.pending_lock_wakeups)
    }

    #[inline]
    pub(crate) fn apply_row_bit(&mut self, table_id: TableId, pk: &[u8], bits: RowLockBits) {
        if let Some(store) = self.tx_mgr.table_mut(table_id) {
            store.set_row_lock_bits(pk, bits.locked_ex, bits.locked_sh, bits.has_waiters);
        }
    }

    #[inline]
    pub(crate) fn apply_row_bit_updates(&mut self, updates: &[RowBitUpdate]) {
        for u in updates {
            self.apply_row_bit(u.table_id, &u.pk, u.bits);
        }
    }

    pub(crate) fn release_tx_locks(&mut self, tx_id: TxId, committed_dirty: &[(TableId, Vec<u8>)]) {
        let modified: HashSet<(TableId, Vec<u8>)> = if committed_dirty.is_empty() {
            HashSet::new()
        } else {
            committed_dirty.iter().cloned().collect()
        };
        let report = self.lock_mgr.release_owner(LockOwner::Tx(tx_id), &modified);
        if !report.row_updates.is_empty() {
            self.apply_row_bit_updates(&report.row_updates);
        }
        if !report.wakeups.is_empty() {
            self.pending_lock_wakeups.extend(report.wakeups);
        }
    }

    pub fn on_producer_connect(&mut self, ns_id: NamespaceId, producer: ProducerId) {
        self.lock_mgr.on_producer_connect(ns_id, producer);
    }

    pub fn on_producer_disconnect(
        &mut self,
        ns_id: NamespaceId,
        producer: ProducerId,
        now_ns: u64,
    ) {
        let report = self
            .lock_mgr
            .on_producer_disconnect(ns_id, producer, now_ns);
        if !report.row_updates.is_empty() {
            self.apply_row_bit_updates(&report.row_updates);
        }
        if !report.wakeups.is_empty() {
            self.pending_lock_wakeups.extend(report.wakeups);
        }
    }

    pub fn sweep_expired_locks(&mut self, now_ns: u64) {
        let report = self.lock_mgr.sweep_expired(now_ns);
        if !report.row_updates.is_empty() {
            self.apply_row_bit_updates(&report.row_updates);
        }
        if !report.wakeups.is_empty() {
            self.pending_lock_wakeups.extend(report.wakeups);
        }
    }

    pub fn cancel_lock_waiter(&mut self, waiter_id: WaiterId) -> bool {
        if let Some(u) = self.lock_mgr.cancel_waiter(waiter_id) {
            self.apply_row_bit_updates(&[u]);
            true
        } else {
            false
        }
    }

    pub fn acquire_producer_lock(&mut self, req: ProducerLockAcquire) -> LockAcquireOutcome {
        self.lock_mgr.acquire(LockRequest {
            key: LockKey::advisory(req.ns_id, req.key),
            owner: LockOwner::Producer {
                ns_id: req.ns_id,
                producer_id: req.producer,
            },
            mode: req.mode,
            policy: req.policy,
            now_ns: CoreClock::coarse_ns(),
            timeout_ms: req.timeout_ms,
            lease_ms: req.lease_ms,
            auto_grant_on_wake: true,
        })
    }

    pub fn release_producer_lock(
        &mut self,
        ns_id: NamespaceId,
        producer: ProducerId,
        key: i64,
        mode: Option<RowLockMode>,
        release_all: bool,
    ) -> bool {
        let owner = LockOwner::Producer {
            ns_id,
            producer_id: producer,
        };
        if release_all {
            let empty = HashSet::new();
            let report = self.lock_mgr.release_owner(owner, &empty);
            if !report.row_updates.is_empty() {
                self.apply_row_bit_updates(&report.row_updates);
            }
            if !report.wakeups.is_empty() {
                self.pending_lock_wakeups.extend(report.wakeups);
            }
            return true;
        }
        let (released, report) =
            self.lock_mgr
                .release_key(owner, &LockKey::advisory(ns_id, key), mode);
        if !report.row_updates.is_empty() {
            self.apply_row_bit_updates(&report.row_updates);
        }
        if !report.wakeups.is_empty() {
            self.pending_lock_wakeups.extend(report.wakeups);
        }
        released
    }

    pub fn lock_snapshot(&self, ns_id: NamespaceId) -> Vec<LockSnapshotEntry> {
        let mut entries = self.lock_mgr.snapshot(Some(ns_id));
        entries.retain(|e| match e.table_id {
            Some(tid) => self
                .catalog
                .table_by_id(tid)
                .is_some_and(|s| s.tenant_id == ns_id),
            None => e.ns_id == Some(ns_id),
        });
        entries
    }

    pub(crate) fn lock_timeout_ms(&self) -> u64 {
        let Some(raw) = self.session_vars.get("lock_timeout") else {
            return 0;
        };
        parse_timeout_ms(raw)
    }

    pub(crate) fn try_exec_lock_sql(
        &mut self,
        ns_id: NamespaceId,
        conn_tx: &mut Option<TxId>,
        trimmed: &str,
        params: &[Value],
    ) -> Option<Result<DeferredExecOutcome>> {
        if !sql_mentions_lock_builtin(trimmed) {
            return None;
        }
        let lower = collapse_ws_lower(trimmed);
        if lower == "select * from zenon_locks" {
            let entries = self.lock_snapshot(ns_id);
            return Some(Ok(DeferredExecOutcome::clean(
                format_zenon_locks_result(ns_id, entries),
                false,
            )));
        }

        let rest = lower.strip_prefix("select ")?;
        let open = rest.find('(')?;
        let close = rest.rfind(')')?;
        if close + 1 != rest.len() {
            return None;
        }
        let fn_name = rest[..open].trim();
        let arg_str = rest[open + 1..close].trim();

        let producer = self
            .active_producer
            .filter(|(p_ns, _)| *p_ns == ns_id)
            .map(|(_, pid)| pid)
            .unwrap_or_else(|| ProducerId::new("local").unwrap());

        if fn_name == "pg_advisory_unlock_all" {
            if !arg_str.is_empty() {
                return Some(Err(ZenonError::InvalidSql(
                    "pg_advisory_unlock_all takes 0 arguments".into(),
                )));
            }
            self.release_producer_lock(ns_id, producer, 0, None, true);
            return Some(Ok(DeferredExecOutcome::clean(
                single_bool_result("pg_advisory_unlock_all", true),
                false,
            )));
        }

        let (is_xact, is_unlock, mode, policy) = match fn_name {
            "pg_advisory_lock" => (false, false, RowLockMode::Exclusive, RowLockPolicy::Wait),
            "pg_advisory_lock_shared" => (false, false, RowLockMode::Shared, RowLockPolicy::Wait),
            "pg_try_advisory_lock" => (false, false, RowLockMode::Exclusive, RowLockPolicy::NoWait),
            "pg_try_advisory_lock_shared" => {
                (false, false, RowLockMode::Shared, RowLockPolicy::NoWait)
            }
            "pg_advisory_unlock" => (false, true, RowLockMode::Exclusive, RowLockPolicy::NoWait),
            "pg_advisory_unlock_shared" => {
                (false, true, RowLockMode::Shared, RowLockPolicy::NoWait)
            }
            "pg_advisory_xact_lock" => (true, false, RowLockMode::Exclusive, RowLockPolicy::Wait),
            "pg_advisory_xact_lock_shared" => {
                (true, false, RowLockMode::Shared, RowLockPolicy::Wait)
            }
            "pg_try_advisory_xact_lock" => {
                (true, false, RowLockMode::Exclusive, RowLockPolicy::NoWait)
            }
            "pg_try_advisory_xact_lock_shared" => {
                (true, false, RowLockMode::Shared, RowLockPolicy::NoWait)
            }
            _ => return None,
        };

        let key = match parse_advisory_key(arg_str, params) {
            Ok(k) => k,
            Err(e) => return Some(Err(e)),
        };

        if is_unlock {
            let ok = self.release_producer_lock(ns_id, producer, key, Some(mode), false);
            return Some(Ok(DeferredExecOutcome::clean(
                single_bool_result(fn_name, ok),
                false,
            )));
        }

        let (owner, autocommit_tx) = if is_xact {
            match *conn_tx {
                Some(tx_id) => (LockOwner::Tx(tx_id), None),
                None => {
                    let tx_id = self.tx_mgr.begin_tx();
                    (LockOwner::Tx(tx_id), Some(tx_id))
                }
            }
        } else {
            (
                LockOwner::Producer {
                    ns_id,
                    producer_id: producer,
                },
                None,
            )
        };

        let outcome = self.lock_mgr.acquire(LockRequest {
            key: LockKey::advisory(ns_id, key),
            owner,
            mode,
            policy,
            now_ns: CoreClock::coarse_ns(),
            timeout_ms: self.lock_timeout_ms(),
            lease_ms: 0,
            auto_grant_on_wake: false,
        });

        let is_try = matches!(policy, RowLockPolicy::NoWait);
        match outcome {
            LockAcquireOutcome::Acquired { .. } => {
                if let Some(tx_id) = autocommit_tx {
                    self.release_tx_locks(tx_id, &[]);
                    let _ = self.tx_mgr.abort_tx(tx_id);
                }
                Some(Ok(DeferredExecOutcome::clean(
                    single_bool_result(fn_name, true),
                    false,
                )))
            }
            LockAcquireOutcome::Conflict | LockAcquireOutcome::Skipped => {
                if let Some(tx_id) = autocommit_tx {
                    self.release_tx_locks(tx_id, &[]);
                    let _ = self.tx_mgr.abort_tx(tx_id);
                }
                if is_try {
                    Some(Ok(DeferredExecOutcome::clean(
                        single_bool_result(fn_name, false),
                        false,
                    )))
                } else {
                    Some(Err(ZenonError::LockNotAvailable(
                        "could not obtain advisory lock".into(),
                    )))
                }
            }
            LockAcquireOutcome::Deadlock => {
                if let Some(tx_id) = autocommit_tx {
                    self.release_tx_locks(tx_id, &[]);
                    let _ = self.tx_mgr.abort_tx(tx_id);
                }
                Some(Err(ZenonError::DeadlockDetected(
                    "deadlock detected acquiring advisory lock".into(),
                )))
            }
            LockAcquireOutcome::Queued { waiter_id, .. } => {
                let mut out = DeferredExecOutcome::clean(
                    ExecResult {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        rows_affected: 0,
                        command_tag: String::new(),
                        batches_yielded: 0,
                    },
                    false,
                );
                out.blocked_waiter = Some(waiter_id);
                out.blocked_autocommit_tx = autocommit_tx;
                Some(Ok(out))
            }
        }
    }
}

#[inline]
pub(crate) fn sql_mentions_lock_builtin(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    if bytes.len() < 11 {
        return false;
    }
    contains_ascii_icase(bytes, b"pg_advisory_")
        || contains_ascii_icase(bytes, b"pg_try_advisory_")
        || contains_ascii_icase(bytes, b"zenon_locks")
}

#[inline]
pub(crate) fn sql_sets_lock_timeout(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    bytes.len() >= 16
        && bytes[..4].eq_ignore_ascii_case(b"set ")
        && contains_ascii_icase(bytes, b"lock_timeout")
}

#[inline]
fn contains_ascii_icase(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn parse_advisory_key(arg_str: &str, params: &[Value]) -> Result<i64> {
    if arg_str.is_empty() {
        return Err(ZenonError::InvalidSql(
            "advisory lock function requires 1 or 2 integer arguments".into(),
        ));
    }
    let parts: Vec<&str> = arg_str.split(',').map(str::trim).collect();
    match parts.as_slice() {
        [single] => parse_i64_arg(single, params),
        [hi, lo] => {
            let a = parse_i64_arg(hi, params)? as i32 as u32 as u64;
            let b = parse_i64_arg(lo, params)? as i32 as u32 as u64;
            Ok(((a << 32) | b) as i64)
        }
        _ => Err(ZenonError::InvalidSql(
            "advisory lock function accepts at most 2 arguments".into(),
        )),
    }
}

fn parse_i64_arg(tok: &str, params: &[Value]) -> Result<i64> {
    if let Some(idx_str) = tok.strip_prefix('$') {
        let idx = idx_str
            .parse::<usize>()
            .map_err(|_| ZenonError::InvalidSql(format!("invalid parameter: {tok}")))?;
        if idx == 0 || idx > params.len() {
            return Err(ZenonError::InvalidArg(format!(
                "parameter ${idx} out of range"
            )));
        }
        return match params[idx - 1] {
            Value::Int64(v) => Ok(v),
            Value::Int32(v) => Ok(i64::from(v)),
            _ => Err(ZenonError::InvalidArg(format!(
                "parameter ${idx} must be an integer"
            ))),
        };
    }
    tok.parse::<i64>()
        .map_err(|_| ZenonError::InvalidSql(format!("invalid integer lock key: {tok}")))
}

fn parse_timeout_ms(raw: &str) -> u64 {
    let s = raw.trim().trim_matches('\'').trim_matches('"').trim();
    if s.is_empty() || s == "0" {
        return 0;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(ms) = lower.strip_suffix("ms") {
        return ms.trim().parse::<u64>().unwrap_or(0);
    }
    if let Some(sec) = lower.strip_suffix('s') {
        return sec.trim().parse::<u64>().unwrap_or(0).saturating_mul(1_000);
    }
    lower.parse::<u64>().unwrap_or(0)
}

fn single_bool_result(col_name: &str, val: bool) -> ExecResult {
    ExecResult {
        columns: vec![OutputCol {
            name: col_name.into(),
            col_type: ColType::Bool,
        }],
        rows: vec![vec![Value::Bool(val)]],
        rows_affected: 1,
        command_tag: "SELECT 1".into(),
        batches_yielded: 0,
    }
}

fn format_zenon_locks_result(ns_id: NamespaceId, entries: Vec<LockSnapshotEntry>) -> ExecResult {
    let rows: Vec<Vec<Value>> = entries
        .into_iter()
        .map(|e| {
            let (lock_type, table_id, advisory_key) = if let Some(tid) = e.table_id {
                ("row", i64::from(tid.0), 0i64)
            } else {
                ("advisory", 0, e.advisory_key.unwrap_or(0))
            };
            let (owner_type, owner) = match e.owner {
                LockOwner::Tx(tx_id) => ("tx", tx_id.0.to_string()),
                LockOwner::Producer { producer_id, .. } => {
                    ("producer", producer_id.as_str().to_owned())
                }
            };
            let mode = match e.mode {
                RowLockMode::Shared => "SHARE",
                RowLockMode::Exclusive => "EXCLUSIVE",
            };
            vec![
                Value::Text(lock_type.into()),
                Value::Int64(i64::from(e.ns_id.unwrap_or(ns_id).0)),
                Value::Int64(table_id),
                Value::Int64(advisory_key),
                Value::Text(owner_type.into()),
                Value::Text(owner),
                Value::Text(mode.into()),
                Value::Bool(e.granted),
                Value::Int64(i64::from(e.count)),
                Value::Int64(e.fence_token.0 as i64),
            ]
        })
        .collect();
    let count = rows.len() as u64;
    ExecResult {
        columns: vec![
            OutputCol {
                name: "lock_type".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "ns_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "table_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "advisory_key".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "owner_type".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "owner".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "mode".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "granted".into(),
                col_type: ColType::Bool,
            },
            OutputCol {
                name: "refcount".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "fence_token".into(),
                col_type: ColType::Int64,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: 0,
    }
}
