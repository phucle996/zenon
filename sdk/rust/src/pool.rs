use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{Result, ZenonError};
use zenon_pool::{CorePool, PoolMode, PoolableResource, TargetRole, ZenonPoolKey};
use zenon_transport::{MetadataRespPayload, WireColDesc, WireValue};

use crate::config::ClientConfig;
use crate::conn::{ZenonConn, now_ms};
use crate::result::QueryResult;
use crate::router::ClusterRouter;
use crate::stream::{ListenStream, WatchOpenOptions, WatchStream};

const IDLE_TIMEOUT_MS: u64 = 300_000;
const MAX_LIFETIME_MS: u64 = 3_600_000;
const DEFAULT_LANE: usize = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedStmt {
    pub stmt_id: u32,
    pub param_count: u16,
    pub columns: Vec<WireColDesc>,
}

struct PoolEndpointState {
    active_addr: String,
    ns_id: u32,
    topology_epoch: u64,
    identity_epoch: u64,
    closed: bool,
}

pub struct ZenonPool {
    base_cfg: ClientConfig,
    core_pool: CorePool<ZenonPoolKey, ZenonConn>,
    state: Mutex<PoolEndpointState>,
    router: Mutex<ClusterRouter>,
    refresh_lock: Mutex<()>,
    next_idemp_seq: AtomicU64,
    stmt_sql: Mutex<HashMap<u32, String>>,
    stmt_by_sql: Mutex<HashMap<String, PreparedStmt>>,
}

impl ZenonPool {
    pub fn connect(mut cfg: ClientConfig) -> Result<Self> {
        cfg.validate()?;
        cfg.producer_id = cfg.producer_id.trim().to_owned();
        let seeds = cfg.seed_addrs();
        let max_idle = cfg.effective_max_conns();
        let mut initial = ZenonConn::connect(&cfg)?;
        let ns_id = initial.ns_id;
        let mut topology_epoch = initial.topology_epoch;
        let identity_epoch = initial.identity_epoch;
        let mut router = ClusterRouter::from_seeds(seeds);
        if let Ok(meta) = initial.fetch_metadata(0) {
            topology_epoch = topology_epoch.max(meta.topology_epoch);
            router.apply_metadata(meta, now_ms());
        }
        let connected_addr = initial.remote_addr.clone();
        let active_addr = initial
            .leader_hint
            .clone()
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| connected_addr.clone());

        let core_pool = CorePool::new(1, max_idle);
        let key = ZenonPoolKey::new(
            1,
            0,
            TargetRole::Leader,
            PoolMode::Transaction,
            ns_id,
            identity_epoch as u32,
            topology_epoch,
        );
        if active_addr == connected_addr {
            let _ = core_pool.release_to_lane(DEFAULT_LANE, key, initial);
        } else {
            let mut stale = initial;
            stale.close();
        }

        Ok(Self {
            base_cfg: cfg,
            core_pool,
            state: Mutex::new(PoolEndpointState {
                active_addr,
                ns_id,
                topology_epoch,
                identity_epoch,
                closed: false,
            }),
            router: Mutex::new(router),
            refresh_lock: Mutex::new(()),
            next_idemp_seq: AtomicU64::new(1),
            stmt_sql: Mutex::new(HashMap::new()),
            stmt_by_sql: Mutex::new(HashMap::new()),
        })
    }

    pub fn router_snapshot(&self) -> ClusterRouter {
        self.router
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn fetch_metadata(&self) -> Result<MetadataRespPayload> {
        let _sf = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        let known = self
            .router
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .topology_epoch;
        let active_first = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_addr
            .clone();
        let mut candidates: Vec<String> = {
            let r = self.router.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_ms();
            let mut list: Vec<String> = Vec::with_capacity(r.nodes.len() + 1);
            if !active_first.is_empty()
                && r.nodes
                    .iter()
                    .find(|n| n.addr == active_first)
                    .is_none_or(|n| n.alive && now >= n.backoff_until_ms)
            {
                list.push(active_first);
            }
            for n in &r.nodes {
                if n.alive && now >= n.backoff_until_ms && !list.contains(&n.addr) {
                    list.push(n.addr.clone());
                }
            }
            for s in &r.seed_addrs {
                if !list.contains(s) {
                    list.push(s.clone());
                }
            }
            list
        };
        if candidates.is_empty() {
            candidates = self.base_cfg.seed_addrs();
        }
        let mut last_err = None;
        for addr in candidates {
            let mut cfg = self.base_cfg.clone();
            cfg.addr = addr.clone();
            match ZenonConn::connect(&cfg).and_then(|mut c| {
                let meta = c.fetch_metadata(known)?;
                let hint = c.leader_hint.clone();
                c.close();
                Ok((meta, hint))
            }) {
                Ok((meta, leader_hint)) => {
                    let now_refresh = now_ms();
                    let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                    r.mark_node_healthy(&addr);
                    r.apply_metadata(meta.clone(), now_refresh);
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(hint) = leader_hint.filter(|h| !h.is_empty()) {
                        st.active_addr = hint;
                    } else if let Some(s0) = r.shards.first()
                        && let Some(lidx) = s0.leader_node_idx
                        && let Some(leader_node) = r.nodes.get(lidx)
                    {
                        let active_healthy = r.nodes.iter().any(|n| {
                            n.addr == st.active_addr
                                && n.alive
                                && now_refresh >= n.backoff_until_ms
                        });
                        if st.active_addr.is_empty() || !active_healthy {
                            st.active_addr = leader_node.addr.clone();
                        }
                    }
                    st.topology_epoch = st.topology_epoch.max(meta.topology_epoch);
                    return Ok(meta);
                }
                Err(e) => {
                    self.router
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mark_node_failed(&addr, now_ms());
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ZenonError::Timeout("metadata refresh failed".into())))
    }

    pub fn query_on_shard(&self, shard_idx: u16, sql: &str) -> Result<QueryResult> {
        let seq = self.next_idemp_seq.fetch_add(1, Ordering::Relaxed);
        let addr = self
            .router
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .route_shard(shard_idx, now_ms())?;
        let mut cfg = self.base_cfg.clone();
        cfg.addr = addr.clone();
        match ZenonConn::connect(&cfg).and_then(|mut c| {
            let res = c.query_idempotent(sql, seq);
            c.close();
            res
        }) {
            Ok(qr) => {
                let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                r.mark_node_healthy(&addr);
                r.mark_shard_healthy(shard_idx);
                Ok(qr)
            }
            Err(e) if is_retriable_failover_err(&e) => {
                {
                    let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                    r.mark_node_failed(&addr, now_ms());
                }
                let _ = self.fetch_metadata();
                let retry_addr = match self
                    .router
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .route_shard(shard_idx, now_ms())
                {
                    Ok(a) => a,
                    Err(route_err) => {
                        self.router
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .mark_shard_unavailable(shard_idx, now_ms());
                        return Err(route_err);
                    }
                };
                let mut rcfg = self.base_cfg.clone();
                rcfg.addr = retry_addr.clone();
                let mut c = ZenonConn::connect(&rcfg)?;
                let res = c.query_idempotent(sql, seq);
                c.close();
                res
            }
            Err(e) => Err(e),
        }
    }

    pub fn query_idempotent(&self, sql: &str) -> Result<QueryResult> {
        let seq = self.next_idemp_seq.fetch_add(1, Ordering::Relaxed);
        let mut attempt = 0u32;
        let max_attempts = 3u32;
        let mut last_err = None;
        while attempt < max_attempts {
            attempt += 1;
            let mut conn = match self.acquire() {
                Ok(c) => c,
                Err(e) => {
                    let failed_addr = self
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .active_addr
                        .clone();
                    self.failover_after_node_error(&failed_addr);
                    last_err = Some(e);
                    continue;
                }
            };
            let used_addr = conn.remote_addr.clone();
            match conn.query_idempotent(sql, seq) {
                Ok(qr) => {
                    self.router
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mark_node_healthy(&used_addr);
                    self.release(conn);
                    return Ok(qr);
                }
                Err(e) if is_retriable_failover_err(&e) && attempt < max_attempts => {
                    conn.close();
                    self.failover_after_node_error(&used_addr);
                    last_err = Some(e);
                }
                Err(e) => {
                    self.release(conn);
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ZenonError::Timeout("query failover exhausted".into())))
    }

    fn failover_after_node_error(&self, failed_addr: &str) {
        let now = now_ms();
        let next_addr = {
            let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
            r.mark_node_failed(failed_addr, now);
            r.pick_healthy_node_addr(Some(failed_addr), now)
        };
        if let Some(addr) = next_addr {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.active_addr = addr;
            st.topology_epoch = st.topology_epoch.saturating_add(1);
            let ep = st.topology_epoch;
            drop(st);
            self.core_pool.poison_matching(|k| k.topology_epoch < ep);
        }
        let _ = self.fetch_metadata();
    }

    fn current_key_and_cfg(&self) -> Result<(ZenonPoolKey, ClientConfig)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(ZenonError::InvalidArg("pool is closed".into()));
        }
        let key = ZenonPoolKey::new(
            1,
            0,
            TargetRole::Leader,
            PoolMode::Transaction,
            guard.ns_id,
            guard.identity_epoch as u32,
            guard.topology_epoch,
        );
        let mut cfg = self.base_cfg.clone();
        cfg.addr = guard.active_addr.clone();
        Ok((key, cfg))
    }

    pub fn acquire(&self) -> Result<ZenonConn> {
        let (key, cfg) = self.current_key_and_cfg()?;
        if let Some(conn) = self.core_pool.try_acquire(
            DEFAULT_LANE,
            &key,
            now_ms(),
            IDLE_TIMEOUT_MS,
            MAX_LIFETIME_MS,
        ) {
            return Ok(conn);
        }
        ZenonConn::connect(&cfg)
    }

    pub fn release(&self, mut conn: ZenonConn) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            conn.close();
            return;
        }

        let mut leader_changed = false;
        let mut topo_changed = false;
        let mut identity_changed = false;

        if let Some(ref hint_addr) = conn.leader_hint
            && !hint_addr.is_empty()
            && hint_addr != &guard.active_addr
            && conn.topology_epoch >= guard.topology_epoch
        {
            guard.active_addr = hint_addr.clone();
            guard.topology_epoch = conn.topology_epoch.max(guard.topology_epoch + 1);
            leader_changed = true;
            topo_changed = true;
        } else if conn.topology_epoch > guard.topology_epoch {
            guard.topology_epoch = conn.topology_epoch;
            topo_changed = true;
        }

        if conn.identity_epoch > guard.identity_epoch {
            guard.identity_epoch = conn.identity_epoch;
            identity_changed = true;
        }

        if conn.ns_id != 0 {
            guard.ns_id = conn.ns_id;
        }

        let new_topo = guard.topology_epoch;
        let new_id = guard.identity_epoch;
        let key = ZenonPoolKey::new(
            1,
            0,
            TargetRole::Leader,
            PoolMode::Transaction,
            guard.ns_id,
            new_id as u32,
            new_topo,
        );
        drop(guard);

        if identity_changed {
            self.core_pool.poison_matching(|_| true);
            self.stmt_sql
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.stmt_by_sql
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        } else if topo_changed {
            self.core_pool
                .poison_matching(|k| k.topology_epoch < new_topo);
        }

        if leader_changed || !conn.is_healthy() || !conn.is_tx_clean() {
            conn.close();
            return;
        }

        conn.touch_at_ms(now_ms());
        let _ = self.core_pool.release_to_lane(DEFAULT_LANE, key, conn);
    }

    pub fn resolve_stmt_id(&self, conn: &mut ZenonConn, stmt: &PreparedStmt) -> Result<u32> {
        let sql_opt = self
            .stmt_sql
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&stmt.stmt_id)
            .cloned();
        if let Some(sql) = sql_opt {
            if let Some(cached) = conn.stmt_cache.get(&sql) {
                return Ok(cached.stmt_id);
            }
            let info = conn.prepare(&sql)?;
            return Ok(info.stmt_id);
        }
        Ok(stmt.stmt_id)
    }

    pub fn producer_id(&self) -> &str {
        &self.base_cfg.producer_id
    }

    pub fn open_watch(&self, opts: WatchOpenOptions) -> Result<WatchStream> {
        let (_, cfg) = self.current_key_and_cfg()?;
        let conn = ZenonConn::connect(&cfg)?;
        WatchStream::open(conn, opts)
    }

    pub fn open_listen(&self, channel: &str, group: Option<&str>) -> Result<ListenStream> {
        let (_, cfg) = self.current_key_and_cfg()?;
        let conn = ZenonConn::connect(&cfg)?;
        ListenStream::open(conn, channel, group)
    }

    pub fn notify(&self, channel: &str, payload: &[u8]) -> Result<u64> {
        let mut conn = self.acquire()?;
        let res = conn.notify(channel, payload);
        self.release(conn);
        res
    }

    pub fn ping(&self) -> Result<()> {
        let mut conn = self.acquire()?;
        let res = conn.ping();
        self.release(conn);
        res
    }

    pub fn query(&self, sql: &str) -> Result<QueryResult> {
        let mut conn = match self.acquire() {
            Ok(c) => c,
            Err(e) if is_retriable_failover_err(&e) => {
                let failed = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .active_addr
                    .clone();
                self.failover_after_node_error(&failed);
                self.acquire()?
            }
            Err(e) => return Err(e),
        };
        let used_addr = conn.remote_addr.clone();
        match conn.query(sql) {
            Ok(qr) => {
                self.router
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .mark_node_healthy(&used_addr);
                self.release(conn);
                Ok(qr)
            }
            Err(e) if is_retriable_failover_err(&e) => {
                conn.close();
                self.failover_after_node_error(&used_addr);
                let mut retry_conn = self.acquire()?;
                let res = retry_conn.query(sql);
                self.release(retry_conn);
                res
            }
            Err(e) => {
                self.release(conn);
                Err(e)
            }
        }
    }

    pub(crate) fn is_stale_stmt_error(err: &ZenonError) -> bool {
        match err {
            ZenonError::NotFound(msg) | ZenonError::WireProtocol(msg) => {
                let lower = msg.to_ascii_lowercase();
                lower.contains("statement") || lower.contains("stmt")
            }
            _ => false,
        }
    }

    pub fn prepare(&self, sql: &str) -> Result<PreparedStmt> {
        if let Some(cached) = self
            .stmt_by_sql
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sql)
            .cloned()
        {
            return Ok(cached);
        }
        let mut conn = self.acquire()?;
        let info_res = conn.prepare(sql);
        self.release(conn);
        let info = info_res?;
        let stmt = PreparedStmt {
            stmt_id: info.stmt_id,
            param_count: info.param_count,
            columns: info.columns,
        };
        self.stmt_sql
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(info.stmt_id, sql.to_owned());
        self.stmt_by_sql
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sql.to_owned(), stmt.clone());
        Ok(stmt)
    }

    pub fn exec_prepared(&self, stmt: &PreparedStmt, params: &[WireValue]) -> Result<QueryResult> {
        let mut conn = self.acquire()?;
        let stmt_id = match self.resolve_stmt_id(&mut conn, stmt) {
            Ok(id) => id,
            Err(e) => {
                self.release(conn);
                return Err(e);
            }
        };
        let res = conn.exec_prepared(stmt_id, params);
        self.release(conn);
        res
    }

    pub fn query_params(&self, sql: &str, params: &[WireValue]) -> Result<QueryResult> {
        let mut conn = self.acquire()?;
        let stmt_id = match conn.prepare(sql) {
            Ok(info) => info.stmt_id,
            Err(e) => {
                self.release(conn);
                return Err(e);
            }
        };
        let res = match conn.exec_prepared(stmt_id, params) {
            Err(ref e) if Self::is_stale_stmt_error(e) => {
                conn.stmt_cache.remove(sql);
                self.stmt_by_sql
                    .lock()
                    .unwrap_or_else(|g| g.into_inner())
                    .remove(sql);
                match conn.prepare(sql) {
                    Ok(info) => conn.exec_prepared(info.stmt_id, params),
                    Err(prep_err) => Err(prep_err),
                }
            }
            other => other,
        };
        self.release(conn);
        res
    }

    pub fn begin_tx(&self) -> Result<ZenonTx<'_>> {
        let mut conn = self.acquire()?;
        let tx_id = match conn.begin_tx() {
            Ok(id) => id,
            Err(e) => {
                self.release(conn);
                return Err(e);
            }
        };
        Ok(ZenonTx {
            pool: self,
            conn: Some(conn),
            tx_id,
            finished: false,
        })
    }

    pub fn active_addr(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_addr
            .clone()
    }

    pub fn topology_epoch(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .topology_epoch
    }

    pub fn identity_epoch(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .identity_epoch
    }

    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        drop(guard);
        self.core_pool.poison_matching(|_| true);
    }
}

impl Drop for ZenonPool {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct ZenonTx<'a> {
    pool: &'a ZenonPool,
    conn: Option<ZenonConn>,
    pub tx_id: u64,
    finished: bool,
}

impl<'a> ZenonTx<'a> {
    pub fn query(&mut self, sql: &str) -> Result<QueryResult> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| ZenonError::TxAborted("transaction already closed".into()))?;
        conn.query_tx(self.tx_id, sql)
    }

    pub fn query_params(&mut self, sql: &str, params: &[WireValue]) -> Result<QueryResult> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| ZenonError::TxAborted("transaction already closed".into()))?;
        let stmt_id = conn.prepare(sql)?.stmt_id;
        match conn.exec_prepared_tx(self.tx_id, stmt_id, params) {
            Err(e) if ZenonPool::is_stale_stmt_error(&e) => {
                conn.stmt_cache.remove(sql);
                let new_id = conn.prepare(sql)?.stmt_id;
                conn.exec_prepared_tx(self.tx_id, new_id, params)
            }
            other => other,
        }
    }

    pub fn exec_prepared(
        &mut self,
        stmt: &PreparedStmt,
        params: &[WireValue],
    ) -> Result<QueryResult> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| ZenonError::TxAborted("transaction already closed".into()))?;
        let stmt_id = self.pool.resolve_stmt_id(conn, stmt)?;
        conn.exec_prepared_tx(self.tx_id, stmt_id, params)
    }

    pub fn notify(&mut self, channel: &str, payload: &[u8]) -> Result<()> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| ZenonError::TxAborted("transaction already closed".into()))?;
        conn.notify_tx(self.tx_id, channel, payload)
    }

    pub fn commit(mut self) -> Result<()> {
        self.finished = true;
        let mut conn = self
            .conn
            .take()
            .ok_or_else(|| ZenonError::TxAborted("transaction already closed".into()))?;
        let res = conn.commit_tx(self.tx_id);
        self.pool.release(conn);
        res
    }

    pub fn rollback(mut self) -> Result<()> {
        self.finished = true;
        let mut conn = self
            .conn
            .take()
            .ok_or_else(|| ZenonError::TxAborted("transaction already closed".into()))?;
        let res = conn.rollback_tx(self.tx_id);
        self.pool.release(conn);
        res
    }
}

impl Drop for ZenonTx<'_> {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            if !self.finished {
                let _ = conn.rollback_tx(self.tx_id);
            }
            self.pool.release(conn);
        }
    }
}

#[inline]
fn is_retriable_failover_err(err: &ZenonError) -> bool {
    matches!(
        err,
        ZenonError::Io(_) | ZenonError::Timeout(_) | ZenonError::TxConflict(_)
    )
}
