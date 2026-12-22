use std::collections::HashMap;
use std::sync::Mutex;

use zenon_core::{Result, ZenonError};
use zenon_pool::{CorePool, PoolMode, PoolableResource, TargetRole, ZenonPoolKey};
use zenon_transport::{WireColDesc, WireValue};

use crate::config::{ClientConfig, generate_producer_id};
use crate::conn::{ZenonConn, now_ms};
use crate::result::QueryResult;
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
    stmt_sql: Mutex<HashMap<u32, String>>,
    stmt_by_sql: Mutex<HashMap<String, PreparedStmt>>,
}

impl ZenonPool {
    pub fn connect(mut cfg: ClientConfig) -> Result<Self> {
        if cfg.producer_id.is_none() {
            cfg.producer_id = Some(generate_producer_id("zpool"));
        }
        cfg.validate()?;
        let max_idle = cfg.effective_max_conns();
        let initial = ZenonConn::connect(&cfg)?;
        let ns_id = initial.ns_id;
        let topology_epoch = initial.topology_epoch;
        let identity_epoch = initial.identity_epoch;
        let active_addr = initial
            .leader_hint
            .clone()
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| cfg.addr.clone());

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
        if active_addr == cfg.addr {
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
            stmt_sql: Mutex::new(HashMap::new()),
            stmt_by_sql: Mutex::new(HashMap::new()),
        })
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
        self.base_cfg.producer_id.as_deref().unwrap_or("")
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
        let mut conn = self.acquire()?;
        let res = conn.query(sql);
        self.release(conn);
        res
    }

    pub fn query_in_ns(&self, ns_id: u32, sql: &str) -> Result<QueryResult> {
        let mut conn = self.acquire()?;
        let res = conn.query_in_ns(ns_id, sql);
        self.release(conn);
        res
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
