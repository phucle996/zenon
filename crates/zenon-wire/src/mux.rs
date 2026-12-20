use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use hashbrown::HashMap;
use zenon_core::{TenantId, TxId};
use zenon_identity::SessionIdentityCache;

use crate::auth::AuthSession;
use crate::codec::{FormatCode, PrebakedRowDesc, SqlState, TxStatus, encode_error_response};
use crate::startup::CancelKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnState {
    #[default]
    Startup,
    Auth,
    Idle,
    InTx,
    TxFailed,
    CopyIn,
}

#[derive(Debug, Clone)]
pub struct PreparedStmt {
    pub sql: String,
    pub param_oids: Vec<u32>,
    pub row_desc: Option<PrebakedRowDesc>,
}

#[derive(Debug, Clone)]
pub struct Portal {
    pub stmt_name: String,
    pub param_formats: Vec<FormatCode>,
    pub params: Vec<Option<Vec<u8>>>,
    pub result_formats: Vec<FormatCode>,
    pub row_desc: Option<PrebakedRowDesc>,
    pub completed: bool,
}

#[derive(Debug)]
pub struct ConnSlot {
    pub fd: i32,
    pub state: ConnState,
    pub tenant_id: TenantId,
    pub user: String,
    pub database: String,
    pub application_name: String,
    pub cancel_key: CancelKey,
    pub tx_id: TxId,
    pub auth: AuthSession,
    pub identity: SessionIdentityCache,
    pub peer_ip: IpAddr,
    pub stmts: HashMap<String, PreparedStmt>,
    pub portals: HashMap<String, Portal>,
    pub read_buf: Vec<u8>,
    pub write_buf: Vec<u8>,
    pub read_pos: usize,
    pub tls_upgraded: bool,
    pub admitted: bool,
    pub inflight_query: bool,
    pub reserved_mem_bytes: u64,
    in_use: bool,
    generation: u32,
}

impl ConnSlot {
    fn new_empty(read_buf_cap: usize, write_buf_cap: usize) -> Self {
        Self {
            fd: -1,
            state: ConnState::Startup,
            tenant_id: TenantId(0),
            user: String::new(),
            database: String::new(),
            application_name: String::new(),
            cancel_key: CancelKey::default(),
            tx_id: TxId(0),
            auth: AuthSession::Done,
            identity: SessionIdentityCache::root(0),
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            stmts: HashMap::new(),
            portals: HashMap::new(),
            read_buf: Vec::with_capacity(read_buf_cap),
            write_buf: Vec::with_capacity(write_buf_cap),
            read_pos: 0,
            tls_upgraded: false,
            admitted: false,
            inflight_query: false,
            reserved_mem_bytes: 0,
            in_use: false,
            generation: 0,
        }
    }

    fn reset(&mut self) {
        self.fd = -1;
        self.state = ConnState::Startup;
        self.tenant_id = TenantId(0);
        self.user.clear();
        self.database.clear();
        self.application_name.clear();
        self.cancel_key = CancelKey::default();
        self.tx_id = TxId(0);
        self.auth = AuthSession::Done;
        self.identity = SessionIdentityCache::root(0);
        self.peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        self.stmts.clear();
        self.portals.clear();
        self.read_buf.clear();
        self.write_buf.clear();
        self.read_pos = 0;
        self.tls_upgraded = false;
        self.admitted = false;
        self.inflight_query = false;
        self.reserved_mem_bytes = 0;
        self.in_use = false;
    }

    #[inline(always)]
    pub fn tx_status(&self) -> TxStatus {
        match self.state {
            ConnState::InTx => TxStatus::InTx,
            ConnState::TxFailed => TxStatus::Failed,
            _ => TxStatus::Idle,
        }
    }

    #[inline(always)]
    pub fn unread(&self) -> &[u8] {
        &self.read_buf[self.read_pos..]
    }

    #[inline]
    pub fn append_read(&mut self, data: &[u8]) {
        self.read_buf.extend_from_slice(data);
    }

    #[inline]
    pub fn consume_read(&mut self, n: usize) {
        self.read_pos = (self.read_pos + n).min(self.read_buf.len());
        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 4096 && self.read_pos * 2 >= self.read_buf.len() {
            let remaining = self.read_buf.len() - self.read_pos;
            self.read_buf.copy_within(self.read_pos.., 0);
            self.read_buf.truncate(remaining);
            self.read_pos = 0;
        }
    }

    #[inline(always)]
    pub fn is_active(&self) -> bool {
        self.in_use
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnHandle {
    pub index: u32,
    pub generation: u32,
}

pub struct ConnSlab {
    slots: Vec<ConnSlot>,
    free_list: Vec<u32>,
    active: usize,
}

impl ConnSlab {
    pub fn new(capacity: usize, read_buf_cap: usize, write_buf_cap: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        let mut free_list = Vec::with_capacity(capacity);
        for i in 0..capacity {
            slots.push(ConnSlot::new_empty(read_buf_cap, write_buf_cap));
            free_list.push((capacity - 1 - i) as u32);
        }
        Self {
            slots,
            free_list,
            active: 0,
        }
    }

    pub fn allocate(&mut self, fd: i32, cancel_key: CancelKey) -> Option<ConnHandle> {
        let idx = self.free_list.pop()?;
        let slot = &mut self.slots[idx as usize];
        slot.reset();
        slot.fd = fd;
        slot.cancel_key = cancel_key;
        slot.in_use = true;
        self.active += 1;
        Some(ConnHandle {
            index: idx,
            generation: slot.generation,
        })
    }

    #[inline]
    pub fn get(&self, handle: ConnHandle) -> Option<&ConnSlot> {
        let slot = self.slots.get(handle.index as usize)?;
        if !slot.in_use || slot.generation != handle.generation {
            return None;
        }
        Some(slot)
    }

    #[inline]
    pub fn get_mut(&mut self, handle: ConnHandle) -> Option<&mut ConnSlot> {
        let slot = self.slots.get_mut(handle.index as usize)?;
        if !slot.in_use || slot.generation != handle.generation {
            return None;
        }
        Some(slot)
    }

    pub fn release(&mut self, handle: ConnHandle) -> bool {
        let Some(slot) = self.slots.get_mut(handle.index as usize) else {
            return false;
        };
        if !slot.in_use || slot.generation != handle.generation {
            return false;
        }
        slot.reset();
        slot.generation = slot.generation.wrapping_add(1);
        self.free_list.push(handle.index);
        self.active -= 1;
        true
    }

    pub fn release_with_admission(
        &mut self,
        handle: ConnHandle,
        admission: &mut AdmissionController,
    ) -> bool {
        let Some(slot) = self.slots.get_mut(handle.index as usize) else {
            return false;
        };
        if !slot.in_use || slot.generation != handle.generation {
            return false;
        }
        admission.release_conn_slot(slot);
        slot.reset();
        slot.generation = slot.generation.wrapping_add(1);
        self.free_list.push(handle.index);
        self.active -= 1;
        true
    }

    pub fn find_by_cancel_key(&self, key: CancelKey) -> Option<ConnHandle> {
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.in_use && slot.cancel_key == key {
                return Some(ConnHandle {
                    index: i as u32,
                    generation: slot.generation,
                });
            }
        }
        None
    }

    #[inline(always)]
    pub fn active_count(&self) -> usize {
        self.active
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantLimits {
    pub max_connections: u32,
    pub max_inflight_queries: u32,
    pub max_memory_bytes: u64,
}

impl Default for TenantLimits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_inflight_queries: 256,
            max_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantUsage {
    pub connections: u32,
    pub inflight_queries: u32,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    TooManyConnections {
        tenant_id: TenantId,
        active: u32,
        limit: u32,
    },
    TooManyInflightQueries {
        tenant_id: TenantId,
        active: u32,
        limit: u32,
    },
    MemoryLimitExceeded {
        tenant_id: TenantId,
        used: u64,
        requested: u64,
        limit: u64,
    },
}

impl AdmissionError {
    #[inline(always)]
    pub const fn sqlstate(self) -> SqlState {
        match self {
            Self::TooManyConnections { .. } | Self::TooManyInflightQueries { .. } => {
                SqlState::TooManyConnections
            }
            Self::MemoryLimitExceeded { .. } => SqlState::OutOfMemory,
        }
    }

    pub fn write_error_response(self, out: &mut Vec<u8>) {
        let msg = self.to_string();
        encode_error_response("ERROR", self.sqlstate(), &msg, None, out);
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooManyConnections {
                tenant_id,
                active,
                limit,
            } => write!(
                f,
                "tenant {} connection limit exceeded ({active}/{limit})",
                tenant_id.0
            ),
            Self::TooManyInflightQueries {
                tenant_id,
                active,
                limit,
            } => write!(
                f,
                "tenant {} inflight query limit exceeded ({active}/{limit})",
                tenant_id.0
            ),
            Self::MemoryLimitExceeded {
                tenant_id,
                used,
                requested,
                limit,
            } => write!(
                f,
                "tenant {} memory limit exceeded ({used}+{requested} > {limit} bytes)",
                tenant_id.0
            ),
        }
    }
}

impl std::error::Error for AdmissionError {}

struct TenantState {
    limits: Option<TenantLimits>,
    usage: TenantUsage,
}

pub struct AdmissionController {
    default_limits: TenantLimits,
    tenants: HashMap<TenantId, TenantState>,
}

impl AdmissionController {
    pub fn new(default_limits: TenantLimits) -> Self {
        Self {
            default_limits,
            tenants: HashMap::new(),
        }
    }

    pub fn set_tenant_limits(&mut self, tenant_id: TenantId, limits: TenantLimits) {
        self.tenants
            .entry(tenant_id)
            .and_modify(|s| s.limits = Some(limits))
            .or_insert(TenantState {
                limits: Some(limits),
                usage: TenantUsage::default(),
            });
    }

    #[inline]
    pub fn limits_for(&self, tenant_id: TenantId) -> TenantLimits {
        self.tenants
            .get(&tenant_id)
            .and_then(|s| s.limits)
            .unwrap_or(self.default_limits)
    }

    #[inline]
    pub fn usage(&self, tenant_id: TenantId) -> TenantUsage {
        self.tenants
            .get(&tenant_id)
            .map(|s| s.usage)
            .unwrap_or_default()
    }

    pub fn admit_connection(&mut self, tenant_id: TenantId) -> Result<(), AdmissionError> {
        let default = self.default_limits;
        let state = self.tenants.entry(tenant_id).or_insert(TenantState {
            limits: None,
            usage: TenantUsage::default(),
        });
        let limit = state.limits.unwrap_or(default).max_connections;
        if state.usage.connections >= limit {
            return Err(AdmissionError::TooManyConnections {
                tenant_id,
                active: state.usage.connections,
                limit,
            });
        }
        state.usage.connections += 1;
        Ok(())
    }

    pub fn release_connection(&mut self, tenant_id: TenantId) {
        if let Some(state) = self.tenants.get_mut(&tenant_id) {
            state.usage.connections = state.usage.connections.saturating_sub(1);
        }
    }

    pub fn admit_query(
        &mut self,
        tenant_id: TenantId,
        estimated_mem_bytes: u64,
    ) -> Result<(), AdmissionError> {
        let default = self.default_limits;
        let state = self.tenants.entry(tenant_id).or_insert(TenantState {
            limits: None,
            usage: TenantUsage::default(),
        });
        let limits = state.limits.unwrap_or(default);
        if state.usage.inflight_queries >= limits.max_inflight_queries {
            return Err(AdmissionError::TooManyInflightQueries {
                tenant_id,
                active: state.usage.inflight_queries,
                limit: limits.max_inflight_queries,
            });
        }
        let next_mem = state.usage.memory_bytes.saturating_add(estimated_mem_bytes);
        if next_mem > limits.max_memory_bytes {
            return Err(AdmissionError::MemoryLimitExceeded {
                tenant_id,
                used: state.usage.memory_bytes,
                requested: estimated_mem_bytes,
                limit: limits.max_memory_bytes,
            });
        }
        state.usage.inflight_queries += 1;
        state.usage.memory_bytes = next_mem;
        Ok(())
    }

    pub fn release_query(&mut self, tenant_id: TenantId, reserved_mem_bytes: u64) {
        if let Some(state) = self.tenants.get_mut(&tenant_id) {
            state.usage.inflight_queries = state.usage.inflight_queries.saturating_sub(1);
            state.usage.memory_bytes = state.usage.memory_bytes.saturating_sub(reserved_mem_bytes);
        }
    }

    pub fn reserve_memory(
        &mut self,
        tenant_id: TenantId,
        bytes: u64,
    ) -> Result<(), AdmissionError> {
        let default = self.default_limits;
        let state = self.tenants.entry(tenant_id).or_insert(TenantState {
            limits: None,
            usage: TenantUsage::default(),
        });
        let limit = state.limits.unwrap_or(default).max_memory_bytes;
        let next_mem = state.usage.memory_bytes.saturating_add(bytes);
        if next_mem > limit {
            return Err(AdmissionError::MemoryLimitExceeded {
                tenant_id,
                used: state.usage.memory_bytes,
                requested: bytes,
                limit,
            });
        }
        state.usage.memory_bytes = next_mem;
        Ok(())
    }

    pub fn release_memory(&mut self, tenant_id: TenantId, bytes: u64) {
        if let Some(state) = self.tenants.get_mut(&tenant_id) {
            state.usage.memory_bytes = state.usage.memory_bytes.saturating_sub(bytes);
        }
    }

    pub fn release_conn_slot(&mut self, slot: &mut ConnSlot) {
        let tid = slot.tenant_id;
        if slot.inflight_query {
            self.release_query(tid, slot.reserved_mem_bytes);
            slot.inflight_query = false;
            slot.reserved_mem_bytes = 0;
        } else if slot.reserved_mem_bytes > 0 {
            self.release_memory(tid, slot.reserved_mem_bytes);
            slot.reserved_mem_bytes = 0;
        }
        if slot.admitted {
            self.release_connection(tid);
            slot.admitted = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_and_admission() {
        let mut slab = ConnSlab::new(2, 1024, 1024);
        let key1 = CancelKey {
            process_id: 1,
            secret_key: 111,
        };
        let key2 = CancelKey {
            process_id: 2,
            secret_key: 222,
        };

        let h1 = slab.allocate(10, key1).unwrap();
        let h2 = slab.allocate(11, key2).unwrap();
        assert!(slab.allocate(12, key1).is_none());
        assert_eq!(slab.active_count(), 2);
        assert_eq!(slab.find_by_cancel_key(key2), Some(h2));

        let mut adm = AdmissionController::new(TenantLimits {
            max_connections: 1,
            max_inflight_queries: 1,
            max_memory_bytes: 1024,
        });
        let t1 = TenantId(7);
        adm.admit_connection(t1).unwrap();
        let err = adm.admit_connection(t1).unwrap_err();
        assert_eq!(err.sqlstate(), SqlState::TooManyConnections);
        let mut err_buf = Vec::new();
        err.write_error_response(&mut err_buf);
        assert!(err_buf.windows(6).any(|w| w == b"C53300"));

        let mem_err = adm.admit_query(t1, 2048).unwrap_err();
        assert_eq!(mem_err.sqlstate(), SqlState::OutOfMemory);
        err_buf.clear();
        mem_err.write_error_response(&mut err_buf);
        assert!(err_buf.windows(6).any(|w| w == b"C53200"));

        adm.admit_query(t1, 512).unwrap();
        assert_eq!(
            adm.admit_query(t1, 128).unwrap_err().sqlstate(),
            SqlState::TooManyConnections
        );

        let slot = slab.get_mut(h1).unwrap();
        assert_eq!(slot.identity, SessionIdentityCache::root(0));
        assert_eq!(slot.peer_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        slot.identity.cached_epoch = 99;
        slot.peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        slot.tenant_id = t1;
        slot.admitted = true;
        slot.inflight_query = true;
        slot.reserved_mem_bytes = 512;
        slot.append_read(b"SELECT 1");
        assert_eq!(slot.unread(), b"SELECT 1");
        slot.consume_read(8);
        assert!(slot.unread().is_empty());

        assert!(slab.release_with_admission(h1, &mut adm));
        assert!(slab.get(h1).is_none());
        assert_eq!(adm.usage(t1), TenantUsage::default());

        let h3 = slab.allocate(13, key1).unwrap();
        assert_eq!(h3.index, h1.index);
        assert_ne!(h3.generation, h1.generation);
        assert!(slab.get(h1).is_none());
        let slot3 = slab.get(h3).unwrap();
        assert_eq!(slot3.identity, SessionIdentityCache::root(0));
        assert_eq!(slot3.peer_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
}
