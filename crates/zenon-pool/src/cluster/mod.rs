pub mod mux;

use std::mem::{align_of, size_of};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use zenon_core::{NamespaceId, Result, ZenonError};
use zenon_topology::{ReplicaRole, TopologyEpoch, TopologyWatch};

use crate::bitmask::{CoreLoadBalancer, DEFAULT_CONN_IDLE_TIMEOUT_MS, DEFAULT_MAX_CONNS_PER_CORE};
use crate::ingress::{CorePool, PeerStreamLease, TenantPermit, TxLease};
use crate::resource::PoolableResource;

pub use mux::{
    MAX_MUX_CONNS_PER_KEY, MAX_STREAMS_PER_CONN, MultiplexedPool, MuxBitmap, MuxSlotGuard,
};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetRole {
    Leader = 0,
    Voter = 1,
    Learner = 2,
}

impl TargetRole {
    #[inline(always)]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Leader),
            1 => Some(Self::Voter),
            2 => Some(Self::Learner),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Eq)]
pub struct ZenonPoolKey {
    pub node_id: u32,
    pub ns_id: u32,
    pub identity_epoch: u32,
    pub core_id: u16,
    pub role: u8,
    _pad: u8,
    pub topology_epoch: u64,
}

const _: () = assert!(size_of::<ZenonPoolKey>() == 24);
const _: () = assert!(align_of::<ZenonPoolKey>() == 8);

impl ZenonPoolKey {
    #[inline(always)]
    const fn words(&self) -> [u64; 3] {
        let w0 = (self.node_id as u64) | ((self.ns_id as u64) << 32);
        let w1 = (self.identity_epoch as u64)
            | ((self.core_id as u64) << 32)
            | ((self.role as u64) << 48);
        [w0, w1, self.topology_epoch]
    }

    #[inline(always)]
    pub const fn new(
        node_id: u32,
        core_id: u16,
        role: TargetRole,
        ns_id: u32,
        identity_epoch: u32,
        topology_epoch: u64,
    ) -> Self {
        Self {
            node_id,
            ns_id,
            identity_epoch,
            core_id,
            role: role as u8,
            _pad: 0,
            topology_epoch,
        }
    }

    #[inline(always)]
    pub const fn with_epoch(mut self, topology_epoch: u64) -> Self {
        self.topology_epoch = topology_epoch;
        self
    }

    #[inline(always)]
    pub const fn target_role(&self) -> Option<TargetRole> {
        TargetRole::from_u8(self.role)
    }

    #[inline(always)]
    pub const fn ns_id(&self) -> NamespaceId {
        NamespaceId(self.ns_id)
    }
}

impl PartialEq for ZenonPoolKey {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        let a = self.words();
        let b = other.words();
        ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2])) == 0
    }
}

impl std::hash::Hash for ZenonPoolKey {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let w = self.words();
        state.write_u64(w[0]);
        state.write_u64(w[1]);
        state.write_u64(w[2]);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolConfig {
    pub max_idle_per_key: usize,
    pub idle_timeout_ms: u64,
    pub max_lifetime_ms: u64,
    pub max_conns_per_namespace: usize,
    pub max_streams_per_conn: u32,
    pub prewarm_per_lane: usize,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_idle_per_key: 32,
            idle_timeout_ms: DEFAULT_CONN_IDLE_TIMEOUT_MS,
            max_lifetime_ms: 300_000,
            max_conns_per_namespace: DEFAULT_MAX_CONNS_PER_CORE,
            max_streams_per_conn: MAX_STREAMS_PER_CONN,
            prewarm_per_lane: 4,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TopologyDrainReport {
    pub old_epoch: TopologyEpoch,
    pub new_epoch: TopologyEpoch,
    pub epoch_advanced: bool,
    pub drained_core_conns: usize,
    pub goaway_mux_conns: usize,
    pub reclaimed_mux_conns: usize,
    pub affected_nodes: usize,
    pub prewarm_targets: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub hits: u64,
    pub misses: u64,
    pub releases: u64,
    pub evictions: u64,
    pub poisoned_drops: u64,
    pub idle_conns: usize,
    pub mux_conns: usize,
    pub mux_active_streams: u32,
}

struct NamespaceQuotaTable {
    entries: RwLock<Vec<(u32, Arc<AtomicU32>)>>,
}

impl NamespaceQuotaTable {
    fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
        }
    }

    fn counter_for(&self, ns_id: u32) -> Arc<AtomicU32> {
        {
            let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
            if let Ok(idx) = guard.binary_search_by_key(&ns_id, |(id, _)| *id) {
                return Arc::clone(&guard[idx].1);
            }
        }
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        match guard.binary_search_by_key(&ns_id, |(id, _)| *id) {
            Ok(idx) => Arc::clone(&guard[idx].1),
            Err(idx) => {
                let counter = Arc::new(AtomicU32::new(0));
                guard.insert(idx, (ns_id, Arc::clone(&counter)));
                counter
            }
        }
    }

    fn try_acquire(&self, ns_id: u32, limit: usize) -> Result<TenantPermit> {
        let cap = limit.min(u32::MAX as usize) as u32;
        let counter = self.counter_for(ns_id);
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return Err(ZenonError::QuotaExceeded(format!(
                    "namespace {ns_id} active connection limit {limit} reached"
                )));
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Ok(TenantPermit::new(counter)),
                Err(actual) => cur = actual,
            }
        }
    }

    fn active_for(&self, ns_id: u32) -> usize {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        match guard.binary_search_by_key(&ns_id, |(id, _)| *id) {
            Ok(idx) => guard[idx].1.load(Ordering::Acquire) as usize,
            Err(_) => 0,
        }
    }
}

pub struct ZenonPoolManager<R: PoolableResource> {
    core: Arc<CorePool<ZenonPoolKey, R>>,
    mux: Arc<MultiplexedPool<ZenonPoolKey, R>>,
    balancer: CoreLoadBalancer,
    config: PoolConfig,
    namespaces: NamespaceQuotaTable,
    last_epoch: AtomicU64,
    identity_epoch: AtomicU64,
}

impl<R: PoolableResource> ZenonPoolManager<R> {
    pub fn new(lane_count: usize, config: PoolConfig) -> Self {
        Self {
            core: Arc::new(CorePool::new(lane_count, config.max_idle_per_key)),
            mux: Arc::new(MultiplexedPool::new(lane_count)),
            balancer: CoreLoadBalancer::new(lane_count, config.max_conns_per_namespace),
            config,
            namespaces: NamespaceQuotaTable::new(),
            last_epoch: AtomicU64::new(0),
            identity_epoch: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub fn core(&self) -> &Arc<CorePool<ZenonPoolKey, R>> {
        &self.core
    }

    #[inline(always)]
    pub fn mux(&self) -> &Arc<MultiplexedPool<ZenonPoolKey, R>> {
        &self.mux
    }

    #[inline(always)]
    pub fn balancer(&self) -> &CoreLoadBalancer {
        &self.balancer
    }

    #[inline(always)]
    pub fn select_lane(&self) -> usize {
        self.balancer.select_least_loaded_lane()
    }

    #[inline(always)]
    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    #[inline(always)]
    pub fn current_epoch(&self) -> TopologyEpoch {
        TopologyEpoch(self.last_epoch.load(Ordering::Acquire))
    }

    #[inline(always)]
    pub fn identity_epoch(&self) -> u64 {
        self.identity_epoch.load(Ordering::Acquire)
    }

    pub fn poison_namespace(&self, ns_id: NamespaceId) -> usize {
        self.core.poison_matching(|k| k.ns_id == ns_id.0)
    }

    pub fn on_identity_epoch_change(&self, new_epoch: u64, affected_ns: Option<u32>) -> usize {
        let prev = self.identity_epoch.fetch_max(new_epoch, Ordering::AcqRel);
        if new_epoch <= prev {
            return 0;
        }
        match affected_ns {
            Some(ns_id) => self.poison_namespace(NamespaceId(ns_id)),
            None => self.core.poison_matching(|_| true),
        }
    }

    #[inline]
    pub fn active_conns_for_namespace(&self, ns_id: NamespaceId) -> usize {
        self.namespaces.active_for(ns_id.0)
    }

    pub fn acquire_tx(
        &self,
        lane: usize,
        key: &ZenonPoolKey,
        now_ms: u64,
    ) -> Result<Option<TxLease<R>>> {
        let permit = self
            .namespaces
            .try_acquire(key.ns_id, self.config.max_conns_per_namespace)?;
        let Some(resource) = self.core.try_acquire(
            lane,
            key,
            now_ms,
            self.config.idle_timeout_ms,
            self.config.max_lifetime_ms,
        ) else {
            return Ok(None);
        };
        Ok(Some(TxLease::with_permit(
            resource,
            *key,
            lane,
            Arc::clone(&self.core),
            now_ms,
            Some(permit),
        )))
    }

    pub fn wrap_tx(
        &self,
        lane: usize,
        key: ZenonPoolKey,
        mut resource: R,
        now_ms: u64,
    ) -> Result<TxLease<R>> {
        let permit = match self
            .namespaces
            .try_acquire(key.ns_id, self.config.max_conns_per_namespace)
        {
            Ok(p) => p,
            Err(e) => {
                resource.close();
                return Err(e);
            }
        };
        self.core.ensure_bucket(lane, key);
        Ok(TxLease::with_permit(
            resource,
            key,
            lane,
            Arc::clone(&self.core),
            now_ms,
            Some(permit),
        ))
    }

    pub fn register_peer_conn(
        &self,
        lane: usize,
        key: ZenonPoolKey,
        resource: R,
        now_ms: u64,
    ) -> Result<u8> {
        self.mux
            .register_conn(
                lane,
                key,
                resource,
                self.config.max_streams_per_conn,
                now_ms,
            )
            .map_err(|mut res| {
                res.close();
                ZenonError::Full(format!(
                    "mux group full or unhealthy for node {}",
                    key.node_id
                ))
            })
    }

    pub fn acquire_peer_stream(
        &self,
        lane: usize,
        key: &ZenonPoolKey,
    ) -> Result<Option<PeerStreamLease<R>>> {
        let permit = self
            .namespaces
            .try_acquire(key.ns_id, self.config.max_conns_per_namespace)?;
        let Some(guard) = self.mux.try_acquire_stream(lane, key) else {
            return Ok(None);
        };
        Ok(Some(PeerStreamLease::with_context(
            guard,
            *key,
            lane,
            Some(Arc::clone(&self.core)),
            Some(permit),
        )))
    }

    #[inline]
    pub fn prewarm_to_lane(&self, lane: usize, key: ZenonPoolKey, resource: R) -> bool {
        self.core.release_to_lane(lane, key, resource)
    }

    #[inline]
    pub fn prewarm_deficit(&self, lane: usize, key: &ZenonPoolKey) -> usize {
        self.core
            .prewarm_deficit(lane, key, self.config.prewarm_per_lane)
    }

    pub fn sweep_lane(&self, lane: usize, now_ms: u64) -> usize {
        let core_evicted = self.core.sweep_idle(
            lane,
            now_ms,
            self.config.idle_timeout_ms,
            self.config.max_lifetime_ms,
        );
        let mux_reclaimed = self.mux.reclaim_draining_lane(lane);
        core_evicted + mux_reclaimed
    }

    pub fn sync_topology(&self, watch: &TopologyWatch) -> TopologyDrainReport {
        let old_epoch = TopologyEpoch(self.last_epoch.load(Ordering::Acquire));
        let Some(snap) = watch.poll_since(old_epoch) else {
            return TopologyDrainReport {
                old_epoch,
                new_epoch: old_epoch,
                ..TopologyDrainReport::default()
            };
        };

        self.last_epoch.store(snap.epoch.0, Ordering::Release);

        let mut alive_nodes: Vec<u32> = Vec::with_capacity(snap.nodes.len());
        let mut dead_nodes: Vec<u32> = Vec::new();
        for node in &snap.nodes {
            if node.alive {
                alive_nodes.push(node.id.0);
            } else {
                dead_nodes.push(node.id.0);
            }
        }
        alive_nodes.sort_unstable();
        dead_nodes.sort_unstable();

        let has_tablets = !snap.tablets.is_empty();
        let mut active_leaders: Vec<u32> = Vec::new();
        let mut primary_leaders: Vec<u32> = Vec::new();
        let mut active_voters: Vec<u32> = Vec::new();
        let mut active_learners: Vec<u32> = Vec::new();

        for topo in snap.tablets.values() {
            let is_ns_shard = zenon_core::decode_shard_tablet_id(topo.tablet_id).is_some();
            if let Some(lid) = topo.leader
                && alive_nodes.binary_search(&lid.0).is_ok()
            {
                active_leaders.push(lid.0);
                if !is_ns_shard {
                    primary_leaders.push(lid.0);
                }
            }
            for rep in &topo.replicas {
                if alive_nodes.binary_search(&rep.node_id.0).is_err() {
                    continue;
                }
                match rep.role {
                    ReplicaRole::Voter | ReplicaRole::HotStandby => {
                        active_voters.push(rep.node_id.0);
                    }
                    ReplicaRole::Learner | ReplicaRole::Spare => {
                        active_learners.push(rep.node_id.0);
                    }
                }
            }
        }
        active_leaders.sort_unstable();
        active_leaders.dedup();
        primary_leaders.sort_unstable();
        primary_leaders.dedup();
        active_voters.sort_unstable();
        active_voters.dedup();
        active_learners.sort_unstable();
        active_learners.dedup();
        let effective_leaders = if !primary_leaders.is_empty() {
            &primary_leaders
        } else {
            &active_leaders
        };

        let is_stale_key = |k: &ZenonPoolKey| -> bool {
            if alive_nodes.binary_search(&k.node_id).is_err() {
                return true;
            }
            if !has_tablets {
                return false;
            }
            match TargetRole::from_u8(k.role) {
                Some(TargetRole::Leader) => effective_leaders.binary_search(&k.node_id).is_err(),
                Some(TargetRole::Voter) => active_voters.binary_search(&k.node_id).is_err(),
                Some(TargetRole::Learner) => active_learners.binary_search(&k.node_id).is_err(),
                None => true,
            }
        };

        let drained_core_conns = self.core.mark_goaway_matching(is_stale_key);
        let goaway_mux_conns = self.mux.mark_goaway_by_predicate(is_stale_key);
        let reclaimed_mux_conns = self.mux.reclaim_draining();

        let mut affected_nodes = dead_nodes.len();
        if has_tablets {
            for &nid in &alive_nodes {
                if active_leaders.binary_search(&nid).is_err() {
                    affected_nodes += 1;
                }
            }
        }

        TopologyDrainReport {
            old_epoch,
            new_epoch: snap.epoch,
            epoch_advanced: true,
            drained_core_conns,
            goaway_mux_conns,
            reclaimed_mux_conns,
            affected_nodes,
            prewarm_targets: active_leaders.len(),
        }
    }

    pub fn stats(&self) -> PoolStats {
        let mut stats = PoolStats {
            idle_conns: self.core.total_idle(),
            mux_conns: self.mux.total_connections(),
            mux_active_streams: self.mux.total_active_streams(),
            ..PoolStats::default()
        };
        for lane in self.core.all_lanes() {
            let s = lane.metrics_snapshot();
            stats.hits += s.hits;
            stats.misses += s.misses;
            stats.releases += s.releases;
            stats.evictions += s.evictions;
            stats.poisoned_drops += s.poisoned_drops;
        }
        stats
    }
}
