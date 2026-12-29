pub mod bitmask;
pub mod cluster;
pub mod ingress;
pub mod resource;
pub mod slab;

pub use bitmask::{
    CLUSTER_SLOT_IDX, ConnBitmask, CoreLoadBalancer, DEFAULT_CONN_IDLE_TIMEOUT_MS,
    DEFAULT_MAX_CONNS_PER_CORE, HARD_MAX_CONNS_PER_CORE,
};
pub use cluster::{
    MAX_MUX_CONNS_PER_KEY, MAX_STREAMS_PER_CONN, MultiplexedPool, MuxBitmap, MuxSlotGuard,
    PoolConfig, PoolStats, TargetRole, TopologyDrainReport, ZenonPoolKey, ZenonPoolManager,
};
pub use ingress::{
    CoreLane, CorePool, LaneMetrics, LaneMetricsSnapshot, MAX_CONNS_PER_BUCKET, PeerStreamLease,
    TxLease, current_thread_lane, set_current_thread_lane,
};
pub use resource::PoolableResource;
pub use slab::{PageAlignedSlab, SLAB_PAGE_SIZE};

#[cfg(test)]
mod tests {
    use std::mem::{align_of, offset_of, size_of};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use zenon_core::{BucketId, CoreId, NamespaceId, TableId, TabletId, ZenonError};
    use zenon_topology::{
        FailureDomain, NodeId, NodeInfo, ReplicaDesc, ReplicaRole, TabletTopology, TopologyEpoch,
        TopologyMode, TopologySnapshot, TopologyWatch,
    };

    use super::*;

    #[derive(Debug)]
    struct MockConn {
        id: u32,
        healthy: AtomicBool,
        tx_clean: AtomicBool,
        reset_ok: AtomicBool,
        closed: Arc<AtomicBool>,
        close_count: Arc<AtomicU32>,
        created_ms: u64,
        last_used_ms: u64,
    }

    impl MockConn {
        fn new(id: u32, now_ms: u64) -> (Self, Arc<AtomicBool>, Arc<AtomicU32>) {
            let closed = Arc::new(AtomicBool::new(false));
            let close_count = Arc::new(AtomicU32::new(0));
            let conn = Self {
                id,
                healthy: AtomicBool::new(true),
                tx_clean: AtomicBool::new(true),
                reset_ok: AtomicBool::new(true),
                closed: Arc::clone(&closed),
                close_count: Arc::clone(&close_count),
                created_ms: now_ms,
                last_used_ms: now_ms,
            };
            (conn, closed, close_count)
        }
    }

    impl PoolableResource for MockConn {
        fn is_healthy(&self) -> bool {
            self.healthy.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
        }

        fn is_tx_clean(&self) -> bool {
            self.tx_clean.load(Ordering::Acquire)
        }

        fn reset_session(&mut self) -> bool {
            self.reset_ok.load(Ordering::Acquire)
        }

        fn close(&mut self) {
            self.healthy.store(false, Ordering::Release);
            if !self.closed.swap(true, Ordering::AcqRel) {
                self.close_count.fetch_add(1, Ordering::AcqRel);
            }
        }

        fn created_at_ms(&self) -> u64 {
            self.created_ms
        }

        fn last_used_at_ms(&self) -> u64 {
            self.last_used_ms
        }

        fn touch_at_ms(&mut self, now_ms: u64) {
            self.last_used_ms = now_ms;
        }
    }

    fn mk_node(id: u32, alive: bool) -> NodeInfo {
        NodeInfo {
            id: NodeId(id),
            client_addr: format!("10.0.0.{id}:5432"),
            peer_addr: format!("10.0.0.{id}:9432"),
            domain: FailureDomain::default(),
            alive,
        }
    }

    /// Verifies L1d ConnBitmask reserves bit 0 for cluster conn, allocates multi-u64 ingress slots from bit 1, and CoreLoadBalancer enforces per-core balance.
    #[test]
    fn bitmask_cluster_bit0_and_balance() {
        let mut bm = ConnBitmask::new(130);
        assert_eq!(bm.word_count(), 3);
        bm.set_cluster_active(true);
        assert!(bm.is_cluster_active());
        assert!(bm.is_active(CLUSTER_SLOT_IDX));
        assert!(!bm.free_ingress_slot(CLUSTER_SLOT_IDX));

        let mut allocated = Vec::new();
        while let Some(slot) = bm.alloc_ingress_slot() {
            assert_ne!(slot, CLUSTER_SLOT_IDX);
            allocated.push(slot);
        }
        assert_eq!(allocated.len(), 129);
        assert_eq!(allocated[0], 1);
        assert_eq!(allocated[128], 129);

        assert!(bm.free_ingress_slot(64));
        assert_eq!(bm.alloc_ingress_slot(), Some(64));

        let mut seen = Vec::new();
        bm.for_each_ingress_active(|s| seen.push(s));
        assert_eq!(seen.len(), 129);
        assert!(!seen.contains(&0));

        let lb = CoreLoadBalancer::new(4, DEFAULT_MAX_CONNS_PER_CORE);
        lb.set_core_active(0, 40);
        lb.set_core_active(1, 5);
        lb.set_core_active(2, 12);
        lb.set_core_active(3, 18);
        assert_eq!(lb.select_least_loaded_lane(), 1);
        assert!(!lb.core_within_balance_budget(0, 40));
        assert!(lb.core_within_balance_budget(1, 5));
    }

    /// Verifies 24B ZenonPoolKey layout (without PoolMode/db_id) and 4 KiB PageAlignedSlab growth.
    #[test]
    fn key_layout_and_slab_alignment() {
        assert_eq!(size_of::<ZenonPoolKey>(), 24);
        assert_eq!(align_of::<ZenonPoolKey>(), 8);
        assert_eq!(TargetRole::Leader as u8, 0);
        assert_eq!(TargetRole::Voter as u8, 1);
        assert_eq!(TargetRole::Learner as u8, 2);

        let key = ZenonPoolKey::new(7, 2, TargetRole::Leader, 10, 20, 3);
        assert_eq!(key.target_role(), Some(TargetRole::Leader));
        assert_eq!(key.ns_id(), NamespaceId(10));
        assert_eq!(key.identity_epoch, 20);
        assert_eq!(key.with_epoch(9).topology_epoch, 9);

        let mut slab = PageAlignedSlab::<ZenonPoolKey>::with_pages(1);
        assert_eq!(slab.page_count(), 1);
        assert_eq!(slab.byte_len(), SLAB_PAGE_SIZE);
        assert_eq!((slab.as_ptr() as usize) % SLAB_PAGE_SIZE, 0);
        let init_cap = slab.capacity();
        assert_eq!(init_cap, 4096 / 24);

        for i in 0..=init_cap {
            slab.push(ZenonPoolKey::new(i as u32, 0, TargetRole::Voter, 1, 1, 1));
        }
        assert_eq!(slab.page_count(), 2);
        assert_eq!((slab.as_ptr() as usize) % SLAB_PAGE_SIZE, 0);
        assert_eq!(slab.len(), init_cap + 1);

        let removed = slab.swap_remove(0).unwrap();
        assert_eq!(removed.node_id, 0);
        assert_eq!(slab.as_slice()[0].node_id, init_cap as u32);
    }

    /// Verifies per-core tzcnt slot acquire, 15s idle sweep, and node goaway draining.
    #[test]
    fn core_lane_tzcnt_acquire_and_shadow_sweep() {
        set_current_thread_lane(3);
        assert_eq!(current_thread_lane(), 3);

        let pool = CorePool::<ZenonPoolKey, MockConn>::new(4, 8);
        let key = ZenonPoolKey::new(1, 0, TargetRole::Leader, 1, 1, 1);

        assert_eq!(pool.prewarm_deficit(3, &key, 4), 4);
        assert!(
            pool.try_acquire(3, &key, 1_000, DEFAULT_CONN_IDLE_TIMEOUT_MS, 60_000)
                .is_none()
        );
        assert_eq!(pool.lane(3).metrics_snapshot().misses, 1);

        let (c1, closed1, _) = MockConn::new(101, 1_000);
        let (c2, closed2, _) = MockConn::new(102, 1_000);
        let (c3, closed3, _) = MockConn::new(103, 1_000);
        assert!(pool.release_to_lane(3, key, c1));
        assert!(pool.release_to_lane(3, key, c2));
        assert!(pool.release_to_lane(3, key, c3));
        assert_eq!(pool.prewarm_deficit(3, &key, 4), 1);

        let got = pool
            .try_acquire(3, &key, 5_000, DEFAULT_CONN_IDLE_TIMEOUT_MS, 60_000)
            .unwrap();
        assert_eq!(got.id, 101);
        assert_eq!(got.last_used_at_ms(), 5_000);
        assert_eq!(pool.lane(3).metrics_snapshot().hits, 1);
        assert!(pool.release_to_lane(3, key, got));

        let evicted = pool.sweep_idle(3, 17_000, DEFAULT_CONN_IDLE_TIMEOUT_MS, 60_000);
        assert_eq!(evicted, 2);
        assert!(closed2.load(Ordering::Acquire));
        assert!(closed3.load(Ordering::Acquire));
        assert!(!closed1.load(Ordering::Acquire));
        assert_eq!(pool.idle_for_key(3, &key), 1);

        let drained = pool.mark_goaway_for_node(1);
        assert_eq!(drained, 1);
        assert!(closed1.load(Ordering::Acquire));
        assert_eq!(pool.prewarm_deficit(3, &key, 4), 0);
    }

    /// Verifies dirty/poisoned TxLease and PeerStreamLease never return contaminated conns to pool.
    #[test]
    fn dirty_tx_drop_guard_never_leaks_poisoned_conn() {
        let pool = Arc::new(CorePool::<ZenonPoolKey, MockConn>::new(2, 4));
        let key = ZenonPoolKey::new(2, 0, TargetRole::Leader, 5, 1, 1);

        let (c_dirty, closed_dirty, close_cnt_dirty) = MockConn::new(1, 1_000);
        {
            let mut lease = TxLease::new(c_dirty, key, 0, Arc::clone(&pool), 1_100);
            lease.mark_in_tx();
        }
        assert!(closed_dirty.load(Ordering::Acquire));
        assert_eq!(close_cnt_dirty.load(Ordering::Acquire), 1);
        assert_eq!(pool.idle_for_key(0, &key), 0);
        assert_eq!(pool.lane(0).metrics_snapshot().poisoned_drops, 1);

        let (c_clean, closed_clean, _) = MockConn::new(2, 1_000);
        {
            let mut lease = TxLease::new(c_clean, key, 0, Arc::clone(&pool), 1_200);
            lease.mark_in_tx();
            lease.mark_tx_clean();
            lease.set_release_time_ms(1_250);
        }
        assert!(!closed_clean.load(Ordering::Acquire));
        assert_eq!(pool.idle_for_key(0, &key), 1);
        let reused = pool
            .try_acquire(0, &key, 1_300, DEFAULT_CONN_IDLE_TIMEOUT_MS, 60_000)
            .unwrap();
        assert_eq!(reused.id, 2);
        assert_eq!(reused.last_used_at_ms(), 1_300);

        let mgr = ZenonPoolManager::<MockConn>::new(2, PoolConfig::default());
        assert_eq!(mgr.config().idle_timeout_ms, DEFAULT_CONN_IDLE_TIMEOUT_MS);
        let (c_peer, closed_peer, _) = MockConn::new(4, 1_000);
        mgr.register_peer_conn(0, key, c_peer, 1_000).unwrap();
        {
            let mut peer_lease = mgr.acquire_peer_stream(0, &key).unwrap().unwrap();
            peer_lease.mark_poisoned();
        }
        assert!(mgr.acquire_peer_stream(0, &key).unwrap().is_none());
        assert_eq!(mgr.sweep_lane(0, 1_500), 1);
        assert!(closed_peer.load(Ordering::Acquire));
        assert_eq!(mgr.stats().poisoned_drops, 1);
    }

    /// Verifies lock-free 64-stream MuxBitmap allocation, release, and goaway drain.
    #[test]
    fn mux_bitmap_lock_free_stream_acquire_and_goaway() {
        assert_eq!(offset_of!(MuxBitmap, stream_free_masks), 64);
        assert_eq!(size_of::<MuxBitmap>(), 64 + 64 * 8);
        assert_eq!(align_of::<MuxBitmap>(), 64);

        let mux = MultiplexedPool::<ZenonPoolKey, MockConn>::new(2);
        let key = ZenonPoolKey::new(3, 0, TargetRole::Voter, 1, 1, 1);
        let (conn, closed, _) = MockConn::new(77, 1_000);
        let idx = mux.register_conn(0, key, conn, 2, 1_000).unwrap();
        assert_eq!(idx, 0);

        let s0 = mux.try_acquire_stream(0, &key).unwrap();
        let s1 = mux.try_acquire_stream(0, &key).unwrap();
        assert_eq!(s0.conn_idx, 0);
        assert_eq!(s0.stream_idx, 0);
        assert_eq!(s1.stream_idx, 1);
        assert_eq!(s0.active_streams(), 2);
        assert!(mux.try_acquire_stream(0, &key).is_none());

        mux.release_stream(s0);
        assert_eq!(s1.active_streams(), 1);
        let s2 = mux.try_acquire_stream(0, &key).unwrap();
        assert_eq!(s2.stream_idx, 0);

        let marked = mux.mark_goaway_by_predicate(|k| k.node_id == 3);
        assert_eq!(marked, 1);
        assert_eq!(mux.goaway_mask_for_key(0, &key), 1);
        assert_eq!(mux.avail_mask_for_key(0, &key), 0);
        assert!(mux.try_acquire_stream(0, &key).is_none());
        assert_eq!(mux.reclaim_draining(), 0);
        assert!(!closed.load(Ordering::Acquire));

        drop(s1);
        drop(s2);
        assert_eq!(mux.reclaim_draining(), 1);
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(mux.total_connections(), 0);
    }

    /// Verifies TopologyWatch failover drains stale leader conns and enforces per-namespace quota.
    #[test]
    fn topology_watch_failover_proactive_drain_and_ns_quota() {
        let cfg = PoolConfig {
            max_idle_per_key: 8,
            idle_timeout_ms: DEFAULT_CONN_IDLE_TIMEOUT_MS,
            max_lifetime_ms: 60_000,
            max_conns_per_namespace: 2,
            max_streams_per_conn: 4,
            prewarm_per_lane: 3,
        };
        let mgr = ZenonPoolManager::<MockConn>::new(2, cfg);

        let t1 = TabletTopology {
            tablet_id: TabletId(1),
            table_id: TableId(1),
            bucket_id: BucketId(0),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Quorum,
            leader: Some(NodeId(1)),
            hot_standby: Some(NodeId(2)),
            replicas: vec![
                ReplicaDesc {
                    node_id: NodeId(1),
                    core_id: CoreId(0),
                    role: ReplicaRole::Voter,
                },
                ReplicaDesc {
                    node_id: NodeId(2),
                    core_id: CoreId(0),
                    role: ReplicaRole::HotStandby,
                },
                ReplicaDesc {
                    node_id: NodeId(3),
                    core_id: CoreId(0),
                    role: ReplicaRole::Voter,
                },
            ],
            lease_deadline_ns: 0,
            epoch: TopologyEpoch(1),
        };
        let snap1 = TopologySnapshot::build(
            TopologyEpoch(1),
            TopologyMode::Quorum,
            NodeId(1),
            vec![mk_node(1, true), mk_node(2, true), mk_node(3, true)],
            vec![t1.clone()],
        );
        let watch = TopologyWatch::new(snap1);
        let r1 = mgr.sync_topology(&watch);
        assert!(r1.epoch_advanced);
        assert_eq!(r1.new_epoch, TopologyEpoch(1));

        let k_leader1 = ZenonPoolKey::new(1, 0, TargetRole::Leader, 9, 1, 1);
        let k_voter3 = ZenonPoolKey::new(3, 0, TargetRole::Voter, 9, 1, 1);
        let (c_l1, closed_l1, _) = MockConn::new(11, 1_000);
        let (c_v3, closed_v3, _) = MockConn::new(33, 1_000);
        let (c_mux1, closed_mux1, _) = MockConn::new(44, 1_000);

        assert!(mgr.prewarm_to_lane(0, k_leader1, c_l1));
        assert!(mgr.prewarm_to_lane(0, k_voter3, c_v3));
        mgr.register_peer_conn(0, k_leader1, c_mux1, 1_000).unwrap();

        let l_a = mgr.acquire_tx(0, &k_voter3, 1_100).unwrap().unwrap();
        let (c_extra, _, _) = MockConn::new(55, 1_100);
        let l_b = mgr.wrap_tx(0, k_voter3, c_extra, 1_100).unwrap();
        assert_eq!(mgr.active_conns_for_namespace(NamespaceId(9)), 2);
        assert!(matches!(
            mgr.acquire_tx(0, &k_leader1, 1_100),
            Err(ZenonError::QuotaExceeded(_))
        ));
        drop(l_a);
        drop(l_b);
        assert_eq!(mgr.active_conns_for_namespace(NamespaceId(9)), 0);

        let mut t2 = t1;
        t2.leader = Some(NodeId(2));
        t2.hot_standby = Some(NodeId(3));
        t2.epoch = TopologyEpoch(2);
        let snap2 = TopologySnapshot::build(
            TopologyEpoch(2),
            TopologyMode::Quorum,
            NodeId(2),
            vec![mk_node(1, false), mk_node(2, true), mk_node(3, true)],
            vec![t2],
        );
        watch.publish(Arc::new(snap2));

        let r2 = mgr.sync_topology(&watch);
        assert!(r2.epoch_advanced);
        assert_eq!(r2.old_epoch, TopologyEpoch(1));
        assert_eq!(r2.new_epoch, TopologyEpoch(2));
        assert_eq!(r2.drained_core_conns, 1);
        assert_eq!(r2.goaway_mux_conns, 1);
        assert_eq!(r2.reclaimed_mux_conns, 1);
        assert_eq!(r2.prewarm_targets, 1);

        assert!(closed_l1.load(Ordering::Acquire));
        assert!(closed_mux1.load(Ordering::Acquire));
        assert!(!closed_v3.load(Ordering::Acquire));
        assert!(mgr.acquire_tx(0, &k_leader1, 1_200).unwrap().is_none());
        assert!(mgr.acquire_tx(0, &k_voter3, 1_200).unwrap().is_some());

        let k_leader2 = ZenonPoolKey::new(2, 0, TargetRole::Leader, 9, 1, 2);
        assert_eq!(mgr.prewarm_deficit(0, &k_leader2), 3);
    }

    /// Verifies identity epoch advance poisons idle conns for the affected namespace or globally.
    #[test]
    fn identity_epoch_poison_evicts_idle_conns() {
        let mgr = ZenonPoolManager::<MockConn>::new(2, PoolConfig::default());
        let k_t1 = ZenonPoolKey::new(1, 0, TargetRole::Leader, 10, 1, 1);
        let k_t2 = ZenonPoolKey::new(1, 0, TargetRole::Leader, 20, 1, 1);

        let (c1a, closed_1a, _) = MockConn::new(1, 1_000);
        let (c1b, closed_1b, _) = MockConn::new(2, 1_000);
        let (c2a, closed_2a, _) = MockConn::new(3, 1_000);
        assert!(mgr.prewarm_to_lane(0, k_t1, c1a));
        assert!(mgr.prewarm_to_lane(1, k_t1, c1b));
        assert!(mgr.prewarm_to_lane(0, k_t2, c2a));

        assert_eq!(mgr.identity_epoch(), 0);
        assert_eq!(mgr.on_identity_epoch_change(1, Some(10)), 2);
        assert_eq!(mgr.identity_epoch(), 1);
        assert!(closed_1a.load(Ordering::Acquire));
        assert!(closed_1b.load(Ordering::Acquire));
        assert!(!closed_2a.load(Ordering::Acquire));
        assert_eq!(mgr.stats().poisoned_drops, 2);
        assert_eq!(mgr.stats().idle_conns, 1);

        assert_eq!(mgr.on_identity_epoch_change(1, None), 0);
        assert!(!closed_2a.load(Ordering::Acquire));

        let (c1_fresh, closed_1f, _) = MockConn::new(4, 1_100);
        assert!(mgr.prewarm_to_lane(0, k_t1, c1_fresh));
        assert_eq!(mgr.on_identity_epoch_change(2, None), 2);
        assert_eq!(mgr.identity_epoch(), 2);
        assert!(closed_2a.load(Ordering::Acquire));
        assert!(closed_1f.load(Ordering::Acquire));
        assert_eq!(mgr.stats().poisoned_drops, 4);
        assert_eq!(mgr.stats().idle_conns, 0);
    }
}
