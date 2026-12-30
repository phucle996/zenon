use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use zenon_core::{NamespaceId, ShardLaneLut, encode_shard_tablet_id};
use zenon_engine::ReadSnapshot;
use zenon_raft::TopologySnapshot;
use zenon_transport::{
    MetaBoxRoute, MetaNodeInfo, MetaShardInfo, MetaTableRoute, MetadataRespPayload,
};

#[repr(align(64))]
struct AlignedEpoch(AtomicU64);

pub(crate) struct SnapshotPublisher {
    epoch: AlignedEpoch,
    snapshot: ArcSwap<ReadSnapshot>,
}

impl SnapshotPublisher {
    pub(crate) fn new(initial: ReadSnapshot) -> Self {
        Self {
            epoch: AlignedEpoch(AtomicU64::new(1)),
            snapshot: ArcSwap::from_pointee(initial),
        }
    }

    #[inline]
    pub(crate) fn publish(&self, snap: Arc<ReadSnapshot>) {
        self.snapshot.store(snap);
        self.epoch.0.fetch_add(1, Ordering::Release);
    }

    #[inline(always)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.0.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<ReadSnapshot>> {
        self.snapshot.load()
    }

    #[inline]
    pub(crate) fn load_full(&self) -> Arc<ReadSnapshot> {
        self.snapshot.load_full()
    }
}

const MAX_METADATA_CACHE_ENTRIES: usize = 1024;

pub(crate) struct WorkerSnapshotCache {
    cached_epoch: u64,
    cached: Arc<ReadSnapshot>,
    metadata_wire_cache: HashMap<u32, (u64, u64, Vec<u8>)>,
}

impl WorkerSnapshotCache {
    pub(crate) fn new(publisher: &SnapshotPublisher) -> Self {
        let ep = publisher.epoch();
        let snap = publisher.load_full();
        Self {
            cached_epoch: ep,
            cached: snap,
            metadata_wire_cache: HashMap::new(),
        }
    }

    #[inline(always)]
    pub(crate) fn sync(&mut self, publisher: &SnapshotPublisher) {
        let ep = publisher.epoch();
        if ep != self.cached_epoch {
            self.refresh_cold(publisher);
        }
    }

    #[inline(always)]
    pub(crate) fn current(&self) -> &ReadSnapshot {
        &self.cached
    }

    pub(crate) fn get_or_encode_metadata(
        &mut self,
        ns_id: NamespaceId,
        topo: &TopologySnapshot,
        writer_cores: usize,
    ) -> &[u8] {
        let topo_ep = topo.epoch.0;
        let snap_ep = self.cached.epoch;
        let hit = self
            .metadata_wire_cache
            .get(&ns_id.0)
            .is_some_and(|(te, se, _)| *te == topo_ep && *se == snap_ep);
        if !hit {
            if self.metadata_wire_cache.len() >= MAX_METADATA_CACHE_ENTRIES {
                self.metadata_wire_cache.clear();
            }
            let encoded = build_metadata_wire_payload(ns_id, &self.cached, topo, writer_cores);
            self.metadata_wire_cache
                .insert(ns_id.0, (topo_ep, snap_ep, encoded));
        }
        &self.metadata_wire_cache[&ns_id.0].2
    }

    #[cold]
    #[inline(never)]
    fn refresh_cold(&mut self, publisher: &SnapshotPublisher) {
        let ep = publisher.epoch();
        self.cached = publisher.load_full();
        self.cached_epoch = ep;
    }
}

fn build_metadata_wire_payload(
    ns_id: NamespaceId,
    rsnap: &ReadSnapshot,
    topo: &TopologySnapshot,
    writer_cores: usize,
) -> Vec<u8> {
    let lut = ShardLaneLut::new(writer_cores.max(1));
    let nodes: Vec<MetaNodeInfo> = topo
        .nodes
        .iter()
        .map(|n| MetaNodeInfo {
            node_id: n.id.0,
            alive: n.alive,
            client_addr: n.client_addr.clone(),
        })
        .collect();

    let (shards_count, replicas, shards) = if let Some(ns_topo) = topo.namespace(ns_id) {
        let mut svec = Vec::with_capacity(ns_topo.shards as usize);
        for s in 0..ns_topo.shards {
            let tid = encode_shard_tablet_id(ns_id, s);
            let (leader_node, reps) = match topo.tablet(tid) {
                Some(t) => (
                    t.leader.map_or(0, |id| id.0),
                    t.replicas.iter().map(|r| r.node_id.0).collect(),
                ),
                None => (topo.local_node.0, vec![topo.local_node.0]),
            };
            svec.push(MetaShardInfo {
                shard_idx: s,
                leader_node,
                writer_lane: lut.lane_for_shard(s) as u8,
                replicas: reps,
            });
        }
        (ns_topo.shards, ns_topo.replicas, svec)
    } else {
        let leader = topo
            .tablet(crate::cluster::DATA_TABLET_ID)
            .and_then(|t| t.leader)
            .unwrap_or(topo.local_node);
        let reps: Vec<u32> = topo
            .tablet(crate::cluster::DATA_TABLET_ID)
            .map(|t| t.replicas.iter().map(|r| r.node_id.0).collect())
            .unwrap_or_else(|| vec![leader.0]);
        let rf = reps.len().max(1) as u16;
        (
            1u16,
            rf,
            vec![MetaShardInfo {
                shard_idx: 0,
                leader_node: leader.0,
                writer_lane: 0,
                replicas: reps,
            }],
        )
    };

    let mut tables: Vec<MetaTableRoute> = rsnap
        .schemas
        .values()
        .filter(|s| s.tenant_id == ns_id)
        .map(|s| MetaTableRoute {
            table_id: s.id.0,
            name: s.name.clone(),
            part_cols: s.layout.partition_cols.clone(),
            part_key_is_single_i64: s.part_key_is_single_i64(),
            seq_owner_shard: s.seq_owner_shard(shards_count),
        })
        .collect();
    tables.sort_unstable_by_key(|t| t.table_id);

    let mut boxes: Vec<MetaBoxRoute> = rsnap
        .boxes
        .iter()
        .filter(|b| b.ns_id == ns_id)
        .map(|b| MetaBoxRoute {
            box_id: b.id.0,
            name: b.name.clone(),
            home_shard: b.home_shard(shards_count),
        })
        .collect();
    boxes.sort_unstable_by_key(|b| b.box_id);

    let payload = MetadataRespPayload {
        topology_epoch: topo.epoch.0,
        ns_id: ns_id.0,
        shards_count,
        replicas,
        nodes,
        shards,
        tables,
        boxes,
    };
    let mut out = Vec::with_capacity(256);
    let _ = payload.encode(&mut out);
    out
}
