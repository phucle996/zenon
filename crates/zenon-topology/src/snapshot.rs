use std::sync::Arc;

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, CoreId, NamespaceId, Result, TableId, TabletId, ZenonError, encode_shard_tablet_id,
};

use crate::mode::{
    FailureDomain, NamespaceTopology, NodeId, NodeInfo, TabletTopology, TopologyEpoch, TopologyMode,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletRouteEntry {
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub tablet_id: TabletId,
    pub leader: Option<NodeId>,
    pub leader_core: CoreId,
    pub hot_standby: Option<NodeId>,
    pub mode: TopologyMode,
    pub lease_deadline_ns: u64,
    pub epoch: TopologyEpoch,
}

#[derive(Serialize, Deserialize)]
struct SnapshotWire {
    epoch: TopologyEpoch,
    mode: TopologyMode,
    local_node: NodeId,
    nodes: Vec<NodeInfo>,
    tablets: Vec<TabletTopology>,
    #[serde(default)]
    namespaces: Vec<NamespaceTopology>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologySnapshot {
    pub epoch: TopologyEpoch,
    pub mode: TopologyMode,
    pub local_node: NodeId,
    pub nodes: Vec<NodeInfo>,
    pub tablets: HashMap<TabletId, TabletTopology>,
    pub namespaces: HashMap<NamespaceId, NamespaceTopology>,
    pub bucket_routes: HashMap<(TableId, BucketId), Vec<TabletRouteEntry>>,
}

impl TopologySnapshot {
    pub fn build(
        epoch: TopologyEpoch,
        mode: TopologyMode,
        local_node: NodeId,
        nodes: Vec<NodeInfo>,
        tablet_list: Vec<TabletTopology>,
    ) -> Self {
        Self::build_with_namespaces(epoch, mode, local_node, nodes, tablet_list, Vec::new())
    }

    pub fn build_with_namespaces(
        epoch: TopologyEpoch,
        mode: TopologyMode,
        local_node: NodeId,
        mut nodes: Vec<NodeInfo>,
        tablet_list: Vec<TabletTopology>,
        ns_list: Vec<NamespaceTopology>,
    ) -> Self {
        nodes.sort_unstable_by_key(|n| n.id);
        let mut tablets = HashMap::with_capacity(tablet_list.len());
        let mut bucket_routes: HashMap<(TableId, BucketId), Vec<TabletRouteEntry>> = HashMap::new();

        for topo in tablet_list {
            let leader_core = topo
                .leader
                .and_then(|lid| topo.replicas.iter().find(|r| r.node_id == lid))
                .map(|r| r.core_id)
                .unwrap_or(CoreId(0));

            let entry = TabletRouteEntry {
                min_key: topo.min_key.clone(),
                max_key: topo.max_key.clone(),
                tablet_id: topo.tablet_id,
                leader: topo.leader,
                leader_core,
                hot_standby: topo.hot_standby,
                mode: topo.mode,
                lease_deadline_ns: topo.lease_deadline_ns,
                epoch: topo.epoch,
            };
            bucket_routes
                .entry((topo.table_id, topo.bucket_id))
                .or_default()
                .push(entry);
            tablets.insert(topo.tablet_id, topo);
        }

        for entries in bucket_routes.values_mut() {
            entries.sort_unstable_by(|a, b| a.min_key.cmp(&b.min_key));
        }

        let mut namespaces = HashMap::with_capacity(ns_list.len());
        for ns in ns_list {
            namespaces.insert(ns.ns_id, ns);
        }

        Self {
            epoch,
            mode,
            local_node,
            nodes,
            tablets,
            namespaces,
            bucket_routes,
        }
    }

    pub fn standalone(local_node: NodeId, client_addr: String, peer_addr: String) -> Self {
        let node = NodeInfo {
            id: local_node,
            client_addr,
            peer_addr,
            domain: FailureDomain::default(),
            alive: true,
        };
        Self::build(
            TopologyEpoch(1),
            TopologyMode::Standalone,
            local_node,
            vec![node],
            Vec::new(),
        )
    }

    #[inline(never)]
    pub fn route_key(
        &self,
        table_id: TableId,
        bucket_id: BucketId,
        pk: &[u8],
    ) -> Option<&TabletRouteEntry> {
        let entries = self.bucket_routes.get(&(table_id, bucket_id))?;
        if entries.is_empty() {
            return None;
        }
        let idx = entries.partition_point(|e| e.min_key.as_slice() <= pk);
        if idx == 0 {
            return None;
        }
        let entry = &entries[idx - 1];
        if !entry.max_key.is_empty() && pk >= entry.max_key.as_slice() {
            return None;
        }
        Some(entry)
    }

    #[inline]
    pub fn node(&self, node_id: NodeId) -> Option<&NodeInfo> {
        let idx = self.nodes.binary_search_by_key(&node_id, |n| n.id).ok()?;
        Some(&self.nodes[idx])
    }

    #[inline]
    pub fn tablet(&self, tablet_id: TabletId) -> Option<&TabletTopology> {
        self.tablets.get(&tablet_id)
    }

    #[inline]
    pub fn namespace(&self, ns_id: NamespaceId) -> Option<&NamespaceTopology> {
        self.namespaces.get(&ns_id)
    }

    #[inline]
    pub fn shard_tablet(&self, ns_id: NamespaceId, shard_idx: u16) -> Option<&TabletTopology> {
        self.tablets.get(&encode_shard_tablet_id(ns_id, shard_idx))
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        let mut tablets: Vec<TabletTopology> = self.tablets.values().cloned().collect();
        tablets.sort_unstable_by_key(|t| t.tablet_id);
        let mut namespaces: Vec<NamespaceTopology> = self.namespaces.values().cloned().collect();
        namespaces.sort_unstable_by_key(|n| n.ns_id);
        let wire = SnapshotWire {
            epoch: self.epoch,
            mode: self.mode,
            local_node: self.local_node,
            nodes: self.nodes.clone(),
            tablets,
            namespaces,
        };
        serde_json::to_vec(&wire)
            .map_err(|e| ZenonError::InvalidArg(format!("snapshot encode: {e}")))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let wire: SnapshotWire = serde_json::from_slice(bytes)
            .map_err(|e| ZenonError::Corruption(format!("snapshot decode: {e}")))?;
        Ok(Self::build_with_namespaces(
            wire.epoch,
            wire.mode,
            wire.local_node,
            wire.nodes,
            wire.tablets,
            wire.namespaces,
        ))
    }
}

#[derive(Clone)]
pub struct TopologyWatch {
    inner: Arc<ArcSwap<TopologySnapshot>>,
}

impl TopologyWatch {
    pub fn new(initial: TopologySnapshot) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(initial)),
        }
    }

    #[inline]
    pub fn publish(&self, next: Arc<TopologySnapshot>) {
        self.inner.store(next);
    }

    #[inline]
    pub fn current(&self) -> Arc<TopologySnapshot> {
        self.inner.load_full()
    }

    #[inline]
    pub fn epoch(&self) -> TopologyEpoch {
        self.inner.load().epoch
    }

    #[inline]
    pub fn poll_since(&self, last_epoch: TopologyEpoch) -> Option<Arc<TopologySnapshot>> {
        let guard = self.inner.load();
        if guard.epoch > last_epoch {
            Some(Arc::clone(&guard))
        } else {
            None
        }
    }
}
