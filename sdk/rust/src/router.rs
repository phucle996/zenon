use std::collections::HashMap;

use zenon_core::{
    Result, ZenonError, fast_range_u16, shard_for_bytes, shard_for_u64, wyhash_u64,
};
use zenon_transport::{MetaBoxRoute, MetaTableRoute, MetadataRespPayload};

pub const NODE_BACKOFF_BASE_MS: u64 = 50;
pub const NODE_BACKOFF_CAP_MS: u64 = 5_000;
pub const SHARD_BACKOFF_BASE_MS: u64 = 100;
pub const SHARD_BACKOFF_CAP_MS: u64 = 5_000;

#[inline]
pub fn backoff_with_full_jitter_ms(base_ms: u64, cap_ms: u64, attempt: u32, jitter_seed: u64) -> u64 {
    let shift = attempt.min(10);
    let exp = base_ms.saturating_mul(1u64 << shift).min(cap_ms).max(1);
    let rnd = wyhash_u64(jitter_seed ^ (attempt as u64));
    let jitter = (((rnd as u128) * (exp as u128)) >> 64) as u64;
    jitter.max(1)
}

#[derive(Debug, Clone)]
pub struct NodeRouteSlot {
    pub node_id: u32,
    pub addr: String,
    pub alive: bool,
    pub backoff_until_ms: u64,
    pub fail_count: u32,
}

#[derive(Debug, Clone)]
pub struct ShardRouteSlot {
    pub shard_idx: u16,
    pub leader_node_idx: Option<usize>,
    pub writer_lane: u8,
    pub replica_node_idxs: Vec<usize>,
    pub circuit_open_until_ms: u64,
    pub fail_count: u32,
}

#[derive(Debug, Clone)]
pub struct ClusterRouter {
    pub topology_epoch: u64,
    pub ns_id: u32,
    pub shards_count: u16,
    pub replicas: u16,
    pub seed_addrs: Vec<String>,
    pub nodes: Vec<NodeRouteSlot>,
    pub shards: Vec<ShardRouteSlot>,
    pub tables_by_name: HashMap<String, MetaTableRoute>,
    pub boxes_by_name: HashMap<String, MetaBoxRoute>,
    jitter_counter: u64,
}

impl ClusterRouter {
    pub fn from_seeds(seed_addrs: Vec<String>) -> Self {
        let mut nodes = Vec::with_capacity(seed_addrs.len());
        for (i, addr) in seed_addrs.iter().enumerate() {
            nodes.push(NodeRouteSlot {
                node_id: (i as u32) + 1,
                addr: addr.clone(),
                alive: true,
                backoff_until_ms: 0,
                fail_count: 0,
            });
        }
        Self {
            topology_epoch: 0,
            ns_id: 0,
            shards_count: 1,
            replicas: 1,
            seed_addrs,
            nodes,
            shards: Vec::new(),
            tables_by_name: HashMap::new(),
            boxes_by_name: HashMap::new(),
            jitter_counter: 1,
        }
    }

    pub fn apply_metadata(&mut self, meta: MetadataRespPayload, now_ms: u64) {
        let mut prev_node_health: HashMap<String, (u64, u32)> = HashMap::new();
        for n in &self.nodes {
            if n.backoff_until_ms > now_ms {
                prev_node_health.insert(n.addr.clone(), (n.backoff_until_ms, n.fail_count));
            }
        }
        let mut prev_shard_health: HashMap<u16, (u64, u32)> = HashMap::new();
        for s in &self.shards {
            if s.circuit_open_until_ms > now_ms {
                prev_shard_health.insert(s.shard_idx, (s.circuit_open_until_ms, s.fail_count));
            }
        }

        let mut node_idx_by_id: HashMap<u32, usize> = HashMap::with_capacity(meta.nodes.len());
        let mut new_nodes = Vec::with_capacity(meta.nodes.len());
        for (idx, n) in meta.nodes.into_iter().enumerate() {
            let (backoff_until_ms, fail_count) = prev_node_health
                .get(&n.client_addr)
                .copied()
                .unwrap_or((0, 0));
            node_idx_by_id.insert(n.node_id, idx);
            new_nodes.push(NodeRouteSlot {
                node_id: n.node_id,
                addr: n.client_addr,
                alive: n.alive,
                backoff_until_ms,
                fail_count,
            });
        }

        let mut new_shards = Vec::with_capacity(meta.shards.len());
        for s in meta.shards {
            let leader_node_idx = node_idx_by_id.get(&s.leader_node).copied();
            let replica_node_idxs: Vec<usize> = s
                .replicas
                .iter()
                .filter_map(|rid| node_idx_by_id.get(rid).copied())
                .collect();
            let (circuit_open_until_ms, fail_count) = if leader_node_idx.is_some() {
                (0, 0)
            } else {
                prev_shard_health
                    .get(&s.shard_idx)
                    .copied()
                    .unwrap_or((0, 0))
            };
            new_shards.push(ShardRouteSlot {
                shard_idx: s.shard_idx,
                leader_node_idx,
                writer_lane: s.writer_lane,
                replica_node_idxs,
                circuit_open_until_ms,
                fail_count,
            });
        }
        new_shards.sort_unstable_by_key(|s| s.shard_idx);

        self.topology_epoch = meta.topology_epoch;
        self.ns_id = meta.ns_id;
        self.shards_count = meta.shards_count.max(1);
        self.replicas = meta.replicas.max(1);
        if !new_nodes.is_empty() {
            self.nodes = new_nodes;
        }
        self.shards = new_shards;
        self.tables_by_name.clear();
        for t in meta.tables {
            self.tables_by_name.insert(t.name.to_ascii_lowercase(), t);
        }
        self.boxes_by_name.clear();
        for b in meta.boxes {
            self.boxes_by_name.insert(b.name.to_ascii_lowercase(), b);
        }
    }

    pub fn mark_node_failed(&mut self, addr: &str, now_ms: u64) -> u64 {
        self.jitter_counter = self.jitter_counter.wrapping_add(1);
        let seed = self.jitter_counter ^ now_ms;
        for n in &mut self.nodes {
            if n.addr == addr {
                n.fail_count = n.fail_count.saturating_add(1);
                let delay = backoff_with_full_jitter_ms(
                    NODE_BACKOFF_BASE_MS,
                    NODE_BACKOFF_CAP_MS,
                    n.fail_count.saturating_sub(1),
                    seed,
                );
                n.backoff_until_ms = now_ms.saturating_add(delay);
                return delay;
            }
        }
        NODE_BACKOFF_BASE_MS
    }

    pub fn mark_node_healthy(&mut self, addr: &str) {
        for n in &mut self.nodes {
            if n.addr == addr {
                n.alive = true;
                n.fail_count = 0;
                n.backoff_until_ms = 0;
                break;
            }
        }
    }

    pub fn mark_shard_unavailable(&mut self, shard_idx: u16, now_ms: u64) -> u64 {
        self.jitter_counter = self.jitter_counter.wrapping_add(1);
        let seed = self.jitter_counter ^ now_ms ^ (shard_idx as u64);
        if let Some(slot) = self.shards.get_mut(shard_idx as usize) {
            slot.fail_count = slot.fail_count.saturating_add(1);
            let delay = backoff_with_full_jitter_ms(
                SHARD_BACKOFF_BASE_MS,
                SHARD_BACKOFF_CAP_MS,
                slot.fail_count.saturating_sub(1),
                seed,
            );
            slot.circuit_open_until_ms = now_ms.saturating_add(delay);
            return delay;
        }
        SHARD_BACKOFF_BASE_MS
    }

    pub fn mark_shard_healthy(&mut self, shard_idx: u16) {
        if let Some(slot) = self.shards.get_mut(shard_idx as usize) {
            slot.fail_count = 0;
            slot.circuit_open_until_ms = 0;
        }
    }

    pub fn pick_healthy_node_addr(&self, exclude_addr: Option<&str>, now_ms: u64) -> Option<String> {
        for n in &self.nodes {
            if Some(n.addr.as_str()) == exclude_addr {
                continue;
            }
            if n.alive && now_ms >= n.backoff_until_ms {
                return Some(n.addr.clone());
            }
        }
        for s in &self.seed_addrs {
            if Some(s.as_str()) != exclude_addr {
                return Some(s.clone());
            }
        }
        self.nodes.first().map(|n| n.addr.clone())
    }

    pub fn route_shard(&self, shard_idx: u16, now_ms: u64) -> Result<String> {
        let Some(slot) = self.shards.get(shard_idx as usize) else {
            return self
                .pick_healthy_node_addr(None, now_ms)
                .ok_or_else(|| ZenonError::NotFound("no cluster endpoints available".into()));
        };
        if slot.circuit_open_until_ms > now_ms {
            return Err(ZenonError::Timeout(format!(
                "shard {shard_idx} unavailable (circuit open, retry in {}ms)",
                slot.circuit_open_until_ms.saturating_sub(now_ms)
            )));
        }
        if let Some(lidx) = slot.leader_node_idx
            && let Some(node) = self.nodes.get(lidx)
            && node.alive
            && now_ms >= node.backoff_until_ms
        {
            return Ok(node.addr.clone());
        }
        for &ridx in &slot.replica_node_idxs {
            if let Some(node) = self.nodes.get(ridx)
                && node.alive
                && now_ms >= node.backoff_until_ms
            {
                return Ok(node.addr.clone());
            }
        }
        Err(ZenonError::Timeout(format!(
            "shard {shard_idx} has no healthy replicas"
        )))
    }

    #[inline]
    pub fn shard_for_u64_key(&self, key: u64) -> u16 {
        shard_for_u64(key, self.shards_count)
    }

    #[inline]
    pub fn shard_for_bytes_key(&self, key: &[u8]) -> u16 {
        shard_for_bytes(key, self.shards_count)
    }

    #[inline]
    pub fn shard_for_hash(&self, hash: u64) -> u16 {
        fast_range_u16(hash, self.shards_count)
    }

    pub fn route_table_u64(&self, _table_name: &str, pk_u64: u64, now_ms: u64) -> Result<(u16, String)> {
        let shard = self.shard_for_u64_key(pk_u64);
        let addr = self.route_shard(shard, now_ms)?;
        Ok((shard, addr))
    }

    pub fn route_table_bytes(&self, _table_name: &str, key: &[u8], now_ms: u64) -> Result<(u16, String)> {
        let shard = self.shard_for_bytes_key(key);
        let addr = self.route_shard(shard, now_ms)?;
        Ok((shard, addr))
    }

    pub fn route_box(&self, box_name: &str, now_ms: u64) -> Result<(u16, String)> {
        let key = box_name.to_ascii_lowercase();
        let shard = self
            .boxes_by_name
            .get(&key)
            .map_or(0, |b| b.home_shard);
        let addr = self.route_shard(shard, now_ms)?;
        Ok((shard, addr))
    }
}
