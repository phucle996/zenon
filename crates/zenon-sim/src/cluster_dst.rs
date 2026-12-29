use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::path::PathBuf;

use zenon_core::{Lsn, RaftTerm, Result, SECTOR_SIZE, TabletId, ZenonError};
use zenon_topology::{
    LogEntry, MultiRaftCore, NodeId, RaftConfig, RaftMessage, RaftRole, ReplicaDesc, TopologyMode,
};
use zenon_wal::{CoreWal, WalConfig};

use crate::env::SimulatedEnv;

const BASE_CLOCK_NS: u64 = 1_000_000_000;

pub struct SimRng(u64);

impl SimRng {
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0xA076_1D64_78BD_642F)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    #[inline]
    pub fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if hi_inclusive <= lo {
            return lo;
        }
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }

    #[inline]
    pub fn range_i64(&mut self, lo: i64, hi_inclusive: i64) -> i64 {
        if hi_inclusive <= lo {
            return lo;
        }
        let span = (hi_inclusive as i128 - lo as i128 + 1) as u64;
        (lo as i128 + (self.next_u64() % span) as i128) as i64
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SimNetworkConfig {
    pub drop_rate_bps: u32,
    pub min_delay_ns: u64,
    pub max_delay_ns: u64,
}

impl Default for SimNetworkConfig {
    fn default() -> Self {
        Self {
            drop_rate_bps: 0,
            min_delay_ns: 1_000_000,
            max_delay_ns: 8_000_000,
        }
    }
}

#[derive(Debug, Clone)]
struct InFlightPacket {
    deliver_at_ns: u64,
    seq: u64,
    from: NodeId,
    to: NodeId,
    msg: RaftMessage,
}

impl PartialEq for InFlightPacket {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at_ns == other.deliver_at_ns && self.seq == other.seq
    }
}

impl Eq for InFlightPacket {}

impl PartialOrd for InFlightPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InFlightPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at_ns
            .cmp(&other.deliver_at_ns)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

pub struct SimNetwork {
    pub config: SimNetworkConfig,
    blocked_links: BTreeSet<(NodeId, NodeId)>,
    queue: BinaryHeap<Reverse<InFlightPacket>>,
    next_seq: u64,
    pub sent_count: u64,
    pub dropped_count: u64,
    pub delivered_count: u64,
}

impl SimNetwork {
    pub fn new(config: SimNetworkConfig) -> Self {
        Self {
            config,
            blocked_links: BTreeSet::new(),
            queue: BinaryHeap::new(),
            next_seq: 1,
            sent_count: 0,
            dropped_count: 0,
            delivered_count: 0,
        }
    }

    pub fn block_link(&mut self, from: NodeId, to: NodeId) {
        self.blocked_links.insert((from, to));
    }

    pub fn unblock_link(&mut self, from: NodeId, to: NodeId) {
        self.blocked_links.remove(&(from, to));
    }

    pub fn is_blocked(&self, from: NodeId, to: NodeId) -> bool {
        self.blocked_links.contains(&(from, to))
    }

    pub fn isolate_node(&mut self, node: NodeId, all_nodes: &[NodeId]) {
        for &other in all_nodes {
            if other != node {
                self.blocked_links.insert((node, other));
                self.blocked_links.insert((other, node));
            }
        }
    }

    pub fn partition_groups(&mut self, group_a: &[NodeId], group_b: &[NodeId]) {
        for &a in group_a {
            for &b in group_b {
                self.blocked_links.insert((a, b));
                self.blocked_links.insert((b, a));
            }
        }
    }

    pub fn heal_all(&mut self) {
        self.blocked_links.clear();
    }

    pub fn enqueue(
        &mut self,
        from: NodeId,
        to: NodeId,
        msg: RaftMessage,
        send_at_ns: u64,
        rng: &mut SimRng,
    ) -> bool {
        self.sent_count += 1;
        if self.blocked_links.contains(&(from, to)) {
            self.dropped_count += 1;
            return false;
        }
        if self.config.drop_rate_bps > 0
            && (rng.next_u64() % 10_000) < (self.config.drop_rate_bps as u64)
        {
            self.dropped_count += 1;
            return false;
        }
        let delay = rng.range_u64(self.config.min_delay_ns, self.config.max_delay_ns);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push(Reverse(InFlightPacket {
            deliver_at_ns: send_at_ns.saturating_add(delay),
            seq,
            from,
            to,
            msg,
        }));
        true
    }

    pub fn deliver_due(&mut self, up_to_ns: u64) -> Vec<(NodeId, NodeId, RaftMessage)> {
        let mut ready = Vec::new();
        while let Some(Reverse(top)) = self.queue.peek() {
            if top.deliver_at_ns > up_to_ns {
                break;
            }
            let Reverse(pkt) = self.queue.pop().unwrap();
            if self.blocked_links.contains(&(pkt.from, pkt.to)) {
                self.dropped_count += 1;
                continue;
            }
            self.delivered_count += 1;
            ready.push((pkt.from, pkt.to, pkt.msg));
        }
        ready
    }

    pub fn in_flight_len(&self) -> usize {
        self.queue.len()
    }
}

#[derive(Debug, Clone)]
struct TabletInitSpec {
    tablet_id: TabletId,
    mode: TopologyMode,
    replicas: Vec<ReplicaDesc>,
}

pub struct SimNode {
    pub node_id: NodeId,
    pub core: MultiRaftCore,
    wal: Option<CoreWal<SimulatedEnv>>,
    crashed_env: Option<SimulatedEnv>,
    wal_dir: PathBuf,
    wal_cfg: WalConfig,
    pub crashed: bool,
    pub clock_offset_ns: i64,
    pub clock_drift_ppm: i64,
    pub applied_log: BTreeMap<(TabletId, Lsn), LogEntry>,
    tablet_specs: Vec<TabletInitSpec>,
}

impl SimNode {
    #[inline]
    pub fn clock_ns(&self, sim_now_ns: u64) -> u64 {
        let drift = (sim_now_ns as i128 * self.clock_drift_ppm as i128) / 1_000_000;
        let t = BASE_CLOCK_NS as i128 + sim_now_ns as i128 + self.clock_offset_ns as i128 + drift;
        t.max(1) as u64
    }

    fn persist_ready(&mut self) -> Result<()> {
        if self.crashed {
            return Ok(());
        }
        if let Some(wal) = self.wal.as_mut() {
            self.core.persist_ready_entries(wal, true)?;
        }
        Ok(())
    }

    pub fn wal_mut(&mut self) -> Option<&mut CoreWal<SimulatedEnv>> {
        self.wal.as_mut()
    }
}

pub struct SimulatedCluster {
    pub seed: u64,
    pub raft_cfg: RaftConfig,
    pub nodes: Vec<SimNode>,
    pub net: SimNetwork,
    pub rng: SimRng,
    sim_now_ns: u64,
    tablets: BTreeMap<TabletId, TopologyMode>,
    elected_leaders: BTreeMap<(TabletId, RaftTerm), NodeId>,
    canonical_committed: BTreeMap<(TabletId, Lsn), LogEntry>,
    max_committed_lsn: BTreeMap<TabletId, Lsn>,
    max_committed_term: BTreeMap<TabletId, RaftTerm>,
    max_lease_read_lsn: BTreeMap<TabletId, Lsn>,
}

impl SimulatedCluster {
    pub fn new(
        seed: u64,
        node_count: u32,
        raft_cfg: RaftConfig,
        net_cfg: SimNetworkConfig,
        max_clock_offset_ns: i64,
        max_clock_drift_ppm: i64,
    ) -> Result<Self> {
        raft_cfg.validate()?;
        let mut rng = SimRng::new(seed);
        let wal_cfg = WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 16,
            batch_buf_size: SECTOR_SIZE * 8,
            gc_live_ratio_threshold: 0.5,
        };

        let mut nodes = Vec::with_capacity(node_count as usize);
        for id in 1..=node_count {
            let node_id = NodeId(id);
            let env_seed = seed.wrapping_mul(31).wrapping_add(id as u64 * 997);
            let env = SimulatedEnv::new(env_seed);
            let wal_dir = PathBuf::from(format!("/sim/cluster_{seed}/node_{id}"));
            let wal = CoreWal::open(env, &wal_dir, wal_cfg)?;
            let core = MultiRaftCore::new(node_id, raft_cfg)?;
            let clock_offset_ns = if max_clock_offset_ns > 0 {
                rng.range_i64(-max_clock_offset_ns, max_clock_offset_ns)
            } else {
                0
            };
            let clock_drift_ppm = if max_clock_drift_ppm > 0 {
                rng.range_i64(-max_clock_drift_ppm, max_clock_drift_ppm)
            } else {
                0
            };
            nodes.push(SimNode {
                node_id,
                core,
                wal: Some(wal),
                crashed_env: None,
                wal_dir,
                wal_cfg,
                crashed: false,
                clock_offset_ns,
                clock_drift_ppm,
                applied_log: BTreeMap::new(),
                tablet_specs: Vec::new(),
            });
        }

        Ok(Self {
            seed,
            raft_cfg,
            nodes,
            net: SimNetwork::new(net_cfg),
            rng,
            sim_now_ns: 0,
            tablets: BTreeMap::new(),
            elected_leaders: BTreeMap::new(),
            canonical_committed: BTreeMap::new(),
            max_committed_lsn: BTreeMap::new(),
            max_committed_term: BTreeMap::new(),
            max_lease_read_lsn: BTreeMap::new(),
        })
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.nodes.iter().map(|n| n.node_id).collect()
    }

    pub fn sim_now_ns(&self) -> u64 {
        self.sim_now_ns
    }

    pub fn node(&self, node_id: NodeId) -> Option<&SimNode> {
        self.nodes.iter().find(|n| n.node_id == node_id)
    }

    pub fn node_mut(&mut self, node_id: NodeId) -> Option<&mut SimNode> {
        self.nodes.iter_mut().find(|n| n.node_id == node_id)
    }

    pub fn register_tablet_all(
        &mut self,
        tablet_id: TabletId,
        mode: TopologyMode,
        replicas: Vec<ReplicaDesc>,
        initial_leader: Option<NodeId>,
    ) -> Result<()> {
        let ids: Vec<NodeId> = replicas.iter().map(|r| r.node_id).collect();
        for id in ids {
            self.register_tablet_on(id, tablet_id, mode, replicas.clone(), initial_leader)?;
        }
        Ok(())
    }

    pub fn register_tablet_on(
        &mut self,
        node_id: NodeId,
        tablet_id: TabletId,
        mode: TopologyMode,
        replicas: Vec<ReplicaDesc>,
        initial_leader: Option<NodeId>,
    ) -> Result<()> {
        let now = self.sim_now_ns;
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.node_id == node_id)
            .ok_or_else(|| ZenonError::NotFound(format!("sim node {node_id:?} not found")))?;
        let clk = node.clock_ns(now);
        node.core
            .register_tablet(tablet_id, mode, replicas.clone(), initial_leader, clk)?;
        node.tablet_specs.push(TabletInitSpec {
            tablet_id,
            mode,
            replicas,
        });
        self.tablets.entry(tablet_id).or_insert(mode);
        Ok(())
    }

    pub fn leader_of(&self, tablet_id: TabletId) -> Option<NodeId> {
        self.nodes
            .iter()
            .filter(|n| !n.crashed)
            .filter_map(|n| {
                let g = n.core.tablet(tablet_id)?;
                if g.role == RaftRole::Leader {
                    Some((g.current_term, n.node_id))
                } else {
                    None
                }
            })
            .max_by_key(|&(term, _)| term)
            .map(|(_, id)| id)
    }

    pub fn propose_on(
        &mut self,
        node_id: NodeId,
        tablet_id: TabletId,
        payload: Vec<u8>,
    ) -> Result<(RaftTerm, Lsn)> {
        let now = self.sim_now_ns;
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.node_id == node_id && !n.crashed)
            .ok_or_else(|| ZenonError::NotFound(format!("alive sim node {node_id:?} not found")))?;
        let clk = node.clock_ns(now);
        let res = node.core.propose(tablet_id, payload, clk)?;
        node.persist_ready()?;
        let outbox = node.core.drain_outbox();
        for msg in outbox {
            self.net
                .enqueue(node_id, msg.to, msg.msg, now, &mut self.rng);
        }
        Ok(res)
    }

    pub fn propose_on_leader(
        &mut self,
        tablet_id: TabletId,
        payload: Vec<u8>,
    ) -> Result<Option<(NodeId, RaftTerm, Lsn)>> {
        let Some(lid) = self.leader_of(tablet_id) else {
            return Ok(None);
        };
        let (term, lsn) = self.propose_on(lid, tablet_id, payload)?;
        Ok(Some((lid, term, lsn)))
    }

    pub fn crash_node(&mut self, node_id: NodeId) -> Result<()> {
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.node_id == node_id)
            .ok_or_else(|| ZenonError::NotFound(format!("sim node {node_id:?} not found")))?;
        if node.crashed {
            return Ok(());
        }
        let wal = node
            .wal
            .take()
            .ok_or_else(|| ZenonError::Corruption("missing node wal on crash".into()))?;
        let mut env = wal.into_env();
        env.crash_power_loss();
        node.crashed_env = Some(env);
        node.crashed = true;
        node.core = MultiRaftCore::new(node_id, self.raft_cfg)?;
        Ok(())
    }

    pub fn restart_node(&mut self, node_id: NodeId) -> Result<usize> {
        let now = self.sim_now_ns;
        let cfg = self.raft_cfg;
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.node_id == node_id)
            .ok_or_else(|| ZenonError::NotFound(format!("sim node {node_id:?} not found")))?;
        if !node.crashed {
            return Ok(0);
        }
        let env = node
            .crashed_env
            .take()
            .ok_or_else(|| ZenonError::Corruption("missing crashed env on restart".into()))?;
        let (mut wal, _) = CoreWal::recover(env, &node.wal_dir, node.wal_cfg)?;
        let mut core = MultiRaftCore::new(node_id, cfg)?;
        let clk = node.clock_ns(now);
        for spec in &node.tablet_specs {
            core.register_tablet(spec.tablet_id, spec.mode, spec.replicas.clone(), None, clk)?;
        }
        let recovered = core.recover_raft_state(&mut wal)?;
        for spec in &node.tablet_specs {
            core.mark_recovered(spec.tablet_id, clk);
        }
        node.core = core;
        node.wal = Some(wal);
        node.crashed = false;
        Ok(recovered)
    }

    pub fn flush_all_outboxes(&mut self) -> Result<()> {
        let now = self.sim_now_ns;
        for node in &mut self.nodes {
            if node.crashed {
                continue;
            }
            node.persist_ready()?;
            let from = node.node_id;
            for out in node.core.drain_outbox() {
                self.net.enqueue(from, out.to, out.msg, now, &mut self.rng);
            }
        }
        Ok(())
    }

    pub fn tick(&mut self, delta_ns: u64) -> Result<()> {
        self.sim_now_ns = self.sim_now_ns.saturating_add(delta_ns);
        let now = self.sim_now_ns;

        for node in &mut self.nodes {
            if node.crashed {
                continue;
            }
            let clk = node.clock_ns(now);
            node.core.tick(clk);
            node.persist_ready()?;
            let from = node.node_id;
            for out in node.core.drain_outbox() {
                self.net.enqueue(from, out.to, out.msg, now, &mut self.rng);
            }
        }

        let due = self.net.deliver_due(now);
        for (from, to, msg) in due {
            let Some(dst) = self.nodes.iter_mut().find(|n| n.node_id == to) else {
                continue;
            };
            if dst.crashed {
                continue;
            }
            let clk = dst.clock_ns(now);
            dst.core.step(clk, from, msg);
            dst.persist_ready()?;
            for out in dst.core.drain_outbox() {
                self.net.enqueue(to, out.to, out.msg, now, &mut self.rng);
            }
        }

        self.verify_invariants()
    }

    pub fn verify_invariants(&mut self) -> Result<()> {
        let now = self.sim_now_ns;
        let tablet_list: Vec<(TabletId, TopologyMode)> =
            self.tablets.iter().map(|(&t, &m)| (t, m)).collect();

        for node in &mut self.nodes {
            if node.crashed {
                continue;
            }
            for &(tid, _) in &tablet_list {
                let committed = node.core.drain_committed(tid);
                for entry in committed {
                    if let Some(prev) = node.applied_log.get(&(tid, entry.index)) {
                        if prev != &entry {
                            return Err(ZenonError::Corruption(format!(
                                "seed={} now={} node={:?} tablet={:?} lsn={:?} conflicting reapply",
                                self.seed, now, node.node_id, tid, entry.index
                            )));
                        }
                    } else {
                        node.applied_log.insert((tid, entry.index), entry);
                    }
                }
            }
        }

        for &(tid, mode) in &tablet_list {
            if mode != TopologyMode::Quorum {
                self.verify_non_quorum_matching(tid)?;
                continue;
            }
            self.verify_election_safety(tid, now)?;
            self.verify_log_matching(tid, now)?;
            self.verify_committed_safety(tid, now)?;
            self.verify_lease_linearizability(tid, now)?;
        }

        Ok(())
    }

    fn verify_non_quorum_matching(&self, tid: TabletId) -> Result<()> {
        let mut reference: BTreeMap<Lsn, &LogEntry> = BTreeMap::new();
        for node in &self.nodes {
            if node.crashed {
                continue;
            }
            for (&(t, lsn), entry) in &node.applied_log {
                if t != tid {
                    continue;
                }
                if let Some(&existing) = reference.get(&lsn) {
                    if existing != entry {
                        return Err(ZenonError::Corruption(format!(
                            "seed={} non-quorum payload mismatch tablet={:?} lsn={:?} node={:?}",
                            self.seed, tid, lsn, node.node_id
                        )));
                    }
                } else {
                    reference.insert(lsn, entry);
                }
            }
        }
        Ok(())
    }

    fn verify_election_safety(&mut self, tid: TabletId, now: u64) -> Result<()> {
        for node in &self.nodes {
            if node.crashed {
                continue;
            }
            let Some(g) = node.core.tablet(tid) else {
                continue;
            };
            if g.role != RaftRole::Leader {
                continue;
            }
            if let Some(&prev) = self.elected_leaders.get(&(tid, g.current_term)) {
                if prev != node.node_id {
                    return Err(ZenonError::Corruption(format!(
                        "ELECTION SAFETY VIOLATION seed={} now={} tablet={:?} term={:?}: both {:?} and {:?} elected leader",
                        self.seed, now, tid, g.current_term, prev, node.node_id
                    )));
                }
            } else {
                self.elected_leaders
                    .insert((tid, g.current_term), node.node_id);
            }
        }
        Ok(())
    }

    fn verify_log_matching(&self, tid: TabletId, now: u64) -> Result<()> {
        let alive: Vec<&SimNode> = self.nodes.iter().filter(|n| !n.crashed).collect();
        for i in 0..alive.len() {
            let Some(ga) = alive[i].core.tablet(tid) else {
                continue;
            };
            for node_b in &alive[(i + 1)..] {
                let Some(gb) = node_b.core.tablet(tid) else {
                    continue;
                };
                let lo = ga.snapshot_index.0.max(gb.snapshot_index.0) + 1;
                let hi = ga.last_log_index().0.min(gb.last_log_index().0);
                if lo > hi {
                    continue;
                }
                let mut highest_match = 0u64;
                for idx in (lo..=hi).rev() {
                    if let (Some(ta), Some(tb)) = (ga.term_at(Lsn(idx)), gb.term_at(Lsn(idx)))
                        && ta == tb
                    {
                        highest_match = idx;
                        break;
                    }
                }
                if highest_match > 0 {
                    for idx in lo..=highest_match {
                        let ta = ga.term_at(Lsn(idx));
                        let tb = gb.term_at(Lsn(idx));
                        if ta != tb {
                            return Err(ZenonError::Corruption(format!(
                                "LOG MATCHING VIOLATION seed={} now={} tablet={:?} nodes=({:?},{:?}) matched at lsn={} but diverged at lsn={}: {:?} vs {:?}",
                                self.seed,
                                now,
                                tid,
                                alive[i].node_id,
                                node_b.node_id,
                                highest_match,
                                idx,
                                ta,
                                tb
                            )));
                        }
                    }
                }
            }
        }

        let mut seen: BTreeMap<Lsn, (NodeId, &LogEntry)> = BTreeMap::new();
        for node in &alive {
            for (&(t, lsn), entry) in &node.applied_log {
                if t != tid {
                    continue;
                }
                if let Some(&(other_id, prev)) = seen.get(&lsn) {
                    if prev != entry {
                        return Err(ZenonError::Corruption(format!(
                            "STATE MACHINE SAFETY VIOLATION seed={} now={} tablet={:?} lsn={:?}: {:?} applied {:?} vs {:?} applied {:?}",
                            self.seed, now, tid, lsn, other_id, prev, node.node_id, entry
                        )));
                    }
                } else {
                    seen.insert(lsn, (node.node_id, entry));
                }
            }
        }
        Ok(())
    }

    fn verify_committed_safety(&mut self, tid: TabletId, now: u64) -> Result<()> {
        for node in &self.nodes {
            if node.crashed {
                continue;
            }
            for (&(t, lsn), entry) in &node.applied_log {
                if t != tid {
                    continue;
                }
                if let Some(canon) = self.canonical_committed.get(&(tid, lsn)) {
                    if canon != entry {
                        return Err(ZenonError::Corruption(format!(
                            "LOST/DIVERGED COMMIT VIOLATION seed={} now={} tablet={:?} lsn={:?} node={:?}: expected {:?}, got {:?}",
                            self.seed, now, tid, lsn, node.node_id, canon, entry
                        )));
                    }
                } else {
                    self.canonical_committed.insert((tid, lsn), entry.clone());
                }
                let max_l = self.max_committed_lsn.entry(tid).or_insert(Lsn(0));
                if lsn > *max_l {
                    *max_l = lsn;
                }
                let max_t = self.max_committed_term.entry(tid).or_insert(RaftTerm(0));
                if entry.term > *max_t {
                    *max_t = entry.term;
                }
            }
        }

        let max_lsn = self.max_committed_lsn.get(&tid).copied().unwrap_or(Lsn(0));
        let max_term = self
            .max_committed_term
            .get(&tid)
            .copied()
            .unwrap_or(RaftTerm(0));
        for node in &self.nodes {
            if node.crashed {
                continue;
            }
            let Some(g) = node.core.tablet(tid) else {
                continue;
            };
            if g.role != RaftRole::Leader {
                continue;
            }
            if g.current_term >= max_term && g.last_log_index() < max_lsn {
                return Err(ZenonError::Corruption(format!(
                    "LEADER COMPLETENESS VIOLATION seed={} now={} tablet={:?} leader={:?} term={:?}: last_log_index {:?} < committed {:?}",
                    self.seed,
                    now,
                    tid,
                    node.node_id,
                    g.current_term,
                    g.last_log_index(),
                    max_lsn
                )));
            }
            for (&(t, lsn), canon) in &self.canonical_committed {
                if t != tid || lsn <= g.snapshot_index || g.current_term < canon.term {
                    continue;
                }
                if g.term_at(lsn) != Some(canon.term) {
                    return Err(ZenonError::Corruption(format!(
                        "LEADER COMPLETENESS TERM VIOLATION seed={} now={} tablet={:?} leader={:?} leader_term={:?} max_committed_term={:?} lsn={:?}: expected term {:?}, got {:?}",
                        self.seed,
                        now,
                        tid,
                        node.node_id,
                        g.current_term,
                        self.max_committed_term.get(&tid),
                        lsn,
                        canon.term,
                        g.term_at(lsn)
                    )));
                }
            }
        }
        Ok(())
    }

    fn verify_lease_linearizability(&mut self, tid: TabletId, now: u64) -> Result<()> {
        let mut holders: Vec<(NodeId, RaftTerm, Lsn)> = Vec::new();
        for node in &self.nodes {
            if node.crashed {
                continue;
            }
            let clk = node.clock_ns(now);
            if node.core.is_lease_valid(tid, clk)
                && let Some(g) = node.core.tablet(tid)
            {
                holders.push((node.node_id, g.current_term, g.commit_index));
            }
        }

        if holders.len() > 1 {
            return Err(ZenonError::Corruption(format!(
                "LEASE OVERLAP VIOLATION seed={} now={} tablet={:?}: concurrent valid leases {:?}",
                self.seed, now, tid, holders
            )));
        }

        if let Some(&(holder_id, holder_term, holder_commit)) = holders.first() {
            let max_term = self
                .max_committed_term
                .get(&tid)
                .copied()
                .unwrap_or(RaftTerm(0));
            if max_term > holder_term {
                return Err(ZenonError::Corruption(format!(
                    "LEASE LINEARIZABILITY VIOLATION seed={} now={} tablet={:?}: {:?} holds valid lease in {:?} after higher term {:?} committed",
                    self.seed, now, tid, holder_id, holder_term, max_term
                )));
            }
            for other in &self.nodes {
                if other.crashed || other.node_id == holder_id {
                    continue;
                }
                if let Some(g) = other.core.tablet(tid)
                    && g.commit_index > Lsn(0)
                    && let Some(ct) = g.term_at(g.commit_index)
                    && ct > holder_term
                {
                    return Err(ZenonError::Corruption(format!(
                        "LEASE STALE COMMIT VIOLATION seed={} now={} tablet={:?}: {:?} holds lease in {:?} while {:?} committed {:?} at {:?}",
                        self.seed,
                        now,
                        tid,
                        holder_id,
                        holder_term,
                        other.node_id,
                        ct,
                        g.commit_index
                    )));
                }
            }
            let prev_max = self.max_lease_read_lsn.entry(tid).or_insert(Lsn(0));
            if holder_commit < *prev_max {
                return Err(ZenonError::Corruption(format!(
                    "LEASE MONOTONICITY VIOLATION seed={} now={} tablet={:?}: {:?} lease commit {:?} < previous lease read {:?}",
                    self.seed, now, tid, holder_id, holder_commit, *prev_max
                )));
            }
            *prev_max = (*prev_max).max(holder_commit);
        }

        Ok(())
    }

    pub fn canonical_committed(&self, tablet_id: TabletId) -> Vec<(Lsn, &LogEntry)> {
        self.canonical_committed
            .iter()
            .filter(|&(&(t, _), _)| t == tablet_id)
            .map(|(&(_, lsn), e)| (lsn, e))
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ClusterChaosConfig {
    pub ticks: usize,
    pub tick_step_ns: u64,
    pub drop_rate_bps: u32,
    pub min_delay_ns: u64,
    pub max_delay_ns: u64,
    pub max_clock_offset_ns: i64,
    pub max_clock_drift_ppm: i64,
}

impl Default for ClusterChaosConfig {
    fn default() -> Self {
        Self {
            ticks: 160,
            tick_step_ns: 20_000_000,
            drop_rate_bps: 350,
            min_delay_ns: 1_000_000,
            max_delay_ns: 18_000_000,
            max_clock_offset_ns: 50_000_000,
            max_clock_drift_ppm: 500,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ClusterChaosReport {
    pub proposals_submitted: usize,
    pub commits_observed: usize,
    pub asymmetric_partitions: usize,
    pub symmetric_partitions: usize,
    pub node_crashes: usize,
    pub node_restarts: usize,
    pub hot_standby_failovers: usize,
    pub valid_lease_ticks: usize,
}

pub fn run_quorum_chaos_seed(seed: u64, cfg: ClusterChaosConfig) -> Result<ClusterChaosReport> {
    let raft_cfg = RaftConfig::default();
    let net_cfg = SimNetworkConfig {
        drop_rate_bps: cfg.drop_rate_bps,
        min_delay_ns: cfg.min_delay_ns,
        max_delay_ns: cfg.max_delay_ns,
    };
    let mut cluster = SimulatedCluster::new(
        seed,
        3,
        raft_cfg,
        net_cfg,
        cfg.max_clock_offset_ns,
        cfg.max_clock_drift_ppm,
    )?;
    let replicas = vec![
        ReplicaDesc {
            node_id: NodeId(1),
            core_id: zenon_core::CoreId(0),
            role: zenon_topology::ReplicaRole::Voter,
        },
        ReplicaDesc {
            node_id: NodeId(2),
            core_id: zenon_core::CoreId(0),
            role: zenon_topology::ReplicaRole::HotStandby,
        },
        ReplicaDesc {
            node_id: NodeId(3),
            core_id: zenon_core::CoreId(0),
            role: zenon_topology::ReplicaRole::Voter,
        },
    ];
    let tid = TabletId(1);
    cluster.register_tablet_all(tid, TopologyMode::Quorum, replicas, None)?;

    let mut report = ClusterChaosReport::default();
    let mut fault_rng = SimRng::new(seed ^ 0x55AA_1234_9876_FEDC);
    let mut prop_seq = 0u64;
    let all_ids = cluster.node_ids();

    for step in 0..cfg.ticks {
        cluster.tick(cfg.tick_step_ns)?;

        let now = cluster.sim_now_ns();
        if cluster
            .nodes
            .iter()
            .any(|n| !n.crashed && n.core.is_lease_valid(tid, n.clock_ns(now)))
        {
            report.valid_lease_ticks += 1;
        }

        if step < cfg.ticks - 35 {
            let roll = fault_rng.range(100);
            if roll < 38 {
                prop_seq += 1;
                let payload = format!("s{seed}-p{prop_seq}").into_bytes();
                if cluster.propose_on_leader(tid, payload)?.is_some() {
                    report.proposals_submitted += 1;
                }
            } else if roll < 47 {
                cluster.net.heal_all();
                let a = NodeId(1 + fault_rng.range(3) as u32);
                let mut b = NodeId(1 + fault_rng.range(3) as u32);
                if b == a {
                    b = NodeId((a.0 % 3) + 1);
                }
                cluster.net.block_link(a, b);
                report.asymmetric_partitions += 1;
            } else if roll < 54 {
                cluster.net.heal_all();
                let iso = NodeId(1 + fault_rng.range(3) as u32);
                cluster.net.isolate_node(iso, &all_ids);
                report.symmetric_partitions += 1;
            } else if roll < 64 {
                cluster.net.heal_all();
            } else if roll < 71 {
                let alive_count = cluster.nodes.iter().filter(|n| !n.crashed).count();
                if alive_count >= 3 {
                    let target = if let Some(lid) = cluster.leader_of(tid)
                        && fault_rng.range(100) < 55
                    {
                        report.hot_standby_failovers += 1;
                        lid
                    } else {
                        NodeId(1 + fault_rng.range(3) as u32)
                    };
                    cluster.crash_node(target)?;
                    report.node_crashes += 1;
                }
            } else if roll < 82 {
                let crashed_id = cluster.nodes.iter().find(|n| n.crashed).map(|n| n.node_id);
                if let Some(cid) = crashed_id {
                    cluster.restart_node(cid)?;
                    report.node_restarts += 1;
                }
            }
        } else if step == cfg.ticks - 35 {
            cluster.net.heal_all();
            cluster.net.config.drop_rate_bps = 0;
            let crashed_ids: Vec<NodeId> = cluster
                .nodes
                .iter()
                .filter(|n| n.crashed)
                .map(|n| n.node_id)
                .collect();
            for cid in crashed_ids {
                cluster.restart_node(cid)?;
                report.node_restarts += 1;
            }
        } else if step == cfg.ticks - 15 {
            prop_seq += 1;
            let payload = format!("s{seed}-final-{prop_seq}").into_bytes();
            if cluster.propose_on_leader(tid, payload)?.is_some() {
                report.proposals_submitted += 1;
            }
        }
    }

    report.commits_observed = cluster.canonical_committed(tid).len();
    Ok(report)
}

#[derive(Debug, Clone)]
pub struct ElleTxRecord {
    pub tx_id: u64,
    pub committed: bool,
    pub reads: Vec<(u32, Vec<u64>)>,
    pub appends: Vec<(u32, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DepKind {
    Ww,
    Wr,
    Rw,
}

pub fn check_elle_snapshot_isolation(history: &[ElleTxRecord]) -> Result<()> {
    let mut final_lists: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut writer_of: BTreeMap<(u32, u64), u64> = BTreeMap::new();
    let mut aborted_vals: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut committed_txs: Vec<&ElleTxRecord> = Vec::new();

    for tx in history {
        if !tx.committed {
            for &(k, v) in &tx.appends {
                aborted_vals.insert((k, v));
            }
            continue;
        }
        committed_txs.push(tx);
        for &(k, v) in &tx.appends {
            writer_of.insert((k, v), tx.tx_id);
        }
    }

    for tx in &committed_txs {
        for (k, observed) in &tx.reads {
            for &v in observed {
                if aborted_vals.contains(&(*k, v)) {
                    return Err(ZenonError::Corruption(format!(
                        "ELLE G1a VIOLATION: tx {} observed aborted value ({}, {})",
                        tx.tx_id, k, v
                    )));
                }
            }
            let entry = final_lists.entry(*k).or_default();
            if observed.len() > entry.len() {
                *entry = observed.clone();
            }
        }
    }

    for tx in &committed_txs {
        for &(k, v) in &tx.appends {
            let list = final_lists.entry(k).or_default();
            if !list.contains(&v) {
                return Err(ZenonError::Corruption(format!(
                    "ELLE P4 LOST UPDATE VIOLATION: committed append ({}, {}) by tx {} missing from final list {:?}",
                    k, v, tx.tx_id, list
                )));
            }
        }
    }

    for tx in &committed_txs {
        for (k, observed) in &tx.reads {
            let full = &final_lists[k];
            if observed.len() > full.len() || &full[..observed.len()] != observed.as_slice() {
                return Err(ZenonError::Corruption(format!(
                    "ELLE PREFIX/G1b VIOLATION: tx {} read non-prefix {:?} of final list {:?} on key {}",
                    tx.tx_id, observed, full, k
                )));
            }
        }
    }

    let mut edges: BTreeMap<u64, Vec<(u64, DepKind)>> = BTreeMap::new();
    let mut all_tx_ids: BTreeSet<u64> = BTreeSet::new();
    for tx in &committed_txs {
        all_tx_ids.insert(tx.tx_id);
    }

    for (&k, list) in &final_lists {
        for win in list.windows(2) {
            if let (Some(&t1), Some(&t2)) =
                (writer_of.get(&(k, win[0])), writer_of.get(&(k, win[1])))
                && t1 != t2
            {
                edges.entry(t1).or_default().push((t2, DepKind::Ww));
            }
        }
    }

    for tx in &committed_txs {
        for (k, observed) in &tx.reads {
            if let Some(&last_v) = observed.last()
                && let Some(&w_tx) = writer_of.get(&(*k, last_v))
                && w_tx != tx.tx_id
            {
                edges.entry(w_tx).or_default().push((tx.tx_id, DepKind::Wr));
            }
            let full = &final_lists[k];
            if observed.len() < full.len() {
                let next_v = full[observed.len()];
                if let Some(&next_writer) = writer_of.get(&(*k, next_v))
                    && next_writer != tx.tx_id
                {
                    edges
                        .entry(tx.tx_id)
                        .or_default()
                        .push((next_writer, DepKind::Rw));
                }
            }
        }
    }

    if has_cycle(&all_tx_ids, &edges, |k| k == DepKind::Ww) {
        return Err(ZenonError::Corruption(
            "ELLE G0 (WW cycle) VIOLATION".into(),
        ));
    }
    if has_cycle(&all_tx_ids, &edges, |k| {
        matches!(k, DepKind::Ww | DepKind::Wr)
    }) {
        return Err(ZenonError::Corruption(
            "ELLE G1c (WW/WR cycle) VIOLATION".into(),
        ));
    }

    for (&src, outs) in &edges {
        for &(dst, kind) in outs {
            if kind != DepKind::Rw {
                continue;
            }
            if reachable_ww_wr(dst, src, &edges) {
                return Err(ZenonError::Corruption(format!(
                    "ELLE G-single (Read Skew) VIOLATION: rw edge {} -> {} closed by ww/wr path",
                    src, dst
                )));
            }
        }
    }

    Ok(())
}

fn has_cycle<F>(nodes: &BTreeSet<u64>, edges: &BTreeMap<u64, Vec<(u64, DepKind)>>, allow: F) -> bool
where
    F: Fn(DepKind) -> bool,
{
    let mut color: BTreeMap<u64, u8> = BTreeMap::new();
    for &start in nodes {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(u64, usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((u, idx)) = stack.last_mut() {
            let u_val = *u;
            let cur_idx = *idx;
            let next_edge = edges
                .get(&u_val)
                .and_then(|list| list.get(cur_idx))
                .copied();
            if let Some((v, kind)) = next_edge {
                *idx += 1;
                if !allow(kind) {
                    continue;
                }
                let c = color.get(&v).copied().unwrap_or(0);
                if c == 1 {
                    return true;
                }
                if c == 0 {
                    color.insert(v, 1);
                    stack.push((v, 0));
                }
            } else {
                color.insert(u_val, 2);
                stack.pop();
            }
        }
    }
    false
}

fn reachable_ww_wr(start: u64, target: u64, edges: &BTreeMap<u64, Vec<(u64, DepKind)>>) -> bool {
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    let mut stack = vec![start];
    visited.insert(start);
    while let Some(u) = stack.pop() {
        if u == target {
            return true;
        }
        if let Some(outs) = edges.get(&u) {
            for &(v, kind) in outs {
                if matches!(kind, DepKind::Ww | DepKind::Wr) && visited.insert(v) {
                    stack.push(v);
                }
            }
        }
    }
    false
}
