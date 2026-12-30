use std::mem::{align_of, size_of};

use zenon_core::{CoreId, Lsn, TabletId};

use crate::mode::{FailureDomain, NodeId, NodeInfo, ReplicaDesc, ReplicaRole};
use crate::raft::{ConfChangeOp, TabletRaftGroup};

pub const DEFAULT_DEAD_NODE_TIMEOUT_MS: u64 = 3_000;
pub const PEER_KEEPALIVE_TAG: u8 = 0x5D;
const SYNC_JOB_TIMEOUT_NS: u64 = 30_000_000_000;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerHealthEntry {
    pub last_contact_ns: u64,
    pub dead_since_ns: u64,
    pub node_id: u32,
    pub alive: u8,
    pub ever_seen: u8,
    pub _pad: [u8; 10],
}

const _: () = assert!(size_of::<PeerHealthEntry>() == 32);
const _: () = assert!(align_of::<PeerHealthEntry>() == 8);

#[derive(Debug, Default)]
pub struct PeerHealthTable {
    entries: Vec<PeerHealthEntry>,
}

impl PeerHealthTable {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(16),
        }
    }

    pub fn register_peer(&mut self, node_id: NodeId, now_ns: u64) {
        if self.entries.iter().any(|e| e.node_id == node_id.0) {
            return;
        }
        self.entries.push(PeerHealthEntry {
            last_contact_ns: now_ns,
            dead_since_ns: 0,
            node_id: node_id.0,
            alive: 1,
            ever_seen: 0,
            _pad: [0; 10],
        });
    }

    #[inline(always)]
    pub fn record_contact(&mut self, node_id: NodeId, now_ns: u64) {
        for e in &mut self.entries {
            if e.node_id == node_id.0 {
                e.last_contact_ns = now_ns;
                e.dead_since_ns = 0;
                e.alive = 1;
                e.ever_seen = 1;
                return;
            }
        }
    }

    #[inline(always)]
    pub fn is_alive(&self, node_id: NodeId) -> bool {
        for e in &self.entries {
            if e.node_id == node_id.0 {
                return e.alive != 0;
            }
        }
        false
    }

    #[inline(always)]
    pub fn is_seen_alive(&self, node_id: NodeId) -> bool {
        for e in &self.entries {
            if e.node_id == node_id.0 {
                return e.alive != 0 && e.ever_seen != 0;
            }
        }
        false
    }

    #[inline]
    pub fn scan_dead(&mut self, now_ns: u64, timeout_ns: u64) -> usize {
        let mut newly_dead = 0usize;
        for e in &mut self.entries {
            if e.alive != 0 && now_ns.saturating_sub(e.last_contact_ns) >= timeout_ns {
                e.alive = 0;
                e.dead_since_ns = now_ns;
                newly_dead += 1;
            }
        }
        newly_dead
    }

    #[inline]
    pub fn dead_peers(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        for e in &self.entries {
            if e.alive == 0 {
                out.push(NodeId(e.node_id));
            }
        }
        out
    }

    #[inline]
    pub fn entries(&self) -> &[PeerHealthEntry] {
        &self.entries
    }
}

#[inline(never)]
pub fn peer_health_record_contact_asm(
    entries: &mut [PeerHealthEntry],
    node_id: u32,
    now_ns: u64,
) -> bool {
    for e in entries {
        if e.node_id == node_id {
            e.last_contact_ns = now_ns;
            e.dead_since_ns = 0;
            e.alive = 1;
            e.ever_seen = 1;
            return true;
        }
    }
    false
}

#[inline(never)]
pub fn peer_health_scan_dead_asm(
    entries: &mut [PeerHealthEntry],
    now_ns: u64,
    timeout_ns: u64,
) -> usize {
    let mut newly_dead = 0usize;
    for e in entries {
        if e.alive != 0 && now_ns.saturating_sub(e.last_contact_ns) >= timeout_ns {
            e.alive = 0;
            e.dead_since_ns = now_ns;
            newly_dead += 1;
        }
    }
    newly_dead
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoHealStage {
    Syncing,
    AddingLearner,
    PromotingVoter,
    RemovingDead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoHealJob {
    pub sync_id: u64,
    pub tablet_id: TabletId,
    pub dead_node: NodeId,
    pub target_node: NodeId,
    pub stage: AutoHealStage,
    pub stage_index: Lsn,
    pub synced_lsn: Lsn,
    pub started_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoHealAction {
    StartLiveSync {
        tablet_id: TabletId,
        dead_node: NodeId,
        target_node: NodeId,
    },
    ProposeConfChange {
        tablet_id: TabletId,
        op: ConfChangeOp,
        synced_lsn: Option<Lsn>,
    },
    Completed {
        tablet_id: TabletId,
        dead_node: NodeId,
        target_node: NodeId,
    },
}

#[derive(Debug, Default)]
pub struct AutoHealDriver {
    jobs: Vec<AutoHealJob>,
    completed_migrations: u64,
}

impl AutoHealDriver {
    pub fn new() -> Self {
        Self {
            jobs: Vec::new(),
            completed_migrations: 0,
        }
    }

    #[inline]
    pub fn completed_migrations(&self) -> u64 {
        self.completed_migrations
    }

    #[inline]
    pub fn active_jobs(&self) -> &[AutoHealJob] {
        &self.jobs
    }

    #[inline]
    pub fn has_job_for(&self, tablet_id: TabletId) -> bool {
        self.jobs.iter().any(|j| j.tablet_id == tablet_id)
    }

    #[cold]
    #[inline(never)]
    pub fn register_sync_job(
        &mut self,
        sync_id: u64,
        tablet_id: TabletId,
        dead_node: NodeId,
        target_node: NodeId,
        now_ns: u64,
    ) {
        if self.has_job_for(tablet_id) {
            return;
        }
        self.jobs.push(AutoHealJob {
            sync_id,
            tablet_id,
            dead_node,
            target_node,
            stage: AutoHealStage::Syncing,
            stage_index: Lsn(0),
            synced_lsn: Lsn(0),
            started_ns: now_ns,
        });
    }

    #[cold]
    #[inline(never)]
    pub fn record_stage_index(&mut self, tablet_id: TabletId, idx: Lsn) {
        for job in &mut self.jobs {
            if job.tablet_id == tablet_id {
                job.stage_index = idx;
                return;
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn on_sync_completed(
        &mut self,
        sync_id: u64,
        synced_lsn: Lsn,
    ) -> Option<AutoHealAction> {
        for job in &mut self.jobs {
            if job.sync_id == sync_id && job.stage == AutoHealStage::Syncing {
                job.stage = AutoHealStage::AddingLearner;
                job.synced_lsn = synced_lsn;
                return Some(AutoHealAction::ProposeConfChange {
                    tablet_id: job.tablet_id,
                    op: ConfChangeOp::AddLearner(ReplicaDesc {
                        node_id: job.target_node,
                        core_id: CoreId(0),
                        role: ReplicaRole::Learner,
                    }),
                    synced_lsn: Some(synced_lsn),
                });
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    pub fn plan_repair(
        &self,
        local_node: NodeId,
        tablet: &TabletRaftGroup,
        target_replicas: usize,
        health: &PeerHealthTable,
        nodes: &[NodeInfo],
    ) -> Option<AutoHealAction> {
        if self.has_job_for(tablet.tablet_id) || tablet.joint_old_voters.is_some() {
            return None;
        }
        let mut dead_voter = None;
        let mut alive_voters = 0usize;
        for v in &tablet.voters {
            if v.node_id == local_node || health.is_alive(v.node_id) {
                alive_voters += 1;
            } else if dead_voter.is_none() {
                dead_voter = Some(v.node_id);
            }
        }
        let dead_node = dead_voter?;
        if alive_voters >= target_replicas {
            return None;
        }
        let target_node = pick_replacement_node(local_node, tablet, health, nodes)?;
        Some(AutoHealAction::StartLiveSync {
            tablet_id: tablet.tablet_id,
            dead_node,
            target_node,
        })
    }

    #[cold]
    #[inline(never)]
    pub fn advance_job(
        &mut self,
        tablet: &TabletRaftGroup,
        health: &PeerHealthTable,
        now_ns: u64,
    ) -> Option<AutoHealAction> {
        let idx = self
            .jobs
            .iter()
            .position(|j| j.tablet_id == tablet.tablet_id)?;
        let job = self.jobs[idx];
        if !health.is_alive(job.target_node) {
            self.jobs.swap_remove(idx);
            return None;
        }
        if tablet.joint_old_voters.is_some() {
            return None;
        }
        match job.stage {
            AutoHealStage::Syncing => {
                if now_ns.saturating_sub(job.started_ns) >= SYNC_JOB_TIMEOUT_NS {
                    self.jobs.swap_remove(idx);
                }
                None
            }
            AutoHealStage::AddingLearner => {
                let is_learner = tablet.learners.iter().any(|l| l.node_id == job.target_node);
                let is_voter = tablet.voters.iter().any(|v| v.node_id == job.target_node);
                if is_voter {
                    self.jobs[idx].stage = AutoHealStage::RemovingDead;
                    return Some(AutoHealAction::ProposeConfChange {
                        tablet_id: job.tablet_id,
                        op: ConfChangeOp::RemoveReplica(job.dead_node),
                        synced_lsn: None,
                    });
                }
                if !is_learner || tablet.commit_index < job.stage_index {
                    return None;
                }
                let matched = tablet
                    .peer_match_index(job.target_node)
                    .is_some_and(|m| m >= job.stage_index);
                if !matched {
                    return None;
                }
                self.jobs[idx].stage = AutoHealStage::PromotingVoter;
                Some(AutoHealAction::ProposeConfChange {
                    tablet_id: job.tablet_id,
                    op: ConfChangeOp::PromoteVoter(job.target_node),
                    synced_lsn: None,
                })
            }
            AutoHealStage::PromotingVoter => {
                let is_voter = tablet.voters.iter().any(|v| v.node_id == job.target_node);
                if !is_voter || tablet.commit_index < job.stage_index {
                    return None;
                }
                self.jobs[idx].stage = AutoHealStage::RemovingDead;
                Some(AutoHealAction::ProposeConfChange {
                    tablet_id: job.tablet_id,
                    op: ConfChangeOp::RemoveReplica(job.dead_node),
                    synced_lsn: None,
                })
            }
            AutoHealStage::RemovingDead => {
                let dead_still_present = tablet.voters.iter().any(|v| v.node_id == job.dead_node)
                    || tablet.learners.iter().any(|l| l.node_id == job.dead_node);
                if dead_still_present || tablet.commit_index < job.stage_index {
                    return None;
                }
                self.jobs.swap_remove(idx);
                self.completed_migrations = self.completed_migrations.saturating_add(1);
                Some(AutoHealAction::Completed {
                    tablet_id: job.tablet_id,
                    dead_node: job.dead_node,
                    target_node: job.target_node,
                })
            }
        }
    }
}

#[cold]
#[inline(never)]
fn pick_replacement_node(
    local_node: NodeId,
    tablet: &TabletRaftGroup,
    health: &PeerHealthTable,
    nodes: &[NodeInfo],
) -> Option<NodeId> {
    let mut existing_domains: Vec<&FailureDomain> = Vec::with_capacity(tablet.voters.len());
    for v in &tablet.voters {
        if (v.node_id == local_node || health.is_alive(v.node_id))
            && let Some(info) = nodes.iter().find(|n| n.id == v.node_id)
        {
            existing_domains.push(&info.domain);
        }
    }
    let mut best: Option<(u8, NodeId)> = None;
    for info in nodes {
        let nid = info.id;
        if nid == local_node || !info.alive || !health.is_seen_alive(nid) {
            continue;
        }
        if tablet.voters.iter().any(|v| v.node_id == nid)
            || tablet.learners.iter().any(|l| l.node_id == nid)
        {
            continue;
        }
        let domain_score = if info.domain.zone.is_empty()
            || existing_domains
                .iter()
                .all(|d| (d.region.as_str(), d.zone.as_str()) != (info.domain.region.as_str(), info.domain.zone.as_str()))
        {
            0u8
        } else {
            1u8
        };
        let cand = (domain_score, nid);
        if best.is_none_or(|b| cand < b) {
            best = Some(cand);
        }
    }
    best.map(|(_, nid)| nid)
}
