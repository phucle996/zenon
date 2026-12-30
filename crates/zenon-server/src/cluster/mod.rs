mod forwarder;
mod meta_apply;
mod peer_transport;
mod raft_loop;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use zenon_core::{CoreClock, Lsn, RaftTerm, TabletId};
use zenon_raft::{
    FailureDomain, NodeId, RaftRole, ReplicaRole, TabletRaftGroup, TopologyMode, TopologyWatch,
};

pub(crate) use forwarder::{
    ForwardReq, ForwardedReply, ForwarderArgs, NativeForwardConn, run_forwarder_thread,
};
pub(crate) use raft_loop::ClusterRuntime;

pub const DATA_TABLET_ID: TabletId = TabletId(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSpec {
    pub node_id: NodeId,
    pub peer_addr: SocketAddr,
    pub client_addr: SocketAddr,
    pub role: ReplicaRole,
    pub domain: FailureDomain,
}

pub fn parse_topology_mode(raw: &str) -> std::result::Result<TopologyMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standalone" => Ok(TopologyMode::Standalone),
        "quorum" => Ok(TopologyMode::Quorum),
        "local_async" | "local-async" | "localasync" => Ok(TopologyMode::LocalAsync),
        other => Err(format!(
            "unsupported topology mode '{other}' (expected standalone|quorum|local_async)"
        )),
    }
}

pub fn parse_peer_specs(raw: &str) -> std::result::Result<Vec<PeerSpec>, String> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_single_peer_spec(trimmed)?);
    }
    if out.is_empty() {
        return Err("peer list must not be empty".into());
    }
    Ok(out)
}

pub fn parse_replica_role(raw: &str) -> std::result::Result<ReplicaRole, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "voter" => Ok(ReplicaRole::Voter),
        "hot_standby" | "hotstandby" | "standby" => Ok(ReplicaRole::HotStandby),
        "learner" => Ok(ReplicaRole::Learner),
        "spare" => Ok(ReplicaRole::Spare),
        other => Err(format!(
            "invalid replica role '{other}' (expected voter|hot_standby|learner|spare)"
        )),
    }
}

fn parse_single_peer_spec(spec: &str) -> std::result::Result<PeerSpec, String> {
    let (id_str, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("invalid peer spec '{spec}' (expected id=peer:client:role)"))?;
    let id: u32 = id_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid peer node id '{id_str}': {e}"))?;
    if id == 0 {
        return Err("peer node id must be > 0".into());
    }
    let (addrs_part, role_str) = rest
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid peer spec '{spec}' (missing :role)"))?;
    let role = parse_replica_role(role_str).map_err(|e| format!("{e} in '{spec}'"))?;
    let (peer_addr, client_addr) = split_two_socket_addrs(addrs_part)?;
    Ok(PeerSpec {
        node_id: NodeId(id),
        peer_addr,
        client_addr,
        role,
        domain: FailureDomain::default(),
    })
}

fn split_two_socket_addrs(s: &str) -> std::result::Result<(SocketAddr, SocketAddr), String> {
    let bytes = s.as_bytes();
    let split_idx = if bytes.first() == Some(&b'[') {
        let close = s
            .find("]:")
            .ok_or_else(|| format!("invalid IPv6 peer address pair '{s}'"))?;
        let after_bracket = close + 2;
        let rel = s[after_bracket..]
            .find(':')
            .ok_or_else(|| format!("missing client address in '{s}'"))?;
        after_bracket + rel
    } else {
        let first = s
            .find(':')
            .ok_or_else(|| format!("invalid address pair '{s}'"))?;
        let rel = s[first + 1..]
            .find(':')
            .ok_or_else(|| format!("missing client address in '{s}'"))?;
        first + 1 + rel
    };
    let peer_str = &s[..split_idx];
    let client_str = &s[split_idx + 1..];
    let peer_addr = peer_str
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid peer addr '{peer_str}': {e}"))?;
    let client_addr = client_str
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid client addr '{client_str}': {e}"))?;
    Ok((peer_addr, client_addr))
}

#[repr(align(64))]
struct RaftLeaseLine {
    lease_deadline_ns: AtomicU64,
    last_leader_contact_ns: AtomicU64,
}

#[repr(align(64))]
struct RaftApplyLine {
    commit_index: AtomicU64,
    applied_index: AtomicU64,
}

#[repr(align(64))]
pub(crate) struct LocalRaftView {
    mode: TopologyMode,
    role: AtomicU8,
    term: AtomicU64,
    leader_id: AtomicU32,
    hot_standby: AtomicU32,
    lead_transferee: AtomicU32,
    voter_count: AtomicU32,
    lease_line: RaftLeaseLine,
    apply_line: RaftApplyLine,
}

impl LocalRaftView {
    pub(crate) fn new_standalone(local_node: NodeId) -> Self {
        Self {
            mode: TopologyMode::Standalone,
            role: AtomicU8::new(role_to_u8(RaftRole::Leader)),
            term: AtomicU64::new(1),
            leader_id: AtomicU32::new(local_node.0),
            hot_standby: AtomicU32::new(0),
            lead_transferee: AtomicU32::new(0),
            voter_count: AtomicU32::new(1),
            lease_line: RaftLeaseLine {
                lease_deadline_ns: AtomicU64::new(u64::MAX),
                last_leader_contact_ns: AtomicU64::new(CoreClock::now_ns()),
            },
            apply_line: RaftApplyLine {
                commit_index: AtomicU64::new(0),
                applied_index: AtomicU64::new(0),
            },
        }
    }

    pub(crate) fn new_cluster(
        mode: TopologyMode,
        is_local_voter: bool,
        voter_count: u32,
        now_ns: u64,
    ) -> Self {
        let init_role = if mode == TopologyMode::LocalAsync && is_local_voter {
            RaftRole::Leader
        } else {
            RaftRole::Follower
        };
        let init_lease = if mode == TopologyMode::LocalAsync && is_local_voter {
            u64::MAX
        } else {
            0
        };
        Self {
            mode,
            role: AtomicU8::new(role_to_u8(init_role)),
            term: AtomicU64::new(u64::from(init_role == RaftRole::Leader)),
            leader_id: AtomicU32::new(0),
            hot_standby: AtomicU32::new(0),
            lead_transferee: AtomicU32::new(0),
            voter_count: AtomicU32::new(voter_count),
            lease_line: RaftLeaseLine {
                lease_deadline_ns: AtomicU64::new(init_lease),
                last_leader_contact_ns: AtomicU64::new(now_ns),
            },
            apply_line: RaftApplyLine {
                commit_index: AtomicU64::new(0),
                applied_index: AtomicU64::new(0),
            },
        }
    }

    pub(crate) fn sync_from_group(&self, g: &TabletRaftGroup) {
        let new_role = role_to_u8(g.role);
        if self.role.load(Ordering::Relaxed) != new_role {
            self.role.store(new_role, Ordering::Release);
        }
        if self.term.load(Ordering::Relaxed) != g.current_term.0 {
            self.term.store(g.current_term.0, Ordering::Release);
        }
        let new_leader = g.leader_id.map_or(0, |n| n.0);
        if self.leader_id.load(Ordering::Relaxed) != new_leader {
            self.leader_id.store(new_leader, Ordering::Release);
        }
        let new_standby = g.hot_standby().map_or(0, |n| n.0);
        if self.hot_standby.load(Ordering::Relaxed) != new_standby {
            self.hot_standby.store(new_standby, Ordering::Release);
        }
        let new_transferee = g.lead_transferee.map_or(0, |n| n.0);
        if self.lead_transferee.load(Ordering::Relaxed) != new_transferee {
            self.lead_transferee
                .store(new_transferee, Ordering::Release);
        }
        let new_voters = g.voters.len() as u32;
        if self.voter_count.load(Ordering::Relaxed) != new_voters {
            self.voter_count.store(new_voters, Ordering::Release);
        }
        if self.lease_line.lease_deadline_ns.load(Ordering::Relaxed) != g.lease_deadline_ns {
            self.lease_line
                .lease_deadline_ns
                .store(g.lease_deadline_ns, Ordering::Release);
        }
        if self.lease_line.last_leader_contact_ns.load(Ordering::Relaxed) != g.last_leader_contact_ns
        {
            self.lease_line
                .last_leader_contact_ns
                .store(g.last_leader_contact_ns, Ordering::Release);
        }
        if self.apply_line.commit_index.load(Ordering::Relaxed) != g.commit_index.0 {
            self.apply_line
                .commit_index
                .store(g.commit_index.0, Ordering::Release);
        }
    }

    #[inline]
    pub(crate) fn set_applied_index(&self, lsn: Lsn) {
        self.apply_line
            .applied_index
            .store(lsn.0, Ordering::Release);
    }

    #[inline]
    pub(crate) fn role(&self) -> RaftRole {
        u8_to_role(self.role.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn term(&self) -> RaftTerm {
        RaftTerm(self.term.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn leader_id(&self) -> Option<NodeId> {
        let raw = self.leader_id.load(Ordering::Acquire);
        if raw == 0 { None } else { Some(NodeId(raw)) }
    }

    #[inline]
    pub(crate) fn hot_standby(&self) -> Option<NodeId> {
        let raw = self.hot_standby.load(Ordering::Acquire);
        if raw == 0 { None } else { Some(NodeId(raw)) }
    }

    #[inline]
    pub(crate) fn commit_index(&self) -> Lsn {
        Lsn(self.apply_line.commit_index.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn applied_index(&self) -> Lsn {
        Lsn(self.apply_line.applied_index.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn is_lease_valid(&self, now_ns: u64) -> bool {
        if self.role() != RaftRole::Leader || self.lead_transferee.load(Ordering::Acquire) != 0 {
            return false;
        }
        if self.mode != TopologyMode::Quorum || self.voter_count.load(Ordering::Acquire) <= 1 {
            return true;
        }
        now_ns <= self.lease_line.lease_deadline_ns.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_within_staleness(&self, now_ns: u64, max_staleness_ns: u64) -> bool {
        if self.role() == RaftRole::Leader {
            return self.is_lease_valid(now_ns);
        }
        let last = self
            .lease_line
            .last_leader_contact_ns
            .load(Ordering::Acquire);
        last > 0 && now_ns.saturating_sub(last) <= max_staleness_ns
    }
}

#[inline]
const fn role_to_u8(r: RaftRole) -> u8 {
    match r {
        RaftRole::Follower => 0,
        RaftRole::PreCandidate => 1,
        RaftRole::Candidate => 2,
        RaftRole::Leader => 3,
    }
}

#[inline]
const fn u8_to_role(v: u8) -> RaftRole {
    match v {
        1 => RaftRole::PreCandidate,
        2 => RaftRole::Candidate,
        3 => RaftRole::Leader,
        _ => RaftRole::Follower,
    }
}

#[inline]
const fn role_to_str(r: RaftRole) -> &'static str {
    match r {
        RaftRole::Follower => "Follower",
        RaftRole::PreCandidate => "PreCandidate",
        RaftRole::Candidate => "Candidate",
        RaftRole::Leader => "Leader",
    }
}

pub(crate) fn format_topology_json(watch: &TopologyWatch, view: &LocalRaftView) -> String {
    let snap = watch.current();
    let mut val = snap
        .to_json()
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "raft_role".into(),
            serde_json::json!(role_to_str(view.role())),
        );
        obj.insert("raft_term".into(), serde_json::json!(view.term().0));
        obj.insert(
            "commit_index".into(),
            serde_json::json!(view.commit_index().0),
        );
        obj.insert(
            "applied_index".into(),
            serde_json::json!(view.applied_index().0),
        );
        obj.insert(
            "leader_id".into(),
            serde_json::json!(view.leader_id().map(|n| n.0)),
        );
        obj.insert(
            "hot_standby".into(),
            serde_json::json!(view.hot_standby().map(|n| n.0)),
        );
    }
    serde_json::to_string(&val).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_peers_and_mode() {
        assert_eq!(
            parse_topology_mode("standalone").unwrap(),
            TopologyMode::Standalone
        );
        assert_eq!(parse_topology_mode("quorum").unwrap(), TopologyMode::Quorum);
        assert_eq!(
            parse_topology_mode("local_async").unwrap(),
            TopologyMode::LocalAsync
        );
        assert!(parse_topology_mode("bad").is_err());

        let specs = parse_peer_specs(
            "1=127.0.0.1:7432:127.0.0.1:5432:voter,2=127.0.0.1:7433:127.0.0.1:5433:hot_standby,3=127.0.0.1:7434:127.0.0.1:5434:learner",
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].node_id, NodeId(1));
        assert_eq!(specs[0].role, ReplicaRole::Voter);
        assert_eq!(specs[1].node_id, NodeId(2));
        assert_eq!(specs[1].role, ReplicaRole::HotStandby);
        assert_eq!(specs[2].node_id, NodeId(3));
        assert_eq!(specs[2].role, ReplicaRole::Learner);
    }
}
