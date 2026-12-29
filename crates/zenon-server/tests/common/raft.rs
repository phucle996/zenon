use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, RaftConfig, ReplicaRole, ServerConfig, TopologyMode,
    ZenonServer,
};
use zenon_sim::wire::{pick_free_port, temp_data_dir, wait_until};

pub fn start_3node_quorum_cluster(
    tag: &str,
    writer_cores: usize,
) -> (Vec<ZenonServer>, Vec<PathBuf>) {
    let mut client_addrs = Vec::new();
    let mut peer_addrs = Vec::new();
    for _ in 0..3 {
        client_addrs.push(SocketAddr::from(([127, 0, 0, 1], pick_free_port())));
        peer_addrs.push(SocketAddr::from(([127, 0, 0, 1], pick_free_port())));
    }
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: peer_addrs[i],
            client_addr: client_addrs[i],
            role: ReplicaRole::Voter,
            domain: FailureDomain {
                region: "r1".into(),
                zone: format!("az-{}", i + 1),
                rack: format!("rack-{}", i + 1),
            },
        })
        .collect();

    let mut dirs = Vec::new();
    let mut servers = Vec::new();
    for i in 0..3 {
        let dir = temp_data_dir(&format!("{tag}_n{}", i + 1));
        let cfg = ServerConfig {
            listen_addr: client_addrs[i],
            data_dir: dir.clone(),
            cores: 2,
            writer_cores,
            default_ns_shards: 4,
            default_ns_replicas: 3,
            auth: AuthMode::Trust,
            topology_mode: TopologyMode::Quorum,
            node_id: NodeId((i + 1) as u32),
            peer_listen_addr: Some(peer_addrs[i]),
            peers: peers.clone(),
            raft_config: RaftConfig {
                heartbeat_interval_ns: 30_000_000,
                standby_election_timeout_ns: 120_000_000,
                election_timeout_ns: 220_000_000,
                lease_duration_ns: 90_000_000,
                max_clock_skew_ns: 5_000_000,
                quiescent_idle_ticks: 0,
                max_inflight_msgs: 64,
            },
            shadow_interval: Duration::from_secs(30),
            ..ServerConfig::default()
        };
        dirs.push(dir);
        servers.push(ZenonServer::start(cfg).unwrap());
    }
    assert!(wait_until(Duration::from_secs(8), || {
        servers.iter().any(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
    }));
    (servers, dirs)
}
