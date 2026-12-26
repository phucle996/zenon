use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use zenon_core::{
    CoreClock, CoreId, NamespaceId, Result, ShardLaneLut, SpscRing, TableId, TabletId,
    pin_thread_to_core,
};
use zenon_topology::{MultiRaftCore, NodeId, RaftConfig, ReplicaDesc, TopologyMode};

use super::WriterWake;

const INTRA_LANE_RING_CAP: usize = 256;

#[derive(Debug, Clone)]
pub(crate) enum IntraLaneMsg {
    RegisterShard {
        tablet_id: TabletId,
        mode: TopologyMode,
        replicas: Vec<ReplicaDesc>,
        leader: Option<NodeId>,
    },
    UnregisterShard {
        tablet_id: TabletId,
    },
    Prepare2pcIntent {
        tx_id: u64,
        ns_id: NamespaceId,
        tablet_id: TabletId,
        reply_lane: u8,
        table_id: TableId,
    },
    Prepare2pcAck {
        tx_id: u64,
        tablet_id: TabletId,
        ok: bool,
    },
    Resolve2pcIntent {
        tx_id: u64,
        tablet_id: TabletId,
        commit: bool,
    },
    Shutdown,
}

pub(crate) struct IntraLaneMesh {
    lane_count: usize,
    lut: ShardLaneLut,
    rings: Vec<Arc<SpscRing<IntraLaneMsg>>>,
    wakes: Vec<Arc<WriterWake>>,
}

impl IntraLaneMesh {
    pub(crate) fn new(lane_count: usize, lane0_wake: Arc<WriterWake>) -> Result<Self> {
        let lanes = lane_count.clamp(1, zenon_core::MAX_NAMESPACE_SHARDS as usize);
        let mut wakes = Vec::with_capacity(lanes);
        wakes.push(lane0_wake);
        for _ in 1..lanes {
            wakes.push(Arc::new(WriterWake::new()?));
        }
        let mut rings = Vec::with_capacity(lanes * lanes);
        for _ in 0..(lanes * lanes) {
            rings.push(Arc::new(SpscRing::with_capacity(INTRA_LANE_RING_CAP)));
        }
        Ok(Self {
            lane_count: lanes,
            lut: ShardLaneLut::new(lanes),
            rings,
            wakes,
        })
    }

    #[inline(always)]
    pub(crate) fn lane_count(&self) -> usize {
        self.lane_count
    }

    #[inline(always)]
    pub(crate) fn lut(&self) -> ShardLaneLut {
        self.lut
    }

    #[inline(always)]
    fn ring_idx(&self, src: usize, dst: usize) -> usize {
        src * self.lane_count + dst
    }

    #[inline]
    pub(crate) fn send(&self, src_lane: usize, dst_lane: usize, msg: IntraLaneMsg) -> bool {
        if src_lane >= self.lane_count || dst_lane >= self.lane_count {
            return false;
        }
        let ok = self.rings[self.ring_idx(src_lane, dst_lane)]
            .try_push(msg)
            .is_ok();
        if ok {
            self.wakes[dst_lane].notify();
        }
        ok
    }

    pub(crate) fn drain_inbox(&self, dst_lane: usize, out: &mut Vec<IntraLaneMsg>) {
        if dst_lane >= self.lane_count {
            return;
        }
        for src in 0..self.lane_count {
            let ring = &self.rings[self.ring_idx(src, dst_lane)];
            while let Some(msg) = ring.try_pop() {
                out.push(msg);
            }
        }
    }

    pub(crate) fn wake_lane(&self, lane: usize) -> Arc<WriterWake> {
        Arc::clone(&self.wakes[lane])
    }

    pub(crate) fn shutdown_secondary_lanes(&self) {
        for dst in 1..self.lane_count {
            let _ = self.send(0, dst, IntraLaneMsg::Shutdown);
            self.wakes[dst].notify_always();
        }
    }

    pub(crate) fn run_local_2pc(
        &self,
        tx_id: u64,
        ns_id: NamespaceId,
        table_id: TableId,
        participants: &[TabletId],
    ) -> bool {
        if self.lane_count <= 1 || participants.len() <= 1 {
            return true;
        }
        let mut remote_lanes = Vec::with_capacity(participants.len());
        for &tid in participants {
            let Some((_, shard_idx)) = zenon_core::decode_shard_tablet_id(tid) else {
                continue;
            };
            let lane = self.lut.lane_for_shard(shard_idx);
            if lane == 0 {
                continue;
            }
            if !self.send(
                0,
                lane,
                IntraLaneMsg::Prepare2pcIntent {
                    tx_id,
                    ns_id,
                    tablet_id: tid,
                    reply_lane: 0,
                    table_id,
                },
            ) {
                for &(sent_lane, sent_tid) in &remote_lanes {
                    let _ = self.send(
                        0,
                        sent_lane,
                        IntraLaneMsg::Resolve2pcIntent {
                            tx_id,
                            tablet_id: sent_tid,
                            commit: false,
                        },
                    );
                }
                return false;
            }
            remote_lanes.push((lane, tid));
        }
        if remote_lanes.is_empty() {
            return true;
        }

        let mut acked = 0usize;
        let mut all_ok = true;
        let mut inbox = Vec::with_capacity(remote_lanes.len());
        let deadline = CoreClock::coarse_ns().saturating_add(500_000_000);
        while acked < remote_lanes.len() {
            inbox.clear();
            self.drain_inbox(0, &mut inbox);
            for msg in inbox.drain(..) {
                if let IntraLaneMsg::Prepare2pcAck {
                    tx_id: ack_tx,
                    tablet_id: ack_tid,
                    ok,
                } = msg
                    && ack_tx == tx_id
                    && remote_lanes.iter().any(|&(_, t)| t == ack_tid)
                {
                    acked += 1;
                    all_ok &= ok;
                }
            }
            if acked < remote_lanes.len() {
                if CoreClock::coarse_ns() >= deadline {
                    all_ok = false;
                    break;
                }
                thread::yield_now();
            }
        }
        for &(lane, tid) in &remote_lanes {
            let _ = self.send(
                0,
                lane,
                IntraLaneMsg::Resolve2pcIntent {
                    tx_id,
                    tablet_id: tid,
                    commit: all_ok,
                },
            );
        }
        all_ok
    }
}

pub(crate) fn spawn_secondary_writer_lanes(
    writer_cores: &[CoreId],
    local_node: NodeId,
    raft_config: RaftConfig,
    mesh: &Arc<IntraLaneMesh>,
    shutdown: &Arc<AtomicBool>,
) -> Result<Vec<JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(writer_cores.len().saturating_sub(1));
    for (lane_idx, &core) in writer_cores.iter().enumerate().skip(1) {
        let lane_mesh = Arc::clone(mesh);
        let lane_wake = mesh.wake_lane(lane_idx);
        let lane_shutdown = Arc::clone(shutdown);
        let handle = thread::Builder::new()
            .name(format!("zenon-writer-{lane_idx}"))
            .spawn(move || {
                run_secondary_writer_lane(
                    lane_idx,
                    core,
                    local_node,
                    raft_config,
                    lane_mesh,
                    lane_wake,
                    lane_shutdown,
                );
            })?;
        handles.push(handle);
    }
    Ok(handles)
}

fn run_secondary_writer_lane(
    lane_idx: usize,
    core: CoreId,
    local_node: NodeId,
    raft_config: RaftConfig,
    mesh: Arc<IntraLaneMesh>,
    wake: Arc<WriterWake>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = pin_thread_to_core(core);
    let Ok(mut raft) = MultiRaftCore::new(local_node, raft_config) else {
        return;
    };
    let mut inbox: Vec<IntraLaneMsg> = Vec::with_capacity(64);
    let mut active_intents: hashbrown::HashMap<(u64, TabletId), (NamespaceId, TableId)> =
        hashbrown::HashMap::new();
    let mut resolved_commits: u64 = 0;

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        inbox.clear();
        mesh.drain_inbox(lane_idx, &mut inbox);
        let now_ns = CoreClock::now_ns();
        let mut stop = false;
        for msg in inbox.drain(..) {
            match msg {
                IntraLaneMsg::RegisterShard {
                    tablet_id,
                    mode,
                    replicas,
                    leader,
                } => {
                    let _ = raft.register_tablet(tablet_id, mode, replicas, leader, now_ns);
                }
                IntraLaneMsg::UnregisterShard { tablet_id } => {
                    let _ = raft.unregister_tablet(tablet_id);
                }
                IntraLaneMsg::Prepare2pcIntent {
                    tx_id,
                    ns_id,
                    tablet_id,
                    reply_lane,
                    table_id,
                } => {
                    let ok = active_intents
                        .insert((tx_id, tablet_id), (ns_id, table_id))
                        .is_none();
                    let _ = mesh.send(
                        lane_idx,
                        reply_lane as usize,
                        IntraLaneMsg::Prepare2pcAck {
                            tx_id,
                            tablet_id,
                            ok,
                        },
                    );
                }
                IntraLaneMsg::Resolve2pcIntent {
                    tx_id,
                    tablet_id,
                    commit,
                } => {
                    if let Some((_ns, _tbl)) = active_intents.remove(&(tx_id, tablet_id))
                        && commit
                    {
                        resolved_commits = resolved_commits.wrapping_add(1);
                    }
                }
                IntraLaneMsg::Prepare2pcAck { .. } => {}
                IntraLaneMsg::Shutdown => {
                    stop = true;
                }
            }
        }
        if stop {
            break;
        }
        if raft.active_tablet_count() > 0 {
            raft.tick(now_ns);
            let _ = raft.drain_outbox();
        }
        wake.sleep_poll(5);
    }
}
