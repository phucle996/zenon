use std::collections::HashMap;

use zenon_core::{BucketId, Lsn, NamespaceId, Result, TableId, ZenonError};
use zenon_identity::{IdentitySnapshot, PermMask, UserId, check_perm_fast};

use crate::identity::{AttachState, ClientSessionKey, ConnStreamTarget, ProducerId};
use crate::tap::{CommitOpKind, CommitTapEvent, NsReplayRing};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchDeliveryMode {
    Broadcast,
    Group(ProducerId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchGranularity {
    Coalesced,
    OrderedDelta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchOpenReq {
    pub ns_id: NamespaceId,
    pub user_id: UserId,
    pub producer_id: ProducerId,
    pub target: ConnStreamTarget,
    pub table_id: TableId,
    pub mode: WatchDeliveryMode,
    pub granularity: WatchGranularity,
    pub resume_from_lsn: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchOpenStatus {
    Fresh,
    Resumed {
        replayed: usize,
    },
    ResumedWithGap {
        missed_from_lsn: u64,
        resume_lsn: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchOutbound {
    Event {
        target: ConnStreamTarget,
        ns_id: NamespaceId,
        table_id: TableId,
        bucket_id: BucketId,
        lsn: Lsn,
        hlc_ts: u64,
        op: CommitOpKind,
        producer: ProducerId,
        coalesced_count: u32,
    },
    GapDetected {
        target: ConnStreamTarget,
        ns_id: NamespaceId,
        table_id: TableId,
        missed_from_lsn: u64,
        resume_lsn: u64,
    },
    Revoked {
        target: ConnStreamTarget,
        ns_id: NamespaceId,
        table_id: TableId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchConfig {
    pub replay_max_events_per_ns: usize,
    pub resume_ttl_ns: u64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            replay_max_events_per_ns: 4096,
            resume_ttl_ns: 30_000_000_000,
        }
    }
}

#[derive(Debug, Clone)]
struct PendingCoalesce {
    latest_lsn: Lsn,
    latest_hlc: u64,
    last_op: CommitOpKind,
    last_bucket: BucketId,
    last_producer: ProducerId,
    count: u32,
}

#[derive(Debug, Clone)]
struct WatchSubscription {
    session: ClientSessionKey,
    table_id: TableId,
    granularity: WatchGranularity,
    attach: AttachState,
    bound_epoch: u64,
    last_acked_lsn: u64,
    last_delivered_lsn: u64,
    pending_coalesce: Option<PendingCoalesce>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct WatchSubKey {
    session: ClientSessionKey,
    table_id: TableId,
    mode: WatchDeliveryMode,
}

#[derive(Debug, Default)]
struct TableWatchSpace {
    broadcast_keys: Vec<WatchSubKey>,
    groups: HashMap<ProducerId, GroupBucket>,
}

#[derive(Debug, Default)]
struct GroupBucket {
    members: Vec<WatchSubKey>,
    rr_cursor: usize,
}

pub struct WatchEngine {
    cfg: WatchConfig,
    subs: HashMap<WatchSubKey, WatchSubscription>,
    ns_tables: HashMap<(NamespaceId, TableId), TableWatchSpace>,
    replay_rings: HashMap<NamespaceId, NsReplayRing>,
    replay_scratch: Vec<CommitTapEvent>,
    chosen_scratch: Vec<WatchSubKey>,
    revoked_scratch: Vec<WatchSubKey>,
}

impl WatchEngine {
    pub fn new(cfg: WatchConfig) -> Self {
        Self {
            cfg,
            subs: HashMap::new(),
            ns_tables: HashMap::new(),
            replay_rings: HashMap::new(),
            replay_scratch: Vec::with_capacity(64),
            chosen_scratch: Vec::with_capacity(16),
            revoked_scratch: Vec::new(),
        }
    }

    pub fn open_or_resume(
        &mut self,
        req: WatchOpenReq,
        snap: &IdentitySnapshot,
        out: &mut Vec<WatchOutbound>,
    ) -> Result<WatchOpenStatus> {
        let session_cache = snap
            .resolve_session_for_namespace(req.user_id, req.ns_id.0)
            .map_err(|_| ZenonError::AuthFailed("namespace access denied".into()))?;
        let required = PermMask::SELECT | PermMask::WATCH;
        check_perm_fast(&session_cache, snap, required, Some(req.table_id.0))?;

        let session = ClientSessionKey {
            ns_id: req.ns_id,
            user_id: req.user_id,
            producer_id: req.producer_id,
        };
        let key = WatchSubKey {
            session,
            table_id: req.table_id,
            mode: req.mode,
        };

        if let Some(existing) = self.subs.get_mut(&key) {
            existing.attach = AttachState::Attached(req.target);
            existing.bound_epoch = snap.epoch;
            existing.granularity = req.granularity;
            let cursor = req
                .resume_from_lsn
                .unwrap_or(existing.last_acked_lsn.max(existing.last_delivered_lsn));
            return Ok(self.emit_resume_replay(key, req.target, cursor, out));
        }

        let initial_lsn = req.resume_from_lsn.unwrap_or_else(|| {
            self.replay_rings
                .get(&req.ns_id)
                .map_or(0, NsReplayRing::latest_lsn)
        });
        let sub = WatchSubscription {
            session,
            table_id: req.table_id,
            granularity: req.granularity,
            attach: AttachState::Attached(req.target),
            bound_epoch: snap.epoch,
            last_acked_lsn: initial_lsn,
            last_delivered_lsn: initial_lsn,
            pending_coalesce: None,
        };
        self.subs.insert(key, sub);

        let space = self.ns_tables.entry((req.ns_id, req.table_id)).or_default();
        match req.mode {
            WatchDeliveryMode::Broadcast => space.broadcast_keys.push(key),
            WatchDeliveryMode::Group(group_id) => {
                space.groups.entry(group_id).or_default().members.push(key);
            }
        }

        if let Some(from_lsn) = req.resume_from_lsn {
            return Ok(self.emit_resume_replay(key, req.target, from_lsn, out));
        }
        Ok(WatchOpenStatus::Fresh)
    }

    pub fn ack_lsn(
        &mut self,
        session: ClientSessionKey,
        table_id: TableId,
        mode: WatchDeliveryMode,
        lsn: u64,
    ) -> bool {
        let key = WatchSubKey {
            session,
            table_id,
            mode,
        };
        let Some(sub) = self.subs.get_mut(&key) else {
            return false;
        };
        sub.last_acked_lsn = sub.last_acked_lsn.max(lsn);
        true
    }

    pub fn detach_connection(&mut self, conn_id: u64, now_ns: u64) -> usize {
        let mut detached = 0;
        for sub in self.subs.values_mut() {
            if let AttachState::Attached(target) = sub.attach
                && target.conn_id == conn_id
            {
                sub.attach = AttachState::Detached { since_ns: now_ns };
                sub.pending_coalesce = None;
                detached += 1;
            }
        }
        detached
    }

    pub fn close_stream(&mut self, target: ConnStreamTarget) -> usize {
        self.revoked_scratch.clear();
        for (&k, v) in &self.subs {
            if v.attach.target() == Some(target) {
                self.revoked_scratch.push(k);
            }
        }
        let n = self.revoked_scratch.len();
        for i in 0..n {
            let key = self.revoked_scratch[i];
            self.remove_sub(key);
        }
        n
    }

    pub fn expire_detached(&mut self, now_ns: u64) -> usize {
        let ttl = self.cfg.resume_ttl_ns;
        self.revoked_scratch.clear();
        for (&k, v) in &self.subs {
            if let AttachState::Detached { since_ns } = v.attach
                && now_ns.saturating_sub(since_ns) >= ttl
            {
                self.revoked_scratch.push(k);
            }
        }
        let n = self.revoked_scratch.len();
        for i in 0..n {
            let key = self.revoked_scratch[i];
            self.remove_sub(key);
        }
        n
    }

    pub fn ingest_commit(
        &mut self,
        event: &CommitTapEvent,
        snap: &IdentitySnapshot,
        out: &mut Vec<WatchOutbound>,
    ) {
        let ring = self
            .replay_rings
            .entry(event.ns_id)
            .or_insert_with(|| NsReplayRing::new(self.cfg.replay_max_events_per_ns));
        ring.push(*event);

        let Some(space) = self.ns_tables.get_mut(&(event.ns_id, event.table_id)) else {
            return;
        };
        self.chosen_scratch.clear();
        for &key in &space.broadcast_keys {
            self.chosen_scratch.push(key);
        }
        for group in space.groups.values_mut() {
            if let Some(member_key) = select_alive_group_member(group, &self.subs, event.bucket_id)
            {
                self.chosen_scratch.push(member_key);
            }
        }

        self.revoked_scratch.clear();
        for idx in 0..self.chosen_scratch.len() {
            let key = self.chosen_scratch[idx];
            let Some(sub) = self.subs.get_mut(&key) else {
                continue;
            };
            let Some(target) = sub.attach.target() else {
                continue;
            };
            if sub.bound_epoch != snap.epoch {
                if !verify_watch_perm(sub.session.user_id, sub.session.ns_id, sub.table_id, snap) {
                    out.push(WatchOutbound::Revoked {
                        target,
                        ns_id: sub.session.ns_id,
                        table_id: sub.table_id,
                    });
                    self.revoked_scratch.push(key);
                    continue;
                }
                sub.bound_epoch = snap.epoch;
            }
            match sub.granularity {
                WatchGranularity::OrderedDelta => {
                    sub.last_delivered_lsn = sub.last_delivered_lsn.max(event.lsn.0);
                    out.push(WatchOutbound::Event {
                        target,
                        ns_id: event.ns_id,
                        table_id: event.table_id,
                        bucket_id: event.bucket_id,
                        lsn: event.lsn,
                        hlc_ts: event.hlc_ts,
                        op: event.op,
                        producer: event.producer,
                        coalesced_count: 1,
                    });
                }
                WatchGranularity::Coalesced => match &mut sub.pending_coalesce {
                    Some(p) => {
                        p.latest_lsn = p.latest_lsn.max(event.lsn);
                        p.latest_hlc = p.latest_hlc.max(event.hlc_ts);
                        p.last_op = event.op;
                        p.last_bucket = event.bucket_id;
                        p.last_producer = event.producer;
                        p.count = p.count.saturating_add(1);
                    }
                    None => {
                        sub.pending_coalesce = Some(PendingCoalesce {
                            latest_lsn: event.lsn,
                            latest_hlc: event.hlc_ts,
                            last_op: event.op,
                            last_bucket: event.bucket_id,
                            last_producer: event.producer,
                            count: 1,
                        });
                    }
                },
            }
        }
        let rev_count = self.revoked_scratch.len();
        for i in 0..rev_count {
            let key = self.revoked_scratch[i];
            self.remove_sub(key);
        }
    }

    pub fn flush_coalesced(&mut self, out: &mut Vec<WatchOutbound>) {
        for sub in self.subs.values_mut() {
            let Some(target) = sub.attach.target() else {
                continue;
            };
            let Some(p) = sub.pending_coalesce.take() else {
                continue;
            };
            sub.last_delivered_lsn = sub.last_delivered_lsn.max(p.latest_lsn.0);
            out.push(WatchOutbound::Event {
                target,
                ns_id: sub.session.ns_id,
                table_id: sub.table_id,
                bucket_id: p.last_bucket,
                lsn: p.latest_lsn,
                hlc_ts: p.latest_hlc,
                op: p.last_op,
                producer: p.last_producer,
                coalesced_count: p.count,
            });
        }
    }

    pub fn reconcile_identity_epoch(
        &mut self,
        snap: &IdentitySnapshot,
        out: &mut Vec<WatchOutbound>,
    ) -> usize {
        self.revoked_scratch.clear();
        for (&key, sub) in &mut self.subs {
            if sub.bound_epoch == snap.epoch {
                continue;
            }
            if verify_watch_perm(sub.session.user_id, sub.session.ns_id, sub.table_id, snap) {
                sub.bound_epoch = snap.epoch;
            } else {
                if let Some(target) = sub.attach.target() {
                    out.push(WatchOutbound::Revoked {
                        target,
                        ns_id: sub.session.ns_id,
                        table_id: sub.table_id,
                    });
                }
                self.revoked_scratch.push(key);
            }
        }
        let n = self.revoked_scratch.len();
        for i in 0..n {
            let key = self.revoked_scratch[i];
            self.remove_sub(key);
        }
        n
    }

    #[inline(always)]
    pub fn active_subscription_count(&self) -> usize {
        self.subs.len()
    }

    fn emit_resume_replay(
        &mut self,
        key: WatchSubKey,
        target: ConnStreamTarget,
        after_lsn: u64,
        out: &mut Vec<WatchOutbound>,
    ) -> WatchOpenStatus {
        let Some(ring) = self.replay_rings.get(&key.session.ns_id) else {
            return WatchOpenStatus::Resumed { replayed: 0 };
        };
        if after_lsn < ring.evicted_up_to_lsn() {
            let resume_lsn = ring.latest_lsn();
            let missed_from_lsn = after_lsn.saturating_add(1);
            if let Some(sub) = self.subs.get_mut(&key) {
                sub.last_delivered_lsn = resume_lsn;
            }
            out.push(WatchOutbound::GapDetected {
                target,
                ns_id: key.session.ns_id,
                table_id: key.table_id,
                missed_from_lsn,
                resume_lsn,
            });
            return WatchOpenStatus::ResumedWithGap {
                missed_from_lsn,
                resume_lsn,
            };
        }

        self.replay_scratch.clear();
        ring.collect_after(key.table_id, after_lsn, &mut self.replay_scratch);
        let replayed = self.replay_scratch.len();
        let mut max_lsn = after_lsn;
        for ev in &self.replay_scratch {
            max_lsn = max_lsn.max(ev.lsn.0);
            out.push(WatchOutbound::Event {
                target,
                ns_id: ev.ns_id,
                table_id: ev.table_id,
                bucket_id: ev.bucket_id,
                lsn: ev.lsn,
                hlc_ts: ev.hlc_ts,
                op: ev.op,
                producer: ev.producer,
                coalesced_count: 1,
            });
        }
        if let Some(sub) = self.subs.get_mut(&key) {
            sub.last_delivered_lsn = sub.last_delivered_lsn.max(max_lsn);
        }
        WatchOpenStatus::Resumed { replayed }
    }

    fn remove_sub(&mut self, key: WatchSubKey) {
        self.subs.remove(&key);
        if let Some(space) = self.ns_tables.get_mut(&(key.session.ns_id, key.table_id)) {
            match key.mode {
                WatchDeliveryMode::Broadcast => {
                    space.broadcast_keys.retain(|k| *k != key);
                }
                WatchDeliveryMode::Group(group_id) => {
                    if let Some(g) = space.groups.get_mut(&group_id) {
                        g.members.retain(|k| *k != key);
                        if g.members.is_empty() {
                            space.groups.remove(&group_id);
                        }
                    }
                }
            }
            if space.broadcast_keys.is_empty() && space.groups.is_empty() {
                self.ns_tables.remove(&(key.session.ns_id, key.table_id));
            }
        }
    }
}

fn select_alive_group_member(
    group: &mut GroupBucket,
    subs: &HashMap<WatchSubKey, WatchSubscription>,
    bucket_id: BucketId,
) -> Option<WatchSubKey> {
    let total = group.members.len();
    if total == 0 {
        return None;
    }
    let mut idx = if bucket_id.0 != 0 {
        (bucket_id.0 as usize) % total
    } else {
        let s = if group.rr_cursor < total {
            group.rr_cursor
        } else {
            group.rr_cursor % total
        };
        group.rr_cursor = if s + 1 == total { 0 } else { s + 1 };
        s
    };
    for _ in 0..total {
        if let Some(&key) = group.members.get(idx)
            && subs.get(&key).is_some_and(|s| s.attach.target().is_some())
        {
            return Some(key);
        }
        idx += 1;
        if idx == total {
            idx = 0;
        }
    }
    None
}

#[inline]
fn verify_watch_perm(
    user_id: UserId,
    ns_id: NamespaceId,
    table_id: TableId,
    snap: &IdentitySnapshot,
) -> bool {
    let Ok(cache) = snap.resolve_session_for_namespace(user_id, ns_id.0) else {
        return false;
    };
    check_perm_fast(
        &cache,
        snap,
        PermMask::SELECT | PermMask::WATCH,
        Some(table_id.0),
    )
    .is_ok()
}
