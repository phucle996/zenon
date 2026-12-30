use std::collections::HashMap;

use zenon_core::{Lsn, NamespaceId, Result, TxId, ZenonError};
use zenon_identity::{IdentitySnapshot, PermMask, UserId, check_perm_fast};

use crate::identity::{AttachState, ClientSessionKey, ConnStreamTarget, ProducerId, fnv1a_64};

pub const MAX_NOTIFY_PAYLOAD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotifyDeliveryMode {
    Broadcast,
    Group(ProducerId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenOpenReq<'a> {
    pub ns_id: NamespaceId,
    pub user_id: UserId,
    pub producer_id: ProducerId,
    pub target: ConnStreamTarget,
    pub channel: &'a str,
    pub mode: NotifyDeliveryMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageNotifyReq<'a> {
    pub tx_id: TxId,
    pub ns_id: NamespaceId,
    pub user_id: UserId,
    pub producer: ProducerId,
    pub channel: &'a str,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyOutbound {
    Push {
        target: ConnStreamTarget,
        ns_id: NamespaceId,
        channel_hash: u64,
        lsn: Lsn,
        hlc_ts: u64,
        producer: ProducerId,
        payload: Vec<u8>,
    },
    Revoked {
        target: ConnStreamTarget,
        ns_id: NamespaceId,
        channel_hash: u64,
    },
}

#[derive(Debug, Clone)]
struct StagedNotify {
    ns_id: NamespaceId,
    channel_hash: u64,
    producer: ProducerId,
    payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct NotifyListener {
    session: ClientSessionKey,
    channel_hash: u64,
    attach: AttachState,
    bound_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ListenSubKey {
    session: ClientSessionKey,
    channel_hash: u64,
    mode: NotifyDeliveryMode,
}

#[derive(Debug, Default)]
struct ChannelSpace {
    broadcast_keys: Vec<ListenSubKey>,
    groups: HashMap<ProducerId, NotifyGroup>,
}

#[derive(Debug, Default)]
struct NotifyGroup {
    members: Vec<ListenSubKey>,
    rr_cursor: usize,
}

pub struct NotifyEngine {
    resume_ttl_ns: u64,
    listeners: HashMap<ListenSubKey, NotifyListener>,
    ns_channels: HashMap<(NamespaceId, u64), ChannelSpace>,
    staged_txs: HashMap<TxId, Vec<StagedNotify>>,
    chosen_scratch: Vec<ListenSubKey>,
    revoked_scratch: Vec<ListenSubKey>,
}

impl NotifyEngine {
    pub fn new(resume_ttl_ns: u64) -> Self {
        Self {
            resume_ttl_ns,
            listeners: HashMap::new(),
            ns_channels: HashMap::new(),
            staged_txs: HashMap::new(),
            chosen_scratch: Vec::with_capacity(16),
            revoked_scratch: Vec::new(),
        }
    }

    pub fn open_or_resume_listener(
        &mut self,
        req: ListenOpenReq<'_>,
        snap: &IdentitySnapshot,
    ) -> Result<u64> {
        if req.channel.is_empty() {
            return Err(ZenonError::InvalidArg(
                "notify channel cannot be empty".into(),
            ));
        }
        let session_cache = snap
            .resolve_session_for_namespace(req.user_id, req.ns_id.0)
            .map_err(|_| ZenonError::AuthFailed("namespace access denied".into()))?;
        check_perm_fast(&session_cache, snap, PermMask::LISTEN, None)?;

        let channel_hash = fnv1a_64(req.channel.as_bytes());
        let session = ClientSessionKey {
            ns_id: req.ns_id,
            user_id: req.user_id,
            producer_id: req.producer_id,
        };
        let key = ListenSubKey {
            session,
            channel_hash,
            mode: req.mode,
        };

        if let Some(existing) = self.listeners.get_mut(&key) {
            existing.attach = AttachState::Attached(req.target);
            existing.bound_epoch = snap.epoch;
            return Ok(channel_hash);
        }

        self.listeners.insert(
            key,
            NotifyListener {
                session,
                channel_hash,
                attach: AttachState::Attached(req.target),
                bound_epoch: snap.epoch,
            },
        );
        let space = self
            .ns_channels
            .entry((req.ns_id, channel_hash))
            .or_default();
        match req.mode {
            NotifyDeliveryMode::Broadcast => space.broadcast_keys.push(key),
            NotifyDeliveryMode::Group(gid) => {
                space.groups.entry(gid).or_default().members.push(key);
            }
        }
        Ok(channel_hash)
    }

    pub fn stage_tx_notify(
        &mut self,
        req: StageNotifyReq<'_>,
        snap: &IdentitySnapshot,
    ) -> Result<()> {
        if req.channel.is_empty() {
            return Err(ZenonError::InvalidArg(
                "notify channel cannot be empty".into(),
            ));
        }
        if req.payload.len() > MAX_NOTIFY_PAYLOAD_BYTES {
            return Err(ZenonError::InvalidArg(format!(
                "notify payload exceeds {MAX_NOTIFY_PAYLOAD_BYTES} bytes"
            )));
        }
        let session_cache = snap
            .resolve_session_for_namespace(req.user_id, req.ns_id.0)
            .map_err(|_| ZenonError::AuthFailed("namespace access denied".into()))?;
        check_perm_fast(&session_cache, snap, PermMask::NOTIFY, None)?;

        self.staged_txs
            .entry(req.tx_id)
            .or_default()
            .push(StagedNotify {
                ns_id: req.ns_id,
                channel_hash: fnv1a_64(req.channel.as_bytes()),
                producer: req.producer,
                payload: req.payload.to_vec(),
            });
        Ok(())
    }

    pub fn rollback_tx(&mut self, tx_id: TxId) -> usize {
        self.staged_txs.remove(&tx_id).map_or(0, |v| v.len())
    }

    pub fn commit_tx(
        &mut self,
        tx_id: TxId,
        commit_lsn: Lsn,
        hlc_ts: u64,
        snap: &IdentitySnapshot,
        out: &mut Vec<NotifyOutbound>,
    ) -> usize {
        let Some(staged) = self.staged_txs.remove(&tx_id) else {
            return 0;
        };
        let mut delivered = 0;
        for msg in staged {
            let Some(space) = self.ns_channels.get_mut(&(msg.ns_id, msg.channel_hash)) else {
                continue;
            };
            self.chosen_scratch.clear();
            for &key in &space.broadcast_keys {
                self.chosen_scratch.push(key);
            }
            for group in space.groups.values_mut() {
                if let Some(m) = select_alive_notify_member(group, &self.listeners) {
                    self.chosen_scratch.push(m);
                }
            }

            self.revoked_scratch.clear();
            for idx in 0..self.chosen_scratch.len() {
                let key = self.chosen_scratch[idx];
                let Some(listener) = self.listeners.get_mut(&key) else {
                    continue;
                };
                let Some(target) = listener.attach.target() else {
                    continue;
                };
                if listener.bound_epoch != snap.epoch {
                    if !verify_listen_perm(listener.session.user_id, listener.session.ns_id, snap) {
                        out.push(NotifyOutbound::Revoked {
                            target,
                            ns_id: listener.session.ns_id,
                            channel_hash: listener.channel_hash,
                        });
                        self.revoked_scratch.push(key);
                        continue;
                    }
                    listener.bound_epoch = snap.epoch;
                }
                out.push(NotifyOutbound::Push {
                    target,
                    ns_id: msg.ns_id,
                    channel_hash: msg.channel_hash,
                    lsn: commit_lsn,
                    hlc_ts,
                    producer: msg.producer,
                    payload: msg.payload.clone(),
                });
                delivered += 1;
            }
            let rev_count = self.revoked_scratch.len();
            for i in 0..rev_count {
                let key = self.revoked_scratch[i];
                self.remove_listener(key);
            }
        }
        delivered
    }

    pub fn close_stream(&mut self, target: ConnStreamTarget) -> usize {
        self.revoked_scratch.clear();
        for (&k, v) in &self.listeners {
            if let AttachState::Attached(t) = v.attach
                && t == target
            {
                self.revoked_scratch.push(k);
            }
        }
        let n = self.revoked_scratch.len();
        for i in 0..n {
            let key = self.revoked_scratch[i];
            self.remove_listener(key);
        }
        n
    }

    pub fn detach_connection(&mut self, conn_id: u64, now_ns: u64) -> usize {
        let mut n = 0;
        for listener in self.listeners.values_mut() {
            if let AttachState::Attached(t) = listener.attach
                && t.conn_id == conn_id
            {
                listener.attach = AttachState::Detached { since_ns: now_ns };
                n += 1;
            }
        }
        n
    }

    pub fn expire_detached(&mut self, now_ns: u64) -> usize {
        let ttl = self.resume_ttl_ns;
        self.revoked_scratch.clear();
        for (&k, v) in &self.listeners {
            if let AttachState::Detached { since_ns } = v.attach
                && now_ns.saturating_sub(since_ns) >= ttl
            {
                self.revoked_scratch.push(k);
            }
        }
        let n = self.revoked_scratch.len();
        for i in 0..n {
            let key = self.revoked_scratch[i];
            self.remove_listener(key);
        }
        n
    }

    pub fn reconcile_identity_epoch(
        &mut self,
        snap: &IdentitySnapshot,
        out: &mut Vec<NotifyOutbound>,
    ) -> usize {
        self.revoked_scratch.clear();
        for (&key, listener) in &mut self.listeners {
            if listener.bound_epoch == snap.epoch {
                continue;
            }
            if verify_listen_perm(listener.session.user_id, listener.session.ns_id, snap) {
                listener.bound_epoch = snap.epoch;
            } else {
                if let Some(target) = listener.attach.target() {
                    out.push(NotifyOutbound::Revoked {
                        target,
                        ns_id: listener.session.ns_id,
                        channel_hash: listener.channel_hash,
                    });
                }
                self.revoked_scratch.push(key);
            }
        }
        let n = self.revoked_scratch.len();
        for i in 0..n {
            let key = self.revoked_scratch[i];
            self.remove_listener(key);
        }
        n
    }

    fn remove_listener(&mut self, key: ListenSubKey) {
        self.listeners.remove(&key);
        if let Some(space) = self
            .ns_channels
            .get_mut(&(key.session.ns_id, key.channel_hash))
        {
            match key.mode {
                NotifyDeliveryMode::Broadcast => space.broadcast_keys.retain(|k| *k != key),
                NotifyDeliveryMode::Group(gid) => {
                    if let Some(g) = space.groups.get_mut(&gid) {
                        g.members.retain(|k| *k != key);
                        if g.members.is_empty() {
                            space.groups.remove(&gid);
                        }
                    }
                }
            }
            if space.broadcast_keys.is_empty() && space.groups.is_empty() {
                self.ns_channels
                    .remove(&(key.session.ns_id, key.channel_hash));
            }
        }
    }
}

fn select_alive_notify_member(
    group: &mut NotifyGroup,
    listeners: &HashMap<ListenSubKey, NotifyListener>,
) -> Option<ListenSubKey> {
    let total = group.members.len();
    if total == 0 {
        return None;
    }
    let mut idx = if group.rr_cursor < total {
        group.rr_cursor
    } else {
        group.rr_cursor % total
    };
    group.rr_cursor = if idx + 1 == total { 0 } else { idx + 1 };
    for _ in 0..total {
        if let Some(&key) = group.members.get(idx)
            && listeners
                .get(&key)
                .is_some_and(|l| l.attach.target().is_some())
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
fn verify_listen_perm(user_id: UserId, ns_id: NamespaceId, snap: &IdentitySnapshot) -> bool {
    let Ok(cache) = snap.resolve_session_for_namespace(user_id, ns_id.0) else {
        return false;
    };
    check_perm_fast(&cache, snap, PermMask::LISTEN, None).is_ok()
}
