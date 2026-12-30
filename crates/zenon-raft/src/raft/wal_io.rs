use zenon_core::{Lsn, RaftTerm, Result, StorageEnv, TabletId, TxId, ZenonError};
use zenon_wal::{CoreWal, WalRecord, WalRecordKind};

use crate::mode::NodeId;

use super::MultiRaftCore;
use super::state::{EntryPayload, LogEntry, OutboundMsg};
use super::wire::{decode_conf_change, encode_conf_change_into};

const WAL_TAG_DATA: u8 = 1;
const WAL_TAG_CONF: u8 = 2;
const WAL_TAG_NOOP: u8 = 3;
const WAL_TAG_HARD_STATE_V1: u8 = 4;
const WAL_TAG_HARD_STATE_V2: u8 = 5;
const WAL_TAG_CONF_BIN: u8 = 6;
pub(super) const HARD_STATE_TABLET_BIT: u64 = 1u64 << 63;
const HARD_STATE_V1_LEN: usize = 22;
const HARD_STATE_V2_LEN: usize = 38;

struct DecodedHardState {
    term: RaftTerm,
    voted_for: Option<NodeId>,
    last_log_index: Lsn,
    snapshot_index: Lsn,
    snapshot_term: RaftTerm,
}

impl MultiRaftCore {
    pub fn persist_ready_entries<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        sync: bool,
    ) -> Result<usize> {
        struct PendingPersistUpdate {
            tablet_id: TabletId,
            persisted_index: Option<Lsn>,
            hard_state: Option<(RaftTerm, Option<NodeId>, Lsn, Lsn, RaftTerm)>,
        }
        let mut count = 0usize;
        let mut updates: Vec<PendingPersistUpdate> = Vec::new();
        for g in self.tablets.values_mut() {
            let start_lsn = g.persisted_index.0.max(g.snapshot_index.0).saturating_add(1);
            let last_lsn = g.last_log_index().0;
            let voted_tx = TxId(g.voted_for.map_or(0, |n| (n.0 as u64) + 1));

            let mut persisted_index = None;
            if start_lsn <= last_lsn {
                for lsn in start_lsn..=last_lsn {
                    let offset = (lsn - g.snapshot_index.0) as usize;
                    let entry = &g.log[offset - 1];
                    let (kind, payload) = match encode_wal_entry(&entry.payload) {
                        Ok(v) => v,
                        Err(e) => {
                            wal.discard_pending();
                            return Err(e);
                        }
                    };
                    let rec = WalRecord {
                        kind,
                        tablet_id: g.tablet_id,
                        raft_term: entry.term,
                        tablet_lsn: entry.index,
                        tx_id: voted_tx,
                        payload,
                    };
                    wal.append_record(&rec);
                    count += 1;
                }
                persisted_index = Some(Lsn(last_lsn));
            }

            let hard_state_dirty = g.current_term != g.persisted_term
                || g.voted_for != g.persisted_voted_for
                || g.log_truncated
                || Lsn(last_lsn) != g.persisted_log_end
                || g.snapshot_index != g.persisted_snapshot_index
                || g.snapshot_term != g.persisted_snapshot_term;
            let mut hard_state = None;
            if hard_state_dirty {
                let hs_rec = WalRecord {
                    kind: WalRecordKind::Checkpoint,
                    tablet_id: hard_state_tablet_id(g.tablet_id),
                    raft_term: g.current_term,
                    tablet_lsn: Lsn(1),
                    tx_id: voted_tx,
                    payload: encode_hard_state(
                        g.current_term,
                        g.voted_for,
                        Lsn(last_lsn),
                        g.snapshot_index,
                        g.snapshot_term,
                    ),
                };
                wal.append_record(&hs_rec);
                hard_state = Some((
                    g.current_term,
                    g.voted_for,
                    Lsn(last_lsn),
                    g.snapshot_index,
                    g.snapshot_term,
                ));
                count += 1;
            }

            if persisted_index.is_some() || hard_state.is_some() {
                updates.push(PendingPersistUpdate {
                    tablet_id: g.tablet_id,
                    persisted_index,
                    hard_state,
                });
            }
        }
        if count > 0
            && let Err(e) = wal.flush_group_commit(sync)
        {
            wal.discard_pending();
            return Err(e);
        }
        for u in updates {
            if let Some(g) = self.tablets.get_mut(&u.tablet_id) {
                if let Some(idx) = u.persisted_index {
                    g.persisted_index = idx;
                }
                if let Some((term, voted_for, log_end, snap_idx, snap_term)) = u.hard_state {
                    g.persisted_term = term;
                    g.persisted_voted_for = voted_for;
                    g.persisted_log_end = log_end;
                    g.persisted_snapshot_index = snap_idx;
                    g.persisted_snapshot_term = snap_term;
                    g.log_truncated = false;
                }
            }
        }
        Ok(count)
    }

    pub fn persist_and_drain_outbox<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        sync: bool,
    ) -> Result<Vec<OutboundMsg>> {
        self.persist_ready_entries(wal, sync)?;
        Ok(self.drain_outbox())
    }

    pub fn recover_raft_state<E: StorageEnv>(&mut self, wal: &mut CoreWal<E>) -> Result<usize> {
        let mut recovered = 0usize;
        let local_node = self.local_node;
        let env_now_ns = wal.env().now_ns();
        for g in self.tablets.values_mut() {
            let hs_records =
                wal.read_tablet_range(hard_state_tablet_id(g.tablet_id), Lsn(1), Lsn(1))?;
            let mut max_log_lsn = Lsn(u64::MAX);
            let mut had_persisted_state = false;

            if let Some(hs_rec) = hs_records.last() {
                let hs = decode_hard_state(&hs_rec.payload)?;
                g.current_term = hs.term;
                g.voted_for = hs.voted_for;
                g.persisted_term = hs.term;
                g.persisted_voted_for = hs.voted_for;
                g.persisted_log_end = hs.last_log_index;
                g.snapshot_index = g.snapshot_index.max(hs.snapshot_index);
                if g.snapshot_index == hs.snapshot_index {
                    g.snapshot_term = hs.snapshot_term;
                }
                g.persisted_snapshot_index = g.snapshot_index;
                g.persisted_snapshot_term = g.snapshot_term;
                g.commit_index = g.commit_index.max(g.snapshot_index);
                g.last_applied = g.last_applied.max(g.snapshot_index);
                g.persisted_index = g.persisted_index.max(g.snapshot_index);
                max_log_lsn = hs.last_log_index;
                had_persisted_state = true;
            }

            let min_log_lsn = Lsn(g.snapshot_index.0.saturating_add(1));
            let records = if max_log_lsn < min_log_lsn {
                Vec::new()
            } else {
                wal.read_tablet_range(g.tablet_id, min_log_lsn, max_log_lsn)?
            };

            if !records.is_empty() {
                had_persisted_state = true;
                g.log.clear();
                let mut prev_term = g.snapshot_term;
                let mut expected_lsn = min_log_lsn.0;
                for rec in records {
                    let payload = decode_wal_entry(&rec.payload)?;
                    if rec.raft_term < prev_term {
                        break;
                    }
                    if rec.tablet_lsn.0 != expected_lsn {
                        return Err(ZenonError::Corruption(format!(
                            "raft wal lsn gap on tablet {:?}: expected {}, got {}",
                            g.tablet_id, expected_lsn, rec.tablet_lsn.0
                        )));
                    }
                    prev_term = rec.raft_term;
                    expected_lsn = expected_lsn.saturating_add(1);
                    if rec.raft_term > g.current_term {
                        g.current_term = rec.raft_term;
                        g.voted_for = None;
                    }
                    if hs_records.is_empty() && rec.tx_id.0 > 0 {
                        g.voted_for = Some(NodeId((rec.tx_id.0 - 1) as u32));
                    }
                    if let EntryPayload::ConfChange(op) = &payload {
                        g.apply_conf_change_membership(op, rec.tablet_lsn, local_node);
                    }
                    g.persisted_index = g.persisted_index.max(rec.tablet_lsn);
                    g.log.push(LogEntry {
                        term: rec.raft_term,
                        index: rec.tablet_lsn,
                        payload,
                    });
                    recovered += 1;
                }
                g.persisted_term = g.current_term;
                g.persisted_voted_for = g.voted_for;
                g.persisted_log_end = g.last_log_index();
            }

            if had_persisted_state {
                let now_ns = g.last_leader_contact_ns.max(env_now_ns);
                g.recovered_at_ns = Some(now_ns);
                g.last_leader_contact_ns = now_ns;
                g.log_truncated = false;
                g.maybe_finalize_joint_config();
            }
        }
        Ok(recovered)
    }
}

#[inline(always)]
fn hard_state_tablet_id(tablet_id: TabletId) -> TabletId {
    TabletId(tablet_id.0 | HARD_STATE_TABLET_BIT)
}

#[inline(always)]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| ZenonError::Corruption("truncated raft hard state".into()))?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Ok(u64::from_le_bytes(buf))
}

#[inline(always)]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| ZenonError::Corruption("truncated raft hard state".into()))?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Ok(u32::from_le_bytes(buf))
}

fn encode_hard_state(
    term: RaftTerm,
    voted_for: Option<NodeId>,
    last_log_index: Lsn,
    snapshot_index: Lsn,
    snapshot_term: RaftTerm,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HARD_STATE_V2_LEN);
    out.push(WAL_TAG_HARD_STATE_V2);
    out.extend_from_slice(&term.0.to_le_bytes());
    match voted_for {
        Some(node) => {
            out.push(1);
            out.extend_from_slice(&node.0.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    out.extend_from_slice(&last_log_index.0.to_le_bytes());
    out.extend_from_slice(&snapshot_index.0.to_le_bytes());
    out.extend_from_slice(&snapshot_term.0.to_le_bytes());
    out
}

fn decode_hard_state(bytes: &[u8]) -> Result<DecodedHardState> {
    let Some(&tag) = bytes.first() else {
        return Err(ZenonError::Corruption(
            "empty raft hard state record".into(),
        ));
    };
    let expected_len = match tag {
        WAL_TAG_HARD_STATE_V1 => HARD_STATE_V1_LEN,
        WAL_TAG_HARD_STATE_V2 => HARD_STATE_V2_LEN,
        _ => {
            return Err(ZenonError::Corruption(
                "invalid raft hard state tag".into(),
            ));
        }
    };
    if bytes.len() != expected_len {
        return Err(ZenonError::Corruption(
            "invalid raft hard state record length".into(),
        ));
    }
    let term = RaftTerm(read_u64_le(bytes, 1)?);
    let voted_for = match bytes[9] {
        0 => None,
        1 => Some(NodeId(read_u32_le(bytes, 10)?)),
        _ => {
            return Err(ZenonError::Corruption(
                "invalid voted_for flag in raft hard state".into(),
            ));
        }
    };
    let last_log_index = Lsn(read_u64_le(bytes, 14)?);
    let (snapshot_index, snapshot_term) = if tag == WAL_TAG_HARD_STATE_V2 {
        (
            Lsn(read_u64_le(bytes, 22)?),
            RaftTerm(read_u64_le(bytes, 30)?),
        )
    } else {
        (Lsn(0), RaftTerm(0))
    };
    Ok(DecodedHardState {
        term,
        voted_for,
        last_log_index,
        snapshot_index,
        snapshot_term,
    })
}

fn encode_wal_entry(payload: &EntryPayload) -> Result<(WalRecordKind, Vec<u8>)> {
    match payload {
        EntryPayload::Data(bytes) => {
            let mut out = Vec::with_capacity(1 + bytes.len());
            out.push(WAL_TAG_DATA);
            out.extend_from_slice(bytes);
            Ok((WalRecordKind::Put, out))
        }
        EntryPayload::ConfChange(op) => {
            let mut out = Vec::with_capacity(16);
            out.push(WAL_TAG_CONF_BIN);
            encode_conf_change_into(op, &mut out);
            Ok((WalRecordKind::TabletSplit, out))
        }
        EntryPayload::Noop => Ok((WalRecordKind::Checkpoint, vec![WAL_TAG_NOOP])),
    }
}

fn decode_wal_entry(bytes: &[u8]) -> Result<EntryPayload> {
    let Some((&tag, rest)) = bytes.split_first() else {
        return Err(ZenonError::Corruption("empty raft wal payload".into()));
    };
    match tag {
        WAL_TAG_DATA => Ok(EntryPayload::Data(rest.to_vec())),
        WAL_TAG_CONF_BIN => Ok(EntryPayload::ConfChange(decode_conf_change(rest)?)),
        WAL_TAG_CONF => {
            let op = serde_json::from_slice(rest)
                .map_err(|e| ZenonError::Corruption(format!("conf change decode: {e}")))?;
            Ok(EntryPayload::ConfChange(op))
        }
        WAL_TAG_NOOP => Ok(EntryPayload::Noop),
        _ => Err(ZenonError::Corruption("unknown raft wal entry tag".into())),
    }
}
