use zenon_core::{CoreId, Lsn, NodeId, RaftTerm, Result, TabletId, ZenonError};

use crate::mode::{ReplicaDesc, ReplicaRole};

use super::state::{
    CoalescedHeartbeat, CoalescedHeartbeatAck, ConfChangeOp, EntryPayload, HeartbeatAckEntry,
    HeartbeatEntry, LogEntry, RaftMessage,
};

const RAFT_WIRE_VERSION: u8 = 1;
const MAX_RAFT_WIRE_ENTRIES: usize = 65_536;
const MAX_RAFT_WIRE_HB_ENTRIES: usize = 65_536;
const MAX_RAFT_WIRE_BYTES: usize = 64 * 1024 * 1024;

const TAG_PRE_VOTE_REQ: u8 = 1;
const TAG_PRE_VOTE_RESP: u8 = 2;
const TAG_VOTE_REQ: u8 = 3;
const TAG_VOTE_RESP: u8 = 4;
const TAG_APPEND_ENTRIES: u8 = 5;
const TAG_APPEND_RESP: u8 = 6;
const TAG_COALESCED_HB: u8 = 7;
const TAG_COALESCED_HB_ACK: u8 = 8;
const TAG_TIMEOUT_NOW: u8 = 9;
const TAG_INSTALL_SNAPSHOT: u8 = 10;
const TAG_INSTALL_SNAPSHOT_RESP: u8 = 11;
const TAG_READ_INDEX_REQ: u8 = 12;
const TAG_READ_INDEX_RESP: u8 = 13;

const PAYLOAD_DATA: u8 = 1;
const PAYLOAD_CONF: u8 = 2;
const PAYLOAD_NOOP: u8 = 3;

const CONF_ADD_LEARNER: u8 = 1;
const CONF_PROMOTE_VOTER: u8 = 2;
const CONF_DEMOTE_LEARNER: u8 = 3;
const CONF_REMOVE_REPLICA: u8 = 4;
const CONF_SET_HOT_STANDBY: u8 = 5;
const CONF_TRANSFER_LEADER: u8 = 6;

#[inline(always)]
fn role_to_u8(role: ReplicaRole) -> u8 {
    match role {
        ReplicaRole::Voter => 0,
        ReplicaRole::HotStandby => 1,
        ReplicaRole::Learner => 2,
        ReplicaRole::Spare => 3,
    }
}

#[inline(always)]
fn role_from_u8(v: u8) -> Result<ReplicaRole> {
    match v {
        0 => Ok(ReplicaRole::Voter),
        1 => Ok(ReplicaRole::HotStandby),
        2 => Ok(ReplicaRole::Learner),
        3 => Ok(ReplicaRole::Spare),
        _ => Err(err_wire("invalid replica role")),
    }
}

#[cold]
#[inline(never)]
fn err_wire(msg: &'static str) -> ZenonError {
    ZenonError::Corruption(msg.into())
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    #[inline(always)]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline(always)]
    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline(always)]
    fn take_u8(&mut self) -> Result<u8> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(err_wire("truncated raft binary message"));
        };
        self.pos += 1;
        Ok(b)
    }

    #[inline(always)]
    fn take_bool(&mut self) -> Result<bool> {
        match self.take_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(err_wire("invalid bool in raft binary message")),
        }
    }

    #[inline(always)]
    fn take_u16(&mut self) -> Result<u16> {
        let end = self.pos.checked_add(2).ok_or_else(|| err_wire("raft wire overflow"))?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| err_wire("truncated u16"))?;
        self.pos = end;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    #[inline(always)]
    fn take_u32(&mut self) -> Result<u32> {
        let end = self.pos.checked_add(4).ok_or_else(|| err_wire("raft wire overflow"))?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| err_wire("truncated u32"))?;
        self.pos = end;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    #[inline(always)]
    fn take_u64(&mut self) -> Result<u64> {
        let end = self.pos.checked_add(8).ok_or_else(|| err_wire("raft wire overflow"))?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| err_wire("truncated u64"))?;
        self.pos = end;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    #[inline]
    fn take_bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.take_u32()? as usize;
        if len > MAX_RAFT_WIRE_BYTES {
            return Err(err_wire("raft binary field exceeds maximum"));
        }
        let end = self.pos.checked_add(len).ok_or_else(|| err_wire("raft wire overflow"))?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| err_wire("truncated bytes"))?;
        self.pos = end;
        Ok(slice.to_vec())
    }
}

#[inline]
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_RAFT_WIRE_BYTES {
        return Err(ZenonError::InvalidArg("raft binary payload exceeds limit".into()));
    }
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub fn encode_conf_change_into(op: &ConfChangeOp, out: &mut Vec<u8>) {
    match op {
        ConfChangeOp::AddLearner(desc) => {
            out.push(CONF_ADD_LEARNER);
            out.extend_from_slice(&desc.node_id.0.to_le_bytes());
            out.extend_from_slice(&desc.core_id.0.to_le_bytes());
            out.push(role_to_u8(desc.role));
        }
        ConfChangeOp::PromoteVoter(id) => {
            out.push(CONF_PROMOTE_VOTER);
            out.extend_from_slice(&id.0.to_le_bytes());
        }
        ConfChangeOp::DemoteLearner(id) => {
            out.push(CONF_DEMOTE_LEARNER);
            out.extend_from_slice(&id.0.to_le_bytes());
        }
        ConfChangeOp::RemoveReplica(id) => {
            out.push(CONF_REMOVE_REPLICA);
            out.extend_from_slice(&id.0.to_le_bytes());
        }
        ConfChangeOp::SetHotStandby(opt) => {
            out.push(CONF_SET_HOT_STANDBY);
            match opt {
                Some(id) => {
                    out.push(1);
                    out.extend_from_slice(&id.0.to_le_bytes());
                }
                None => {
                    out.push(0);
                    out.extend_from_slice(&0u32.to_le_bytes());
                }
            }
        }
        ConfChangeOp::TransferLeader(id) => {
            out.push(CONF_TRANSFER_LEADER);
            out.extend_from_slice(&id.0.to_le_bytes());
        }
    }
}

fn decode_conf_change_from(r: &mut WireReader<'_>) -> Result<ConfChangeOp> {
    match r.take_u8()? {
        CONF_ADD_LEARNER => {
            let node_id = NodeId(r.take_u32()?);
            let core_id = CoreId(r.take_u16()?);
            let role = role_from_u8(r.take_u8()?)?;
            Ok(ConfChangeOp::AddLearner(ReplicaDesc {
                node_id,
                core_id,
                role,
            }))
        }
        CONF_PROMOTE_VOTER => Ok(ConfChangeOp::PromoteVoter(NodeId(r.take_u32()?))),
        CONF_DEMOTE_LEARNER => Ok(ConfChangeOp::DemoteLearner(NodeId(r.take_u32()?))),
        CONF_REMOVE_REPLICA => Ok(ConfChangeOp::RemoveReplica(NodeId(r.take_u32()?))),
        CONF_SET_HOT_STANDBY => {
            let has = r.take_bool()?;
            let id = r.take_u32()?;
            Ok(ConfChangeOp::SetHotStandby(has.then_some(NodeId(id))))
        }
        CONF_TRANSFER_LEADER => Ok(ConfChangeOp::TransferLeader(NodeId(r.take_u32()?))),
        _ => Err(err_wire("unknown conf change tag")),
    }
}

pub fn decode_conf_change(buf: &[u8]) -> Result<ConfChangeOp> {
    let mut r = WireReader::new(buf);
    let op = decode_conf_change_from(&mut r)?;
    if r.remaining() != 0 {
        return Err(err_wire("trailing bytes in conf change"));
    }
    Ok(op)
}

#[inline(never)]
pub fn encode_raft_msg_into(msg: &RaftMessage, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.push(RAFT_WIRE_VERSION);
    match msg {
        RaftMessage::PreVoteReq {
            tablet_id,
            next_term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            out.reserve(37);
            out.push(TAG_PRE_VOTE_REQ);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&next_term.0.to_le_bytes());
            out.extend_from_slice(&candidate_id.0.to_le_bytes());
            out.extend_from_slice(&last_log_index.0.to_le_bytes());
            out.extend_from_slice(&last_log_term.0.to_le_bytes());
        }
        RaftMessage::PreVoteResp {
            tablet_id,
            term,
            voter_id,
            granted,
        } => {
            out.reserve(22);
            out.push(TAG_PRE_VOTE_RESP);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&voter_id.0.to_le_bytes());
            out.push(u8::from(*granted));
        }
        RaftMessage::VoteReq {
            tablet_id,
            term,
            candidate_id,
            last_log_index,
            last_log_term,
            from_transfer,
        } => {
            out.reserve(38);
            out.push(TAG_VOTE_REQ);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&candidate_id.0.to_le_bytes());
            out.extend_from_slice(&last_log_index.0.to_le_bytes());
            out.extend_from_slice(&last_log_term.0.to_le_bytes());
            out.push(u8::from(*from_transfer));
        }
        RaftMessage::VoteResp {
            tablet_id,
            term,
            voter_id,
            granted,
        } => {
            out.reserve(22);
            out.push(TAG_VOTE_RESP);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&voter_id.0.to_le_bytes());
            out.push(u8::from(*granted));
        }
        RaftMessage::AppendEntries {
            tablet_id,
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
            read_seq,
        } => {
            if entries.len() > MAX_RAFT_WIRE_ENTRIES {
                return Err(ZenonError::InvalidArg("append entries count exceeds limit".into()));
            }
            out.reserve(57 + entries.len() * 24);
            out.push(TAG_APPEND_ENTRIES);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&leader_id.0.to_le_bytes());
            out.extend_from_slice(&prev_log_index.0.to_le_bytes());
            out.extend_from_slice(&prev_log_term.0.to_le_bytes());
            out.extend_from_slice(&leader_commit.0.to_le_bytes());
            out.extend_from_slice(&read_seq.to_le_bytes());
            out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for entry in entries {
                out.extend_from_slice(&entry.term.0.to_le_bytes());
                out.extend_from_slice(&entry.index.0.to_le_bytes());
                match &entry.payload {
                    EntryPayload::Data(bytes) => {
                        out.push(PAYLOAD_DATA);
                        put_bytes(out, bytes)?;
                    }
                    EntryPayload::ConfChange(op) => {
                        out.push(PAYLOAD_CONF);
                        encode_conf_change_into(op, out);
                    }
                    EntryPayload::Noop => {
                        out.push(PAYLOAD_NOOP);
                    }
                }
            }
        }
        RaftMessage::AppendResp {
            tablet_id,
            term,
            follower_id,
            match_index,
            success,
            reject_hint,
            read_seq,
        } => {
            out.reserve(46);
            out.push(TAG_APPEND_RESP);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&follower_id.0.to_le_bytes());
            out.extend_from_slice(&match_index.0.to_le_bytes());
            out.push(u8::from(*success));
            out.extend_from_slice(&reject_hint.0.to_le_bytes());
            out.extend_from_slice(&read_seq.to_le_bytes());
        }
        RaftMessage::CoalescedHeartbeat(hb) => {
            if hb.entries.len() > MAX_RAFT_WIRE_HB_ENTRIES {
                return Err(ZenonError::InvalidArg("heartbeat batch exceeds limit".into()));
            }
            out.reserve(9 + hb.entries.len() * 33);
            out.push(TAG_COALESCED_HB);
            out.extend_from_slice(&hb.from_node.0.to_le_bytes());
            out.extend_from_slice(&(hb.entries.len() as u32).to_le_bytes());
            for e in &hb.entries {
                out.extend_from_slice(&e.tablet_id.0.to_le_bytes());
                out.extend_from_slice(&e.term.0.to_le_bytes());
                out.extend_from_slice(&e.leader_commit.0.to_le_bytes());
                out.extend_from_slice(&e.read_seq.to_le_bytes());
                out.push(u8::from(e.quiescent));
            }
        }
        RaftMessage::CoalescedHeartbeatAck(ack) => {
            if ack.entries.len() > MAX_RAFT_WIRE_HB_ENTRIES {
                return Err(ZenonError::InvalidArg("heartbeat ack batch exceeds limit".into()));
            }
            out.reserve(9 + ack.entries.len() * 33);
            out.push(TAG_COALESCED_HB_ACK);
            out.extend_from_slice(&ack.from_node.0.to_le_bytes());
            out.extend_from_slice(&(ack.entries.len() as u32).to_le_bytes());
            for e in &ack.entries {
                out.extend_from_slice(&e.tablet_id.0.to_le_bytes());
                out.extend_from_slice(&e.term.0.to_le_bytes());
                out.extend_from_slice(&e.match_index.0.to_le_bytes());
                out.extend_from_slice(&e.read_seq.to_le_bytes());
                out.push(u8::from(e.success));
            }
        }
        RaftMessage::TimeoutNow { tablet_id, term } => {
            out.reserve(17);
            out.push(TAG_TIMEOUT_NOW);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
        }
        RaftMessage::InstallSnapshot {
            tablet_id,
            term,
            leader_id,
            last_included_index,
            last_included_term,
            pax_pages_bytes,
            hot_delta_bytes,
        } => {
            out.reserve(45 + pax_pages_bytes.len() + hot_delta_bytes.len());
            out.push(TAG_INSTALL_SNAPSHOT);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&leader_id.0.to_le_bytes());
            out.extend_from_slice(&last_included_index.0.to_le_bytes());
            out.extend_from_slice(&last_included_term.0.to_le_bytes());
            put_bytes(out, pax_pages_bytes)?;
            put_bytes(out, hot_delta_bytes)?;
        }
        RaftMessage::InstallSnapshotResp {
            tablet_id,
            term,
            follower_id,
            last_included_index,
            success,
        } => {
            out.reserve(30);
            out.push(TAG_INSTALL_SNAPSHOT_RESP);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&term.0.to_le_bytes());
            out.extend_from_slice(&follower_id.0.to_le_bytes());
            out.extend_from_slice(&last_included_index.0.to_le_bytes());
            out.push(u8::from(*success));
        }
        RaftMessage::ReadIndexReq {
            tablet_id,
            from_node,
            req_id,
        } => {
            out.reserve(21);
            out.push(TAG_READ_INDEX_REQ);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&from_node.0.to_le_bytes());
            out.extend_from_slice(&req_id.to_le_bytes());
        }
        RaftMessage::ReadIndexResp {
            tablet_id,
            req_id,
            read_index,
            valid_until_ns,
            ok,
        } => {
            out.reserve(34);
            out.push(TAG_READ_INDEX_RESP);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&req_id.to_le_bytes());
            out.extend_from_slice(&read_index.0.to_le_bytes());
            out.extend_from_slice(&valid_until_ns.to_le_bytes());
            out.push(u8::from(*ok));
        }
    }
    Ok(())
}

#[inline(never)]
pub fn decode_raft_msg(buf: &[u8]) -> Result<RaftMessage> {
    let mut r = WireReader::new(buf);
    if r.take_u8()? != RAFT_WIRE_VERSION {
        return Err(err_wire("unsupported raft wire version"));
    }
    let msg = match r.take_u8()? {
        TAG_PRE_VOTE_REQ => RaftMessage::PreVoteReq {
            tablet_id: TabletId(r.take_u64()?),
            next_term: RaftTerm(r.take_u64()?),
            candidate_id: NodeId(r.take_u32()?),
            last_log_index: Lsn(r.take_u64()?),
            last_log_term: RaftTerm(r.take_u64()?),
        },
        TAG_PRE_VOTE_RESP => RaftMessage::PreVoteResp {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
            voter_id: NodeId(r.take_u32()?),
            granted: r.take_bool()?,
        },
        TAG_VOTE_REQ => RaftMessage::VoteReq {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
            candidate_id: NodeId(r.take_u32()?),
            last_log_index: Lsn(r.take_u64()?),
            last_log_term: RaftTerm(r.take_u64()?),
            from_transfer: r.take_bool()?,
        },
        TAG_VOTE_RESP => RaftMessage::VoteResp {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
            voter_id: NodeId(r.take_u32()?),
            granted: r.take_bool()?,
        },
        TAG_APPEND_ENTRIES => {
            let tablet_id = TabletId(r.take_u64()?);
            let term = RaftTerm(r.take_u64()?);
            let leader_id = NodeId(r.take_u32()?);
            let prev_log_index = Lsn(r.take_u64()?);
            let prev_log_term = RaftTerm(r.take_u64()?);
            let leader_commit = Lsn(r.take_u64()?);
            let read_seq = r.take_u64()?;
            let count = r.take_u32()? as usize;
            if count > MAX_RAFT_WIRE_ENTRIES
                || count.checked_mul(17).is_none_or(|min_b| min_b > r.remaining())
            {
                return Err(err_wire("append entries count exceeds payload bounds"));
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let e_term = RaftTerm(r.take_u64()?);
                let e_index = Lsn(r.take_u64()?);
                let payload = match r.take_u8()? {
                    PAYLOAD_DATA => EntryPayload::Data(r.take_bytes()?),
                    PAYLOAD_CONF => EntryPayload::ConfChange(decode_conf_change_from(&mut r)?),
                    PAYLOAD_NOOP => EntryPayload::Noop,
                    _ => return Err(err_wire("unknown raft entry payload tag")),
                };
                entries.push(LogEntry {
                    term: e_term,
                    index: e_index,
                    payload,
                });
            }
            RaftMessage::AppendEntries {
                tablet_id,
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                read_seq,
            }
        }
        TAG_APPEND_RESP => RaftMessage::AppendResp {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
            follower_id: NodeId(r.take_u32()?),
            match_index: Lsn(r.take_u64()?),
            success: r.take_bool()?,
            reject_hint: Lsn(r.take_u64()?),
            read_seq: r.take_u64()?,
        },
        TAG_COALESCED_HB => {
            let from_node = NodeId(r.take_u32()?);
            let count = r.take_u32()? as usize;
            if count > MAX_RAFT_WIRE_HB_ENTRIES
                || count.checked_mul(33).is_none_or(|need| need != r.remaining())
            {
                return Err(err_wire("invalid coalesced heartbeat count"));
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push(HeartbeatEntry {
                    tablet_id: TabletId(r.take_u64()?),
                    term: RaftTerm(r.take_u64()?),
                    leader_commit: Lsn(r.take_u64()?),
                    read_seq: r.take_u64()?,
                    quiescent: r.take_bool()?,
                });
            }
            RaftMessage::CoalescedHeartbeat(CoalescedHeartbeat { from_node, entries })
        }
        TAG_COALESCED_HB_ACK => {
            let from_node = NodeId(r.take_u32()?);
            let count = r.take_u32()? as usize;
            if count > MAX_RAFT_WIRE_HB_ENTRIES
                || count.checked_mul(33).is_none_or(|need| need != r.remaining())
            {
                return Err(err_wire("invalid coalesced heartbeat ack count"));
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push(HeartbeatAckEntry {
                    tablet_id: TabletId(r.take_u64()?),
                    term: RaftTerm(r.take_u64()?),
                    match_index: Lsn(r.take_u64()?),
                    read_seq: r.take_u64()?,
                    success: r.take_bool()?,
                });
            }
            RaftMessage::CoalescedHeartbeatAck(CoalescedHeartbeatAck { from_node, entries })
        }
        TAG_TIMEOUT_NOW => RaftMessage::TimeoutNow {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
        },
        TAG_INSTALL_SNAPSHOT => RaftMessage::InstallSnapshot {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
            leader_id: NodeId(r.take_u32()?),
            last_included_index: Lsn(r.take_u64()?),
            last_included_term: RaftTerm(r.take_u64()?),
            pax_pages_bytes: r.take_bytes()?,
            hot_delta_bytes: r.take_bytes()?,
        },
        TAG_INSTALL_SNAPSHOT_RESP => RaftMessage::InstallSnapshotResp {
            tablet_id: TabletId(r.take_u64()?),
            term: RaftTerm(r.take_u64()?),
            follower_id: NodeId(r.take_u32()?),
            last_included_index: Lsn(r.take_u64()?),
            success: r.take_bool()?,
        },
        TAG_READ_INDEX_REQ => RaftMessage::ReadIndexReq {
            tablet_id: TabletId(r.take_u64()?),
            from_node: NodeId(r.take_u32()?),
            req_id: r.take_u64()?,
        },
        TAG_READ_INDEX_RESP => RaftMessage::ReadIndexResp {
            tablet_id: TabletId(r.take_u64()?),
            req_id: r.take_u64()?,
            read_index: Lsn(r.take_u64()?),
            valid_until_ns: r.take_u64()?,
            ok: r.take_bool()?,
        },
        _ => return Err(err_wire("unknown raft message tag")),
    };
    if r.remaining() != 0 {
        return Err(err_wire("trailing bytes in raft binary message"));
    }
    Ok(msg)
}
