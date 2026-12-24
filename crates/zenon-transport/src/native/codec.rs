use serde::{Deserialize, Serialize};
use zenon_core::{Result, RowLockMode, RowLockPolicy, ZenonError};

use super::rows::{
    WireColDesc, WireValue, decode_col_descs, decode_params, encode_col_descs, encode_params,
};

pub const AUTH_REQUIRED_NONE: u8 = 0;
pub const AUTH_REQUIRED_PASSWORD: u8 = 1;
pub const AUTH_REQUIRED_SCRAM: u8 = 2;
pub const AUTH_REQUIRED_CERT_IDENTITY: u8 = 3;

const HELLO_ACK_SIZE: usize = 33;

fn encode_u16_str(s: &str, field: &str, out: &mut Vec<u8>) -> Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| ZenonError::InvalidArg(format!("{field} exceeds u16::MAX")))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn decode_u16_str(buf: &[u8], cursor: &mut usize, field: &str) -> Result<String> {
    if *cursor + 2 > buf.len() {
        return Err(ZenonError::Corruption(format!("truncated {field} length")));
    }
    let len = u16::from_le_bytes([buf[*cursor], buf[*cursor + 1]]) as usize;
    *cursor += 2;
    if *cursor + len > buf.len() {
        return Err(ZenonError::Corruption(format!("truncated {field} bytes")));
    }
    let s = std::str::from_utf8(&buf[*cursor..*cursor + len])
        .map_err(|_| ZenonError::Corruption(format!("invalid UTF-8 in {field}")))?
        .to_owned();
    *cursor += len;
    Ok(s)
}

pub const HELLO_CAP_PRODUCER_ID: u32 = 1 << 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReq {
    pub client_version: u16,
    pub capabilities: u32,
    pub user: String,
    pub ns_name: String,
    #[serde(default)]
    pub producer_id: String,
}

impl HelloReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let caps = if !self.producer_id.is_empty() {
            self.capabilities | HELLO_CAP_PRODUCER_ID
        } else {
            self.capabilities & !HELLO_CAP_PRODUCER_ID
        };
        out.reserve(12 + self.user.len() + self.ns_name.len() + self.producer_id.len());
        out.extend_from_slice(&self.client_version.to_le_bytes());
        out.extend_from_slice(&caps.to_le_bytes());
        encode_u16_str(&self.user, "hello.user", out)?;
        encode_u16_str(&self.ns_name, "hello.ns_name", out)?;
        if !self.producer_id.is_empty() {
            encode_u16_str(&self.producer_id, "hello.producer_id", out)?;
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 6 {
            return Err(ZenonError::Corruption("truncated HelloReq".into()));
        }
        let client_version = u16::from_le_bytes([buf[0], buf[1]]);
        let raw_caps = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let mut cursor = 6usize;
        let user = decode_u16_str(buf, &mut cursor, "hello.user")?;
        let ns_name = decode_u16_str(buf, &mut cursor, "hello.ns_name")?;
        let producer_id = if (raw_caps & HELLO_CAP_PRODUCER_ID) != 0 {
            let pid = decode_u16_str(buf, &mut cursor, "hello.producer_id")?;
            if pid.is_empty() {
                return Err(ZenonError::Corruption(
                    "empty hello.producer_id with capability flag set".into(),
                ));
            }
            pid
        } else {
            String::new()
        };
        if cursor != buf.len() {
            return Err(ZenonError::Corruption("trailing bytes in HelloReq".into()));
        }
        Ok(Self {
            client_version,
            capabilities: raw_caps & !HELLO_CAP_PRODUCER_ID,
            user,
            ns_name,
            producer_id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAck {
    pub server_version: u16,
    pub session_id: u64,
    pub ns_id: u32,
    pub max_streams: u16,
    pub topology_epoch: u64,
    pub identity_epoch: u64,
    pub auth_required: u8,
}

impl HelloAck {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.auth_required > AUTH_REQUIRED_CERT_IDENTITY {
            return Err(ZenonError::InvalidArg(format!(
                "invalid hello.auth_required: {}",
                self.auth_required
            )));
        }
        out.reserve(HELLO_ACK_SIZE);
        out.extend_from_slice(&self.server_version.to_le_bytes());
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&self.ns_id.to_le_bytes());
        out.extend_from_slice(&self.max_streams.to_le_bytes());
        out.extend_from_slice(&self.topology_epoch.to_le_bytes());
        out.extend_from_slice(&self.identity_epoch.to_le_bytes());
        out.push(self.auth_required);
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != HELLO_ACK_SIZE {
            return Err(ZenonError::Corruption(format!(
                "invalid HelloAck length: expected {HELLO_ACK_SIZE}, got {}",
                buf.len()
            )));
        }
        let auth_required = buf[32];
        if auth_required > AUTH_REQUIRED_CERT_IDENTITY {
            return Err(ZenonError::Corruption(format!(
                "invalid hello.auth_required: {auth_required}"
            )));
        }
        Ok(Self {
            server_version: u16::from_le_bytes([buf[0], buf[1]]),
            session_id: u64::from_le_bytes(buf[2..10].try_into().unwrap()),
            ns_id: u32::from_le_bytes(buf[10..14].try_into().unwrap()),
            max_streams: u16::from_le_bytes([buf[14], buf[15]]),
            topology_epoch: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            identity_epoch: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            auth_required,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareReq {
    pub sql: String,
}

impl PrepareReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let len = u32::try_from(self.sql.len())
            .map_err(|_| ZenonError::InvalidArg("prepare.sql exceeds u32::MAX".into()))?;
        out.reserve(4 + self.sql.len());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(self.sql.as_bytes());
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 4 {
            return Err(ZenonError::Corruption("truncated PrepareReq".into()));
        }
        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if buf.len() != 4 + len {
            return Err(ZenonError::Corruption(format!(
                "invalid PrepareReq length: expected {}, got {}",
                4 + len,
                buf.len()
            )));
        }
        let sql = std::str::from_utf8(&buf[4..])
            .map_err(|_| ZenonError::Corruption("invalid UTF-8 in PrepareReq".into()))?
            .to_owned();
        Ok(Self { sql })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareAck {
    pub stmt_id: u32,
    pub param_count: u16,
    pub columns: Vec<WireColDesc>,
}

impl PrepareAck {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let col_count = u16::try_from(self.columns.len())
            .map_err(|_| ZenonError::InvalidArg("prepare.columns exceeds u16::MAX".into()))?;
        out.reserve(8 + self.columns.len() * 8);
        out.extend_from_slice(&self.stmt_id.to_le_bytes());
        out.extend_from_slice(&self.param_count.to_le_bytes());
        out.extend_from_slice(&col_count.to_le_bytes());
        encode_col_descs(&self.columns, out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 8 {
            return Err(ZenonError::Corruption("truncated PrepareAck".into()));
        }
        let stmt_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let param_count = u16::from_le_bytes([buf[4], buf[5]]);
        let col_count = u16::from_le_bytes([buf[6], buf[7]]) as usize;
        let mut cursor = 8usize;
        let columns = decode_col_descs(buf, &mut cursor, col_count)?;
        if cursor != buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in PrepareAck".into(),
            ));
        }
        Ok(Self {
            stmt_id,
            param_count,
            columns,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecPreparedReq {
    pub stmt_id: u32,
    pub params: Vec<WireValue>,
}

impl ExecPreparedReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(&self.stmt_id.to_le_bytes());
        encode_params(&self.params, out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 4 {
            return Err(ZenonError::Corruption("truncated ExecPreparedReq".into()));
        }
        let stmt_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let params = decode_params(&buf[4..])?;
        Ok(Self { stmt_id, params })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyHintPayload {
    pub topology_epoch: u64,
    pub identity_epoch: u64,
    pub leader_node_id: u32,
    pub leader_native_addr: String,
}

impl TopologyHintPayload {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.reserve(22 + self.leader_native_addr.len());
        out.extend_from_slice(&self.topology_epoch.to_le_bytes());
        out.extend_from_slice(&self.identity_epoch.to_le_bytes());
        out.extend_from_slice(&self.leader_node_id.to_le_bytes());
        encode_u16_str(&self.leader_native_addr, "topology.leader_native_addr", out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 20 {
            return Err(ZenonError::Corruption(
                "truncated TopologyHintPayload".into(),
            ));
        }
        let topology_epoch = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let identity_epoch = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let leader_node_id = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        let mut cursor = 20usize;
        let leader_native_addr = decode_u16_str(buf, &mut cursor, "topology.leader_native_addr")?;
        if cursor != buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in TopologyHintPayload".into(),
            ));
        }
        Ok(Self {
            topology_epoch,
            identity_epoch,
            leader_node_id,
            leader_native_addr,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorRespPayload {
    pub sqlstate: [u8; 5],
    pub code: u16,
    pub message: String,
}

impl ErrorRespPayload {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.reserve(9 + self.message.len());
        out.extend_from_slice(&self.sqlstate);
        out.extend_from_slice(&self.code.to_le_bytes());
        encode_u16_str(&self.message, "error.message", out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 7 {
            return Err(ZenonError::Corruption("truncated ErrorRespPayload".into()));
        }
        let sqlstate: [u8; 5] = buf[0..5].try_into().unwrap();
        let code = u16::from_le_bytes([buf[5], buf[6]]);
        let mut cursor = 7usize;
        let message = decode_u16_str(buf, &mut cursor, "error.message")?;
        if cursor != buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in ErrorRespPayload".into(),
            ));
        }
        Ok(Self {
            sqlstate,
            code,
            message,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkAckPayload {
    pub rows_affected: u64,
    pub tx_id: u64,
    pub tag: String,
}

impl OkAckPayload {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.reserve(18 + self.tag.len());
        out.extend_from_slice(&self.rows_affected.to_le_bytes());
        out.extend_from_slice(&self.tx_id.to_le_bytes());
        encode_u16_str(&self.tag, "ok_ack.tag", out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 16 {
            return Err(ZenonError::Corruption("truncated OkAckPayload".into()));
        }
        let rows_affected = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let tx_id = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let mut cursor = 16usize;
        let tag = decode_u16_str(buf, &mut cursor, "ok_ack.tag")?;
        if cursor != buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in OkAckPayload".into(),
            ));
        }
        Ok(Self {
            rows_affected,
            tx_id,
            tag,
        })
    }
}

const LOCK_ACQUIRE_REQ_SIZE: usize = 26;
const LOCK_RELEASE_REQ_SIZE: usize = 10;
const LOCK_CANCEL_REQ_SIZE: usize = 8;
const LOCK_EVENT_PAYLOAD_SIZE: usize = 33;

#[inline]
fn encode_lock_mode(mode: RowLockMode) -> u8 {
    match mode {
        RowLockMode::Shared => 1,
        RowLockMode::Exclusive => 2,
    }
}

#[inline]
fn decode_lock_mode(raw: u8) -> Result<RowLockMode> {
    match raw {
        1 => Ok(RowLockMode::Shared),
        2 => Ok(RowLockMode::Exclusive),
        _ => Err(ZenonError::Corruption(format!("invalid lock mode: {raw}"))),
    }
}

#[inline]
fn encode_lock_policy(policy: RowLockPolicy) -> u8 {
    match policy {
        RowLockPolicy::Wait => 0,
        RowLockPolicy::NoWait => 1,
        RowLockPolicy::SkipLocked => 2,
    }
}

#[inline]
fn decode_lock_policy(raw: u8) -> Result<RowLockPolicy> {
    match raw {
        0 => Ok(RowLockPolicy::Wait),
        1 => Ok(RowLockPolicy::NoWait),
        2 => Ok(RowLockPolicy::SkipLocked),
        _ => Err(ZenonError::Corruption(format!(
            "invalid lock policy: {raw}"
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockAcquireReq {
    pub key: i64,
    pub mode: RowLockMode,
    pub policy: RowLockPolicy,
    pub timeout_ms: u64,
    pub lease_ms: u64,
}

impl LockAcquireReq {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut buf = [0u8; LOCK_ACQUIRE_REQ_SIZE];
        buf[0..8].copy_from_slice(&self.key.to_le_bytes());
        buf[8] = encode_lock_mode(self.mode);
        buf[9] = encode_lock_policy(self.policy);
        buf[10..18].copy_from_slice(&self.timeout_ms.to_le_bytes());
        buf[18..26].copy_from_slice(&self.lease_ms.to_le_bytes());
        out.extend_from_slice(&buf);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != LOCK_ACQUIRE_REQ_SIZE {
            return Err(ZenonError::Corruption(format!(
                "invalid LockAcquireReq length: expected {LOCK_ACQUIRE_REQ_SIZE}, got {}",
                buf.len()
            )));
        }
        let key = i64::from_le_bytes(buf[0..8].try_into().unwrap());
        let mode = decode_lock_mode(buf[8])?;
        let policy = decode_lock_policy(buf[9])?;
        let timeout_ms = u64::from_le_bytes(buf[10..18].try_into().unwrap());
        let lease_ms = u64::from_le_bytes(buf[18..26].try_into().unwrap());
        Ok(Self {
            key,
            mode,
            policy,
            timeout_ms,
            lease_ms,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockReleaseReq {
    pub key: i64,
    pub mode: Option<RowLockMode>,
    pub release_all: bool,
}

impl LockReleaseReq {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut buf = [0u8; LOCK_RELEASE_REQ_SIZE];
        buf[0..8].copy_from_slice(&self.key.to_le_bytes());
        buf[8] = self.mode.map_or(0, encode_lock_mode);
        buf[9] = u8::from(self.release_all);
        out.extend_from_slice(&buf);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != LOCK_RELEASE_REQ_SIZE {
            return Err(ZenonError::Corruption(format!(
                "invalid LockReleaseReq length: expected {LOCK_RELEASE_REQ_SIZE}, got {}",
                buf.len()
            )));
        }
        let key = i64::from_le_bytes(buf[0..8].try_into().unwrap());
        let mode = match buf[8] {
            0 => None,
            raw => Some(decode_lock_mode(raw)?),
        };
        let release_all = match buf[9] {
            0 => false,
            1 => true,
            raw => {
                return Err(ZenonError::Corruption(format!(
                    "invalid release_all flag: {raw}"
                )));
            }
        };
        Ok(Self {
            key,
            mode,
            release_all,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockCancelReq {
    pub waiter_id: u64,
}

impl LockCancelReq {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.reserve(LOCK_CANCEL_REQ_SIZE);
        out.extend_from_slice(&self.waiter_id.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != LOCK_CANCEL_REQ_SIZE {
            return Err(ZenonError::Corruption(format!(
                "invalid LockCancelReq length: expected {LOCK_CANCEL_REQ_SIZE}, got {}",
                buf.len()
            )));
        }
        Ok(Self {
            waiter_id: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
        })
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockEventStatus {
    Granted = 1,
    Queued = 2,
    Denied = 3,
    Timeout = 4,
    Deadlock = 5,
    Revoked = 6,
    Released = 7,
}

impl LockEventStatus {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Granted),
            2 => Some(Self::Queued),
            3 => Some(Self::Denied),
            4 => Some(Self::Timeout),
            5 => Some(Self::Deadlock),
            6 => Some(Self::Revoked),
            7 => Some(Self::Released),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEventPayload {
    pub status: LockEventStatus,
    pub key: i64,
    pub fence_token: u64,
    pub waiter_id: u64,
    pub lease_ms: u64,
}

impl LockEventPayload {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut buf = [0u8; LOCK_EVENT_PAYLOAD_SIZE];
        buf[0] = self.status as u8;
        buf[1..9].copy_from_slice(&self.key.to_le_bytes());
        buf[9..17].copy_from_slice(&self.fence_token.to_le_bytes());
        buf[17..25].copy_from_slice(&self.waiter_id.to_le_bytes());
        buf[25..33].copy_from_slice(&self.lease_ms.to_le_bytes());
        out.extend_from_slice(&buf);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != LOCK_EVENT_PAYLOAD_SIZE {
            return Err(ZenonError::Corruption(format!(
                "invalid LockEventPayload length: expected {LOCK_EVENT_PAYLOAD_SIZE}, got {}",
                buf.len()
            )));
        }
        let status = LockEventStatus::from_u8(buf[0]).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid lock event status: {}", buf[0]))
        })?;
        let key = i64::from_le_bytes(buf[1..9].try_into().unwrap());
        let fence_token = u64::from_le_bytes(buf[9..17].try_into().unwrap());
        let waiter_id = u64::from_le_bytes(buf[17..25].try_into().unwrap());
        let lease_ms = u64::from_le_bytes(buf[25..33].try_into().unwrap());
        Ok(Self {
            status,
            key,
            fence_token,
            waiter_id,
            lease_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxPushReq {
    pub box_name: String,
    pub key: Vec<u8>,
    pub payload: Vec<u8>,
}

impl BoxPushReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let name_len = u16::try_from(self.box_name.len())
            .map_err(|_| ZenonError::InvalidArg("box_name exceeds u16::MAX".into()))?;
        let key_len = u16::try_from(self.key.len())
            .map_err(|_| ZenonError::InvalidArg("box key exceeds u16::MAX".into()))?;
        let pay_len = u32::try_from(self.payload.len())
            .map_err(|_| ZenonError::InvalidArg("box payload exceeds u32::MAX".into()))?;
        let mut hdr = [0u8; 8];
        hdr[0..2].copy_from_slice(&name_len.to_le_bytes());
        hdr[2..4].copy_from_slice(&key_len.to_le_bytes());
        hdr[4..8].copy_from_slice(&pay_len.to_le_bytes());
        append_slices(
            out,
            &[&hdr, self.box_name.as_bytes(), &self.key, &self.payload],
        );
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 8 {
            return Err(ZenonError::Corruption("truncated BoxPushReq".into()));
        }
        let name_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let key_len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        let pay_len = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
        if 8 + name_len + key_len + pay_len != buf.len() {
            return Err(ZenonError::Corruption("BoxPushReq length mismatch".into()));
        }
        let box_name = std::str::from_utf8(&buf[8..8 + name_len])
            .map_err(|_| ZenonError::Corruption("invalid UTF-8 in BoxPushReq.box_name".into()))?
            .to_owned();
        let k_start = 8 + name_len;
        let p_start = k_start + key_len;
        Ok(Self {
            box_name,
            key: buf[k_start..p_start].to_vec(),
            payload: buf[p_start..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxWatchOpenReq {
    pub box_name: String,
    pub max_inflight: u32,
    pub lease_ms: u64,
}

impl BoxWatchOpenReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let name_len = u16::try_from(self.box_name.len())
            .map_err(|_| ZenonError::InvalidArg("box_name exceeds u16::MAX".into()))?;
        let mut hdr = [0u8; 14];
        hdr[0..2].copy_from_slice(&name_len.to_le_bytes());
        hdr[2..6].copy_from_slice(&self.max_inflight.to_le_bytes());
        hdr[6..14].copy_from_slice(&self.lease_ms.to_le_bytes());
        append_slices(out, &[&hdr, self.box_name.as_bytes()]);
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 14 {
            return Err(ZenonError::Corruption("truncated BoxWatchOpenReq".into()));
        }
        let name_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let max_inflight = u32::from_le_bytes(buf[2..6].try_into().unwrap());
        let lease_ms = u64::from_le_bytes(buf[6..14].try_into().unwrap());
        if 14 + name_len != buf.len() {
            return Err(ZenonError::Corruption(
                "BoxWatchOpenReq length mismatch".into(),
            ));
        }
        let box_name = std::str::from_utf8(&buf[14..])
            .map_err(|_| {
                ZenonError::Corruption("invalid UTF-8 in BoxWatchOpenReq.box_name".into())
            })?
            .to_owned();
        Ok(Self {
            box_name,
            max_inflight,
            lease_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxEventPayload {
    pub box_id: u32,
    pub seq: u64,
    pub created_ms: u64,
    pub source_table: u32,
    pub op_flags: u8,
    pub key: Vec<u8>,
    pub payload: Vec<u8>,
}

impl BoxEventPayload {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut hdr = [0u8; 31];
        hdr[0..4].copy_from_slice(&self.box_id.to_le_bytes());
        hdr[4..12].copy_from_slice(&self.seq.to_le_bytes());
        hdr[12..20].copy_from_slice(&self.created_ms.to_le_bytes());
        hdr[20..24].copy_from_slice(&self.source_table.to_le_bytes());
        hdr[24] = self.op_flags;
        hdr[25..27].copy_from_slice(&(self.key.len() as u16).to_le_bytes());
        hdr[27..31].copy_from_slice(&(self.payload.len() as u32).to_le_bytes());
        append_slices(out, &[&hdr, &self.key, &self.payload]);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 31 {
            return Err(ZenonError::Corruption("truncated BoxEventPayload".into()));
        }
        let box_id = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let seq = u64::from_le_bytes(buf[4..12].try_into().unwrap());
        let created_ms = u64::from_le_bytes(buf[12..20].try_into().unwrap());
        let source_table = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        let op_flags = buf[24];
        let key_len = u16::from_le_bytes([buf[25], buf[26]]) as usize;
        let pay_len = u32::from_le_bytes(buf[27..31].try_into().unwrap()) as usize;
        if 31 + key_len + pay_len != buf.len() {
            return Err(ZenonError::Corruption(
                "BoxEventPayload length mismatch".into(),
            ));
        }
        Ok(Self {
            box_id,
            seq,
            created_ms,
            source_table,
            op_flags,
            key: buf[31..31 + key_len].to_vec(),
            payload: buf[31 + key_len..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxAckReq {
    pub box_id: u32,
    pub nack: bool,
    pub seqs: Vec<u64>,
}

impl BoxAckReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let count = u16::try_from(self.seqs.len())
            .map_err(|_| ZenonError::InvalidArg("box ack seqs exceeds u16::MAX".into()))?;
        let mut hdr = [0u8; 7];
        hdr[0..4].copy_from_slice(&self.box_id.to_le_bytes());
        hdr[4] = u8::from(self.nack);
        hdr[5..7].copy_from_slice(&count.to_le_bytes());
        let total = 7 + self.seqs.len() * 8;
        out.reserve(total);
        let old_len = out.len();
        // SAFETY: `out.reserve(total)` guarantees `capacity - old_len >= total` (>= 7),
        // and `out` is uniquely borrowed so it cannot alias `hdr` or `self.seqs`.
        unsafe {
            let mut dst = out.as_mut_ptr().add(old_len);
            std::ptr::copy_nonoverlapping(hdr.as_ptr(), dst, 7);
            dst = dst.add(7);
            for &s in &self.seqs {
                let b = s.to_le_bytes();
                std::ptr::copy_nonoverlapping(b.as_ptr(), dst, 8);
                dst = dst.add(8);
            }
            out.set_len(old_len + total);
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 7 {
            return Err(ZenonError::Corruption("truncated BoxAckReq".into()));
        }
        let box_id = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let nack = match buf[4] {
            0 => false,
            1 => true,
            raw => {
                return Err(ZenonError::Corruption(format!(
                    "invalid BoxAckReq.nack: {raw}"
                )));
            }
        };
        let count = u16::from_le_bytes([buf[5], buf[6]]) as usize;
        if 7 + count * 8 != buf.len() {
            return Err(ZenonError::Corruption("BoxAckReq length mismatch".into()));
        }
        let mut seqs = Vec::with_capacity(count);
        let mut cursor = 7usize;
        for _ in 0..count {
            seqs.push(u64::from_le_bytes(
                buf[cursor..cursor + 8].try_into().unwrap(),
            ));
            cursor += 8;
        }
        Ok(Self { box_id, nack, seqs })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxWatchCloseReq {
    pub box_id: u32,
}

impl BoxWatchCloseReq {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.box_id.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != 4 {
            return Err(ZenonError::Corruption("invalid BoxWatchCloseReq".into()));
        }
        Ok(Self {
            box_id: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
        })
    }
}

#[inline(always)]
fn append_slices(out: &mut Vec<u8>, parts: &[&[u8]]) {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total == 0 {
        return;
    }
    out.reserve(total);
    let old_len = out.len();
    // SAFETY: `out.reserve(total)` guarantees `capacity - old_len >= total` (> 0) and a non-null
    // buffer pointer; `&mut Vec<u8>` guarantees `out` does not alias any slice in `parts`.
    unsafe {
        let mut dst = out.as_mut_ptr().add(old_len);
        for &p in parts {
            std::ptr::copy_nonoverlapping(p.as_ptr(), dst, p.len());
            dst = dst.add(p.len());
        }
        out.set_len(old_len + total);
    }
}
