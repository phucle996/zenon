use serde::{Deserialize, Serialize};
use zenon_core::{Result, RowLockMode, RowLockPolicy, ZenonError};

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

