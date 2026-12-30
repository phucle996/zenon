use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError};

use super::{decode_u16_str, encode_u16_str, read_le_u32, read_le_u64};
use crate::native::rows::{
    WireColDesc, WireValue, decode_col_descs, decode_params, encode_col_descs, encode_params,
};

pub const AUTH_REQUIRED_NONE: u8 = 0;
pub const AUTH_REQUIRED_PASSWORD: u8 = 1;
pub const AUTH_REQUIRED_SCRAM: u8 = 2;
pub const AUTH_REQUIRED_CERT_IDENTITY: u8 = 3;

const HELLO_ACK_SIZE: usize = 33;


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
            session_id: read_le_u64(buf, 2),
            ns_id: read_le_u32(buf, 10),
            max_streams: u16::from_le_bytes([buf[14], buf[15]]),
            topology_epoch: read_le_u64(buf, 16),
            identity_epoch: read_le_u64(buf, 24),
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
        let len = read_le_u32(buf, 0) as usize;
        if 4usize.checked_add(len) != Some(buf.len()) {
            return Err(ZenonError::Corruption(format!(
                "invalid PrepareReq length: expected {}, got {}",
                4usize.saturating_add(len),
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
        let topology_epoch = read_le_u64(buf, 0);
        let identity_epoch = read_le_u64(buf, 8);
        let leader_node_id = read_le_u32(buf, 16);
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
    pub fn encode_borrowed(
        sqlstate: [u8; 5],
        code: u16,
        message: &str,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        out.reserve(9 + message.len());
        out.extend_from_slice(&sqlstate);
        out.extend_from_slice(&code.to_le_bytes());
        encode_u16_str(message, "error.message", out)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        Self::encode_borrowed(self.sqlstate, self.code, &self.message, out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 7 {
            return Err(ZenonError::Corruption("truncated ErrorRespPayload".into()));
        }
        let sqlstate = [buf[0], buf[1], buf[2], buf[3], buf[4]];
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
    pub fn encode_borrowed(
        rows_affected: u64,
        tx_id: u64,
        tag: &str,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        out.reserve(18 + tag.len());
        out.extend_from_slice(&rows_affected.to_le_bytes());
        out.extend_from_slice(&tx_id.to_le_bytes());
        encode_u16_str(tag, "ok_ack.tag", out)
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        Self::encode_borrowed(self.rows_affected, self.tx_id, &self.tag, out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 16 {
            return Err(ZenonError::Corruption("truncated OkAckPayload".into()));
        }
        let rows_affected = read_le_u64(buf, 0);
        let tx_id = read_le_u64(buf, 8);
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

pub fn encode_l4_auth_payload(username: &str, password: &str, out: &mut Vec<u8>) {
    let user_bytes = username.as_bytes();
    let pass_bytes = password.as_bytes();
    let ulen = user_bytes.len().min(u16::MAX as usize);
    let plen = pass_bytes.len().min(u16::MAX as usize);
    out.reserve(4 + ulen + plen);
    out.extend_from_slice(&(ulen as u16).to_le_bytes());
    out.extend_from_slice(&user_bytes[..ulen]);
    out.extend_from_slice(&(plen as u16).to_le_bytes());
    out.extend_from_slice(&pass_bytes[..plen]);
}

pub fn decode_l4_auth_payload(payload: &[u8]) -> Result<(&str, &str)> {
    if payload.len() < 2 {
        return Err(ZenonError::Corruption(
            "truncated l4 auth username length".into(),
        ));
    }
    let user_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let Some(user_end) = 2usize.checked_add(user_len) else {
        return Err(ZenonError::Corruption("truncated l4 auth payload".into()));
    };
    let Some(pass_start) = user_end.checked_add(2) else {
        return Err(ZenonError::Corruption("truncated l4 auth payload".into()));
    };
    if payload.len() < pass_start {
        return Err(ZenonError::Corruption("truncated l4 auth payload".into()));
    }
    let username = std::str::from_utf8(&payload[2..user_end])
        .map_err(|_| ZenonError::Corruption("invalid UTF-8 l4 auth username".into()))?;
    let pass_len = u16::from_le_bytes([payload[user_end], payload[user_end + 1]]) as usize;
    let Some(pass_end) = pass_start.checked_add(pass_len) else {
        return Err(ZenonError::Corruption("invalid l4 auth payload length".into()));
    };
    if payload.len() != pass_end {
        return Err(ZenonError::Corruption(format!(
            "invalid l4 auth payload length: expected {pass_end}, got {}",
            payload.len()
        )));
    }
    let password = std::str::from_utf8(&payload[pass_start..pass_end])
        .map_err(|_| ZenonError::Corruption("invalid UTF-8 l4 auth password".into()))?;
    Ok((username, password))
}
