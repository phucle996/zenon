use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError};

use super::append_slices;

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

