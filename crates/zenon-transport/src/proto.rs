use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError, crc32c, crc32c_append};
use zenon_worker::{CHUNK_SLOT_BYTES, ChunkHeader};

pub const L4_REQ_MAGIC: u32 = 0x5A4C_3452;
pub const L4_REQ_HEADER_SIZE: usize = 24;
pub const L4_REQ_MAX_PAYLOAD: usize = CHUNK_SLOT_BYTES - L4_REQ_HEADER_SIZE;

const _: () = assert!(std::mem::size_of::<L4ReqHeader>() == L4_REQ_HEADER_SIZE);
const _: () = assert!(CHUNK_SLOT_BYTES == 32 * 1024);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum L4ReqOp {
    SqlQuery = 1,
    PointLookupI64 = 2,
    UpdateI64 = 3,
    AggFull = 4,
    AggFilteredGtI64 = 5,
    CreditAck = 6,
    Ping = 7,
    AuthPassword = 8,
}

impl L4ReqOp {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::SqlQuery),
            2 => Some(Self::PointLookupI64),
            3 => Some(Self::UpdateI64),
            4 => Some(Self::AggFull),
            5 => Some(Self::AggFilteredGtI64),
            6 => Some(Self::CreditAck),
            7 => Some(Self::Ping),
            8 => Some(Self::AuthPassword),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct L4ReqHeader {
    pub magic: u32,
    pub req_id: u32,
    pub bucket_id: u16,
    pub tenant_id: u16,
    pub op: u8,
    pub flags: u8,
    pub reserved: u16,
    pub payload_len: u32,
    pub crc32c: u32,
}

#[inline(never)]
pub fn encode_l4_req(
    req_id: u32,
    bucket_id: u16,
    tenant_id: u16,
    op: L4ReqOp,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    if payload.len() > L4_REQ_MAX_PAYLOAD {
        return Err(ZenonError::InvalidArg(format!(
            "l4 req payload {} exceeds max {}",
            payload.len(),
            L4_REQ_MAX_PAYLOAD
        )));
    }
    let frame_len = L4_REQ_HEADER_SIZE + payload.len();
    if out.len() < frame_len {
        return Err(ZenonError::InvalidArg(format!(
            "l4 req output buffer {} smaller than frame {}",
            out.len(),
            frame_len
        )));
    }

    let mut hdr = [0u8; L4_REQ_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&L4_REQ_MAGIC.to_le_bytes());
    hdr[4..8].copy_from_slice(&req_id.to_le_bytes());
    hdr[8..10].copy_from_slice(&bucket_id.to_le_bytes());
    hdr[10..12].copy_from_slice(&tenant_id.to_le_bytes());
    hdr[12] = op as u8;
    hdr[13] = 0;
    hdr[14..16].copy_from_slice(&0u16.to_le_bytes());
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());

    let csum = crc32c_append(crc32c(&hdr[0..20]), payload);
    hdr[20..24].copy_from_slice(&csum.to_le_bytes());

    out[0..L4_REQ_HEADER_SIZE].copy_from_slice(&hdr);
    out[L4_REQ_HEADER_SIZE..frame_len].copy_from_slice(payload);
    Ok(frame_len)
}

#[inline(never)]
pub fn decode_l4_req(buf: &[u8]) -> Result<(L4ReqHeader, &[u8])> {
    if buf.len() < L4_REQ_HEADER_SIZE {
        return Err(ZenonError::Corruption(format!(
            "truncated l4 req header: {} bytes",
            buf.len()
        )));
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != L4_REQ_MAGIC {
        return Err(ZenonError::Corruption(format!(
            "invalid l4 req magic: 0x{magic:08X}"
        )));
    }
    let req_id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let bucket_id = u16::from_le_bytes([buf[8], buf[9]]);
    let tenant_id = u16::from_le_bytes([buf[10], buf[11]]);
    let op = buf[12];
    if L4ReqOp::from_u8(op).is_none() {
        return Err(ZenonError::Corruption(format!("invalid l4 req op: {op}")));
    }
    let flags = buf[13];
    let reserved = u16::from_le_bytes([buf[14], buf[15]]);
    let payload_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let expected_crc = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);

    if (payload_len as usize) > L4_REQ_MAX_PAYLOAD {
        return Err(ZenonError::Corruption(format!(
            "l4 req payload_len {} exceeds max {}",
            payload_len, L4_REQ_MAX_PAYLOAD
        )));
    }
    let frame_len = L4_REQ_HEADER_SIZE + (payload_len as usize);
    if buf.len() < frame_len {
        return Err(ZenonError::Corruption(format!(
            "truncated l4 req payload: need {}, got {}",
            frame_len,
            buf.len()
        )));
    }

    let payload = &buf[L4_REQ_HEADER_SIZE..frame_len];
    let actual_crc = crc32c_append(crc32c(&buf[0..20]), payload);
    if actual_crc != expected_crc {
        return Err(ZenonError::Corruption(format!(
            "l4 req crc32c mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}"
        )));
    }

    Ok((
        L4ReqHeader {
            magic,
            req_id,
            bucket_id,
            tenant_id,
            op,
            flags,
            reserved,
            payload_len,
            crc32c: actual_crc,
        },
        payload,
    ))
}

pub fn encode_l4_auth_payload(username: &str, password: &str, out: &mut Vec<u8>) {
    let user_len = u16::try_from(username.len()).expect("l4 auth username exceeds u16::MAX");
    let pass_len = u16::try_from(password.len()).expect("l4 auth password exceeds u16::MAX");
    out.reserve(4 + username.len() + password.len());
    out.extend_from_slice(&user_len.to_le_bytes());
    out.extend_from_slice(username.as_bytes());
    out.extend_from_slice(&pass_len.to_le_bytes());
    out.extend_from_slice(password.as_bytes());
}

pub fn decode_l4_auth_payload(payload: &[u8]) -> Result<(&str, &str)> {
    if payload.len() < 2 {
        return Err(ZenonError::Corruption(
            "truncated l4 auth username length".into(),
        ));
    }
    let user_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let user_end = 2 + user_len;
    if payload.len() < user_end + 2 {
        return Err(ZenonError::Corruption("truncated l4 auth payload".into()));
    }
    let username = std::str::from_utf8(&payload[2..user_end])
        .map_err(|_| ZenonError::Corruption("invalid UTF-8 l4 auth username".into()))?;
    let pass_len = u16::from_le_bytes([payload[user_end], payload[user_end + 1]]) as usize;
    let pass_start = user_end + 2;
    let pass_end = pass_start + pass_len;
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

pub trait ChunkTransport {
    fn send_chunk_frame(&mut self, frame: &[u8]) -> Result<()>;

    fn recv_chunk_frame(&mut self, slot: &mut [u8]) -> Result<(ChunkHeader, usize)>;
}
