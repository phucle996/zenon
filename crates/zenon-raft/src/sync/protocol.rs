use std::mem::{align_of, size_of};

use zenon_core::{Result, ZenonError, crc32c};

pub const SYNC_CHUNK_HEADER_SIZE: usize = 48;
pub const SYNC_CREDIT_PAYLOAD_SIZE: usize = 24;

pub const SYNC_FLAG_EOS_PHASE: u8 = 1 << 0;
pub const SYNC_FLAG_HW_CRC: u8 = 1 << 1;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncPhase {
    ColdPax = 1,
    HotSnapshot = 2,
    WalDelta = 3,
    CutoverReady = 4,
}

impl SyncPhase {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ColdPax),
            2 => Some(Self::HotSnapshot),
            3 => Some(Self::WalDelta),
            4 => Some(Self::CutoverReady),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncCreditStatus {
    Ok = 0,
    CutoverComplete = 1,
    Abort = 2,
}

impl SyncCreditStatus {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::CutoverComplete),
            2 => Some(Self::Abort),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncChunkHeader {
    pub sync_id: u64,
    pub tablet_id: u64,
    pub base_lsn: u64,
    pub chunk_seq: u32,
    pub total_chunks: u32,
    pub payload_len: u32,
    pub payload_crc32c: u32,
    pub ns_id: u32,
    pub phase: u8,
    pub flags: u8,
    pub _reserved: u16,
}

const _: () = assert!(size_of::<SyncChunkHeader>() == SYNC_CHUNK_HEADER_SIZE);
const _: () = assert!(align_of::<SyncChunkHeader>() == 8);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncCreditPayload {
    pub sync_id: u64,
    pub tablet_id: u64,
    pub acked_seq: u32,
    pub granted_credits: u16,
    pub status: u8,
    pub phase: u8,
}

const _: () = assert!(size_of::<SyncCreditPayload>() == SYNC_CREDIT_PAYLOAD_SIZE);
const _: () = assert!(align_of::<SyncCreditPayload>() == 8);

#[inline(never)]
pub fn encode_sync_chunk_header_asm(hdr: &SyncChunkHeader, out: &mut [u8; SYNC_CHUNK_HEADER_SIZE]) {
    out[0..8].copy_from_slice(&hdr.sync_id.to_le_bytes());
    out[8..16].copy_from_slice(&hdr.tablet_id.to_le_bytes());
    out[16..24].copy_from_slice(&hdr.base_lsn.to_le_bytes());
    out[24..28].copy_from_slice(&hdr.chunk_seq.to_le_bytes());
    out[28..32].copy_from_slice(&hdr.total_chunks.to_le_bytes());
    out[32..36].copy_from_slice(&hdr.payload_len.to_le_bytes());
    out[36..40].copy_from_slice(&hdr.payload_crc32c.to_le_bytes());
    out[40..44].copy_from_slice(&hdr.ns_id.to_le_bytes());
    out[44] = hdr.phase;
    out[45] = hdr.flags;
    out[46..48].copy_from_slice(&hdr._reserved.to_le_bytes());
}

#[inline(never)]
pub fn decode_sync_chunk_header_asm(
    buf: &[u8; SYNC_CHUNK_HEADER_SIZE],
) -> Option<SyncChunkHeader> {
    let phase = buf[44];
    SyncPhase::from_u8(phase)?;
    Some(SyncChunkHeader {
        sync_id: u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]),
        tablet_id: u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]),
        base_lsn: u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]),
        chunk_seq: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
        total_chunks: u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
        payload_len: u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
        payload_crc32c: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
        ns_id: u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]),
        phase,
        flags: buf[45],
        _reserved: u16::from_le_bytes([buf[46], buf[47]]),
    })
}

#[cold]
#[inline(never)]
fn err_sync_corrupt(msg: &'static str) -> ZenonError {
    ZenonError::Corruption(msg.into())
}

pub fn encode_sync_chunk_into(
    mut hdr: SyncChunkHeader,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ZenonError::InvalidArg("sync chunk payload exceeds u32::MAX".into()))?;
    hdr.payload_len = payload_len;
    hdr.payload_crc32c = if (hdr.flags & SYNC_FLAG_HW_CRC) != 0 {
        0
    } else {
        crc32c(payload)
    };
    let mut raw_hdr = [0u8; SYNC_CHUNK_HEADER_SIZE];
    encode_sync_chunk_header_asm(&hdr, &mut raw_hdr);
    out.clear();
    out.reserve(SYNC_CHUNK_HEADER_SIZE + payload.len());
    out.extend_from_slice(&raw_hdr);
    out.extend_from_slice(payload);
    Ok(())
}

pub fn decode_sync_chunk(buf: &[u8]) -> Result<(SyncChunkHeader, &[u8])> {
    decode_sync_chunk_verified(buf, false)
}

pub fn decode_sync_chunk_verified(
    buf: &[u8],
    hw_crc_verified: bool,
) -> Result<(SyncChunkHeader, &[u8])> {
    if buf.len() < SYNC_CHUNK_HEADER_SIZE {
        return Err(err_sync_corrupt("truncated sync chunk header"));
    }
    let raw_hdr: &[u8; SYNC_CHUNK_HEADER_SIZE] = (&buf[..SYNC_CHUNK_HEADER_SIZE])
        .try_into()
        .map_err(|_| err_sync_corrupt("invalid sync chunk header"))?;
    let Some(hdr) = decode_sync_chunk_header_asm(raw_hdr) else {
        return Err(err_sync_corrupt("invalid sync chunk phase"));
    };
    let expected = SYNC_CHUNK_HEADER_SIZE.saturating_add(hdr.payload_len as usize);
    if buf.len() != expected {
        return Err(err_sync_corrupt("sync chunk payload length mismatch"));
    }
    let payload = &buf[SYNC_CHUNK_HEADER_SIZE..];
    let skip_sw_crc = hw_crc_verified && (hdr.flags & SYNC_FLAG_HW_CRC) != 0;
    if !skip_sw_crc && crc32c(payload) != hdr.payload_crc32c {
        return Err(err_sync_corrupt("sync chunk crc32c mismatch"));
    }
    Ok((hdr, payload))
}

#[inline]
pub fn encode_sync_credit(credit: &SyncCreditPayload, out: &mut [u8; SYNC_CREDIT_PAYLOAD_SIZE]) {
    out[0..8].copy_from_slice(&credit.sync_id.to_le_bytes());
    out[8..16].copy_from_slice(&credit.tablet_id.to_le_bytes());
    out[16..20].copy_from_slice(&credit.acked_seq.to_le_bytes());
    out[20..22].copy_from_slice(&credit.granted_credits.to_le_bytes());
    out[22] = credit.status;
    out[23] = credit.phase;
}

pub fn decode_sync_credit(buf: &[u8]) -> Result<SyncCreditPayload> {
    if buf.len() != SYNC_CREDIT_PAYLOAD_SIZE {
        return Err(err_sync_corrupt("invalid sync credit length"));
    }
    let status = buf[22];
    if SyncCreditStatus::from_u8(status).is_none() {
        return Err(err_sync_corrupt("invalid sync credit status"));
    }
    let phase = buf[23];
    if SyncPhase::from_u8(phase).is_none() {
        return Err(err_sync_corrupt("invalid sync credit phase"));
    }
    Ok(SyncCreditPayload {
        sync_id: u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]),
        tablet_id: u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]),
        acked_seq: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        granted_credits: u16::from_le_bytes([buf[20], buf[21]]),
        status,
        phase,
    })
}
