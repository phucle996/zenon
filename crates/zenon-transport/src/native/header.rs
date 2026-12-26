use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError, crc32c, crc32c_append};

pub const ZNW1_MAGIC: u32 = 0x5A4E_5731;
pub const ZNW1_HEADER_SIZE: usize = 32;
pub const ZNW1_MAX_FRAME_BYTES: usize = 32 * 1024;
pub const ZNW1_MAX_PAYLOAD: usize = ZNW1_MAX_FRAME_BYTES - ZNW1_HEADER_SIZE;
pub const ZNW1_IDEMPOTENT_SEQ_BIT: u64 = 1u64 << 63;

const _: () = assert!(std::mem::size_of::<NativeFrameHeader>() == ZNW1_HEADER_SIZE);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeOp {
    Hello = 1,
    AuthScramStart = 2,
    AuthScramContinue = 3,
    AuthPassword = 4,
    Query = 5,
    Prepare = 6,
    ExecPrepared = 7,
    BeginTx = 8,
    CommitTx = 9,
    RollbackTx = 10,
    BatchExec = 11,
    ChunkData = 12,
    CreditAck = 13,
    TopologyHint = 14,
    Ping = 15,
    Close = 16,
    OkAck = 17,
    ErrorResp = 18,
    WatchOpen = 19,
    WatchEvent = 20,
    WatchAck = 21,
    WatchClose = 22,
    ListenOpen = 23,
    NotifySend = 24,
    NotifyPush = 25,
    ListenClose = 26,
    LockAcquire = 27,
    LockRelease = 28,
    LockEvent = 29,
    LockCancel = 30,
    BoxPush = 31,
    BoxWatchOpen = 32,
    BoxEvent = 33,
    BoxAck = 34,
    BoxWatchClose = 35,
    FetchMetadata = 36,
    MetadataResp = 37,
}

impl NativeOp {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Hello),
            2 => Some(Self::AuthScramStart),
            3 => Some(Self::AuthScramContinue),
            4 => Some(Self::AuthPassword),
            5 => Some(Self::Query),
            6 => Some(Self::Prepare),
            7 => Some(Self::ExecPrepared),
            8 => Some(Self::BeginTx),
            9 => Some(Self::CommitTx),
            10 => Some(Self::RollbackTx),
            11 => Some(Self::BatchExec),
            12 => Some(Self::ChunkData),
            13 => Some(Self::CreditAck),
            14 => Some(Self::TopologyHint),
            15 => Some(Self::Ping),
            16 => Some(Self::Close),
            17 => Some(Self::OkAck),
            18 => Some(Self::ErrorResp),
            19 => Some(Self::WatchOpen),
            20 => Some(Self::WatchEvent),
            21 => Some(Self::WatchAck),
            22 => Some(Self::WatchClose),
            23 => Some(Self::ListenOpen),
            24 => Some(Self::NotifySend),
            25 => Some(Self::NotifyPush),
            26 => Some(Self::ListenClose),
            27 => Some(Self::LockAcquire),
            28 => Some(Self::LockRelease),
            29 => Some(Self::LockEvent),
            30 => Some(Self::LockCancel),
            31 => Some(Self::BoxPush),
            32 => Some(Self::BoxWatchOpen),
            33 => Some(Self::BoxEvent),
            34 => Some(Self::BoxAck),
            35 => Some(Self::BoxWatchClose),
            36 => Some(Self::FetchMetadata),
            37 => Some(Self::MetadataResp),
            _ => None,
        }
    }
}

pub struct NativeFlags;

impl NativeFlags {
    pub const EOS: u8 = 1 << 0;
    pub const ERROR: u8 = 1 << 1;
    pub const COLUMNAR: u8 = 1 << 2;
    pub const CRC32C: u8 = 1 << 3;
    pub const READ_ONLY: u8 = 1 << 4;
    pub const PUSH: u8 = 1 << 5;
    pub const COALESCED: u8 = 1 << 6;
    pub const GAP: u8 = 1 << 7;
}

// QUIRK: `tx_id` precedes `payload_len` so `#[repr(C)]` has natural 8-byte alignment at offset 16 with zero padding and exact 32-byte size.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeFrameHeader {
    pub magic: u32,
    pub stream_id: u32,
    pub ns_id: u32,
    pub op: u8,
    pub flags: u8,
    pub bucket_id: u16,
    pub tx_id: u64,
    pub payload_len: u32,
    pub crc32c: u32,
}

#[inline(never)]
pub fn encode_znw1_header_asm(
    hdr: &NativeFrameHeader,
    payload: &[u8],
    out_hdr: &mut [u8; ZNW1_HEADER_SIZE],
) {
    out_hdr[0..4].copy_from_slice(&ZNW1_MAGIC.to_le_bytes());
    out_hdr[4..8].copy_from_slice(&hdr.stream_id.to_le_bytes());
    out_hdr[8..12].copy_from_slice(&hdr.ns_id.to_le_bytes());
    out_hdr[12] = hdr.op;
    out_hdr[13] = hdr.flags;
    out_hdr[14..16].copy_from_slice(&hdr.bucket_id.to_le_bytes());
    out_hdr[16..24].copy_from_slice(&hdr.tx_id.to_le_bytes());
    out_hdr[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());

    let csum = if (hdr.flags & NativeFlags::CRC32C) != 0 {
        crc32c_append(crc32c(&out_hdr[0..28]), payload)
    } else {
        0u32
    };
    out_hdr[28..32].copy_from_slice(&csum.to_le_bytes());
}

#[inline(never)]
pub fn decode_znw1_header_asm(buf: &[u8; ZNW1_HEADER_SIZE]) -> Option<NativeFrameHeader> {
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != ZNW1_MAGIC {
        return None;
    }
    let op = buf[12];
    NativeOp::from_u8(op)?;
    let payload_len = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    if (payload_len as usize) > ZNW1_MAX_PAYLOAD {
        return None;
    }
    Some(NativeFrameHeader {
        magic,
        stream_id: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        ns_id: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        op,
        flags: buf[13],
        bucket_id: u16::from_le_bytes([buf[14], buf[15]]),
        tx_id: u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]),
        payload_len,
        crc32c: u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
    })
}

pub fn encode_znw1_frame(hdr: &NativeFrameHeader, payload: &[u8], out: &mut [u8]) -> Result<usize> {
    if NativeOp::from_u8(hdr.op).is_none() {
        return Err(ZenonError::InvalidArg(format!(
            "invalid znw1 op: {}",
            hdr.op
        )));
    }
    if payload.len() > ZNW1_MAX_PAYLOAD {
        return Err(ZenonError::InvalidArg(format!(
            "znw1 payload {} exceeds max {}",
            payload.len(),
            ZNW1_MAX_PAYLOAD
        )));
    }
    let frame_len = ZNW1_HEADER_SIZE + payload.len();
    if out.len() < frame_len {
        return Err(ZenonError::InvalidArg(format!(
            "znw1 output buffer {} smaller than frame {}",
            out.len(),
            frame_len
        )));
    }

    let hdr_out: &mut [u8; ZNW1_HEADER_SIZE] = (&mut out[..ZNW1_HEADER_SIZE])
        .try_into()
        .expect("slice length equals ZNW1_HEADER_SIZE");
    encode_znw1_header_asm(hdr, payload, hdr_out);
    out[ZNW1_HEADER_SIZE..frame_len].copy_from_slice(payload);
    Ok(frame_len)
}

pub fn decode_znw1_frame(buf: &[u8]) -> Result<(NativeFrameHeader, &[u8])> {
    if buf.len() < ZNW1_HEADER_SIZE {
        return Err(ZenonError::Corruption(format!(
            "truncated znw1 header: {} bytes",
            buf.len()
        )));
    }
    let hdr_bytes: &[u8; ZNW1_HEADER_SIZE] = buf[..ZNW1_HEADER_SIZE]
        .try_into()
        .expect("slice length equals ZNW1_HEADER_SIZE");
    let hdr = decode_znw1_header_asm(hdr_bytes)
        .ok_or_else(|| ZenonError::Corruption("invalid znw1 frame header".into()))?;
    let frame_len = ZNW1_HEADER_SIZE + (hdr.payload_len as usize);
    if buf.len() < frame_len {
        return Err(ZenonError::Corruption(format!(
            "truncated znw1 payload: need {frame_len}, got {}",
            buf.len()
        )));
    }
    let payload = &buf[ZNW1_HEADER_SIZE..frame_len];
    if (hdr.flags & NativeFlags::CRC32C) != 0 {
        let actual_crc = crc32c_append(crc32c(&buf[0..28]), payload);
        if actual_crc != hdr.crc32c {
            return Err(ZenonError::Corruption(format!(
                "znw1 crc32c mismatch: expected 0x{:08X}, got 0x{actual_crc:08X}",
                hdr.crc32c
            )));
        }
    }
    Ok((hdr, payload))
}
