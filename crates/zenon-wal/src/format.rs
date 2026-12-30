use zenon_core::{
    Lsn, RaftTerm, Result, SECTOR_SIZE, TabletId, TxId, ZenonError, align_up, crc32c, crc32c_append,
};

pub const WAL_RECORD_MAGIC: u32 = 0x5A57_414C;
pub const WAL_BATCH_MAGIC: u32 = 0x5A42_4154;
pub const WAL_VERSION: u8 = 1;
pub const RECORD_HEADER_SIZE: usize = 48;
pub const RECORD_ALIGN: usize = 8;
pub const BATCH_HEADER_SIZE: usize = 40;

pub type TxDurabilityBits = u8;
pub const TX_FLAG_DURABLE: TxDurabilityBits = 1 << 0;
pub const TX_FLAG_ABORTED: TxDurabilityBits = 1 << 1;

#[cold]
#[inline(never)]
fn err_corrupt(msg: &'static str) -> ZenonError {
    ZenonError::Corruption(msg.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WalRecordKind {
    Put = 1,
    Delete = 2,
    TxPrepare = 3,
    TxStage = 4,
    TxCommit = 5,
    TxAbort = 6,
    TabletSplit = 7,
    TabletSeal = 8,
    Checkpoint = 9,
    BoxPush = 10,
    BoxAck = 11,
}

impl WalRecordKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Put),
            2 => Some(Self::Delete),
            3 => Some(Self::TxPrepare),
            4 => Some(Self::TxStage),
            5 => Some(Self::TxCommit),
            6 => Some(Self::TxAbort),
            7 => Some(Self::TabletSplit),
            8 => Some(Self::TabletSeal),
            9 => Some(Self::Checkpoint),
            10 => Some(Self::BoxPush),
            11 => Some(Self::BoxAck),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalRecordMeta {
    pub kind: WalRecordKind,
    pub tablet_id: TabletId,
    pub raft_term: RaftTerm,
    pub tablet_lsn: Lsn,
    pub tx_id: TxId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub kind: WalRecordKind,
    pub tablet_id: TabletId,
    pub raft_term: RaftTerm,
    pub tablet_lsn: Lsn,
    pub tx_id: TxId,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchHeader {
    pub segment_id: u64,
    pub batch_seq: u64,
    pub byte_len: u32,
    pub record_count: u32,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchCheck {
    Valid {
        header: BatchHeader,
        total_aligned_len: usize,
    },
    EmptyTail,
    StaleTail,
    TornTail,
}

#[inline(always)]
pub const fn encoded_record_len(payload_len: usize) -> usize {
    align_up(RECORD_HEADER_SIZE + payload_len, RECORD_ALIGN)
}

pub fn encode_record_parts_into(
    dst: &mut [u8],
    meta: WalRecordMeta,
    effective_lsn: Lsn,
    prefix: &[u8],
    payload: &[u8],
) -> usize {
    let payload_len = prefix.len().saturating_add(payload.len());
    let stride = encoded_record_len(payload_len);
    let Some(out) = dst.get_mut(..stride) else {
        return 0;
    };

    let mut hdr = [0u8; RECORD_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&WAL_RECORD_MAGIC.to_le_bytes());
    hdr[4] = WAL_VERSION;
    hdr[5] = meta.kind as u8;
    hdr[8..16].copy_from_slice(&meta.tablet_id.0.to_le_bytes());
    hdr[16..24].copy_from_slice(&meta.raft_term.0.to_le_bytes());
    hdr[24..32].copy_from_slice(&effective_lsn.0.to_le_bytes());
    hdr[32..40].copy_from_slice(&meta.tx_id.0.to_le_bytes());
    hdr[40..44].copy_from_slice(&(payload_len as u32).to_le_bytes());

    let mut crc = crc32c(&hdr[0..44]);
    if !prefix.is_empty() {
        crc = crc32c_append(crc, prefix);
    }
    crc = crc32c_append(crc, payload);
    hdr[44..48].copy_from_slice(&crc.to_le_bytes());

    if let Some((hdr_dst, rest)) = out.split_at_mut_checked(RECORD_HEADER_SIZE) {
        hdr_dst.copy_from_slice(&hdr);
        if let Some((pre_dst, after_pre)) = rest.split_at_mut_checked(prefix.len()) {
            if !prefix.is_empty() {
                pre_dst.copy_from_slice(prefix);
            }
            if let Some((pay_dst, pad_dst)) = after_pre.split_at_mut_checked(payload.len()) {
                pay_dst.copy_from_slice(payload);
                if !pad_dst.is_empty() {
                    pad_dst.fill(0);
                }
            }
        }
    }
    stride
}

pub fn encode_record_into(dst: &mut [u8], rec: &WalRecord, effective_lsn: Lsn) -> usize {
    encode_record_parts_into(
        dst,
        WalRecordMeta {
            kind: rec.kind,
            tablet_id: rec.tablet_id,
            raft_term: rec.raft_term,
            tablet_lsn: rec.tablet_lsn,
            tx_id: rec.tx_id,
        },
        effective_lsn,
        &[],
        &rec.payload,
    )
}

pub fn decode_record(src: &[u8]) -> Result<(WalRecord, usize)> {
    let Some(hdr) = src.first_chunk::<RECORD_HEADER_SIZE>() else {
        return Err(err_corrupt("truncated wal record header"));
    };
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != WAL_RECORD_MAGIC {
        return Err(err_corrupt("invalid wal record magic"));
    }
    if hdr[4] != WAL_VERSION {
        return Err(err_corrupt("unsupported wal record version"));
    }
    let Some(kind) = WalRecordKind::from_u8(hdr[5]) else {
        return Err(err_corrupt("invalid wal record kind"));
    };
    let reserved = u16::from_le_bytes([hdr[6], hdr[7]]);
    if reserved != 0 {
        return Err(err_corrupt("non-zero wal record reserved"));
    }

    let tablet_id = TabletId(u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]));
    let raft_term = RaftTerm(u64::from_le_bytes([
        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ]));
    let tablet_lsn = Lsn(u64::from_le_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]));
    let tx_id = TxId(u64::from_le_bytes([
        hdr[32], hdr[33], hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ]));
    let payload_len = u32::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]) as usize;
    let stored_crc = u32::from_le_bytes([hdr[44], hdr[45], hdr[46], hdr[47]]);

    let Some(payload_end) = RECORD_HEADER_SIZE.checked_add(payload_len) else {
        return Err(err_corrupt("wal record length overflow"));
    };
    let stride = align_up(payload_end, RECORD_ALIGN);
    if stride > src.len() {
        return Err(err_corrupt("truncated wal record payload"));
    }
    let Some(payload) = src.get(RECORD_HEADER_SIZE..payload_end) else {
        return Err(err_corrupt("truncated wal record payload"));
    };

    let calc_crc = crc32c_append(crc32c(&hdr[0..44]), payload);
    if calc_crc != stored_crc {
        return Err(err_corrupt("wal record crc mismatch"));
    }

    Ok((
        WalRecord {
            kind,
            tablet_id,
            raft_term,
            tablet_lsn,
            tx_id,
            payload: payload.to_vec(),
        },
        stride,
    ))
}

pub(crate) fn finalize_batch(
    buf: &mut [u8],
    segment_id: u64,
    batch_seq: u64,
    body_len: usize,
    record_count: u32,
) -> usize {
    let total_unpadded = BATCH_HEADER_SIZE.saturating_add(body_len);
    let total_aligned = align_up(total_unpadded, SECTOR_SIZE);
    let Some(out) = buf.get_mut(..total_aligned) else {
        return 0;
    };
    let Some((hdr, rest)) = out.split_at_mut_checked(BATCH_HEADER_SIZE) else {
        return 0;
    };
    let Some((body, pad)) = rest.split_at_mut_checked(body_len) else {
        return 0;
    };

    hdr[0..4].copy_from_slice(&WAL_BATCH_MAGIC.to_le_bytes());
    hdr[4..8].copy_from_slice(&(WAL_VERSION as u32).to_le_bytes());
    hdr[8..16].copy_from_slice(&segment_id.to_le_bytes());
    hdr[16..24].copy_from_slice(&batch_seq.to_le_bytes());
    hdr[24..28].copy_from_slice(&(body_len as u32).to_le_bytes());
    hdr[28..32].copy_from_slice(&record_count.to_le_bytes());

    let crc = crc32c_append(crc32c(&hdr[0..32]), body);
    hdr[32..36].copy_from_slice(&crc.to_le_bytes());
    hdr[36..40].copy_from_slice(&0u32.to_le_bytes());

    if !pad.is_empty() {
        pad.fill(0);
    }
    total_aligned
}

#[inline]
pub(crate) fn peek_batch_aligned_len(buf: &[u8]) -> Option<usize> {
    let hdr = buf.first_chunk::<BATCH_HEADER_SIZE>()?;
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != WAL_BATCH_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let byte_len = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let reserved = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
    if version != WAL_VERSION as u32 || reserved != 0 || byte_len == 0 {
        return None;
    }
    let body_end = BATCH_HEADER_SIZE.checked_add(byte_len as usize)?;
    Some(align_up(body_end, SECTOR_SIZE))
}

pub(crate) fn check_batch(
    buf: &[u8],
    expected_segment_id: Option<u64>,
    min_seq: u64,
) -> BatchCheck {
    let Some(hdr) = buf.first_chunk::<BATCH_HEADER_SIZE>() else {
        return BatchCheck::TornTail;
    };
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic == 0 {
        let check_len = buf.len().min(SECTOR_SIZE);
        if buf[..check_len].iter().all(|&b| b == 0) {
            return BatchCheck::EmptyTail;
        }
        return BatchCheck::TornTail;
    }
    if magic != WAL_BATCH_MAGIC {
        return BatchCheck::TornTail;
    }
    let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let segment_id = u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    let batch_seq = u64::from_le_bytes([
        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ]);
    let byte_len = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let record_count = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
    let stored_crc = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
    let reserved = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);

    if version != WAL_VERSION as u32 || reserved != 0 || record_count == 0 || byte_len == 0 {
        return BatchCheck::TornTail;
    }
    if batch_seq < min_seq || expected_segment_id.is_some_and(|exp| segment_id < exp) {
        return BatchCheck::StaleTail;
    }
    if expected_segment_id.is_some_and(|exp| segment_id != exp) {
        return BatchCheck::TornTail;
    }

    let Some(body_end) = BATCH_HEADER_SIZE.checked_add(byte_len as usize) else {
        return BatchCheck::TornTail;
    };
    let total_aligned_len = align_up(body_end, SECTOR_SIZE);
    if total_aligned_len > buf.len() {
        return BatchCheck::TornTail;
    }
    let Some(body) = buf.get(BATCH_HEADER_SIZE..body_end) else {
        return BatchCheck::TornTail;
    };

    let calc_crc = crc32c_append(crc32c(&hdr[0..32]), body);
    if calc_crc != stored_crc {
        return BatchCheck::TornTail;
    }

    BatchCheck::Valid {
        header: BatchHeader {
            segment_id,
            batch_seq,
            byte_len,
            record_count,
            crc32c: stored_crc,
        },
        total_aligned_len,
    }
}
