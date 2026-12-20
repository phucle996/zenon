use std::collections::VecDeque;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zenon_core::{Result, SECTOR_SIZE, ZenonError, align_up, crc32c};
use zenon_wal::{BATCH_HEADER_SIZE, WAL_BATCH_MAGIC, WAL_RECORD_MAGIC, WalRecord, decode_record};

use crate::format::{ZBK_FLAG_AES256GCM, ZBK_FLAG_ZSTD, sha256_bytes};
use crate::target::BackupTarget;

pub const ZWAL_MAGIC: [u8; 4] = *b"ZWAL";
pub const ZWAL_VERSION: u8 = 1;
const ZWAL_HEADER_LEN: usize = 84;
const ZWAL_CRC_LEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalArchiveEntry {
    pub core_id: u16,
    pub segment_seq: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub max_tx_id: u64,
    pub sealed_at_ms: u64,
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PitrGapReason {
    Timeout,
    RamBudgetFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PitrArchiveGap {
    pub core_id: u16,
    pub segment_seq: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub reason: PitrGapReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalArchiveHeader {
    pub core_id: u16,
    pub segment_seq: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub max_tx_id: u64,
    pub sealed_at_ms: u64,
    pub raw_len: u32,
    pub raw_sha256: [u8; 32],
    pub flags: u8,
}

pub struct CoreWalArchiveQueue {
    queue: VecDeque<WalArchiveEntry>,
    pub core_id: u16,
    pub current_ram_bytes: usize,
    pub max_ram_bytes: usize,
    pub archive_timeout_ms: u64,
    pub archived_count: u64,
    pub gaps: Vec<PitrArchiveGap>,
}

impl CoreWalArchiveQueue {
    pub fn new(core_id: u16, max_ram_bytes: usize, archive_timeout_ms: u64) -> Self {
        Self {
            queue: VecDeque::new(),
            core_id,
            current_ram_bytes: 0,
            max_ram_bytes,
            archive_timeout_ms,
            archived_count: 0,
            gaps: Vec::new(),
        }
    }

    #[inline]
    pub fn pending_count(&self) -> usize {
        self.queue.len()
    }

    pub fn enqueue_sealed_segment(&mut self, entry: WalArchiveEntry) -> bool {
        let len = entry.raw_bytes.len();
        if self.current_ram_bytes.saturating_add(len) > self.max_ram_bytes {
            self.gaps.push(PitrArchiveGap {
                core_id: entry.core_id,
                segment_seq: entry.segment_seq,
                min_lsn: entry.min_lsn,
                max_lsn: entry.max_lsn,
                reason: PitrGapReason::RamBudgetFull,
            });
            return false;
        }
        self.current_ram_bytes += len;
        self.queue.push_back(entry);
        true
    }

    pub fn poll_upload(
        &mut self,
        now_ms: u64,
        target: &dyn BackupTarget,
        aead_key: Option<[u8; 32]>,
        zstd_level: i32,
    ) -> usize {
        let mut uploaded = 0usize;
        while let Some(front) = self.queue.front() {
            if now_ms.saturating_sub(front.sealed_at_ms) >= self.archive_timeout_ms {
                let expired = self.queue.pop_front().unwrap();
                self.current_ram_bytes -= expired.raw_bytes.len();
                self.gaps.push(PitrArchiveGap {
                    core_id: expired.core_id,
                    segment_seq: expired.segment_seq,
                    min_lsn: expired.min_lsn,
                    max_lsn: expired.max_lsn,
                    reason: PitrGapReason::Timeout,
                });
                continue;
            }

            let seg_name = format!(
                "wal_c{:04}_s{:016x}_lsn{:016x}_tx{:016x}_ts{:016}.zwal",
                front.core_id,
                front.segment_seq,
                front.min_lsn,
                front.max_tx_id,
                front.sealed_at_ms
            );
            let encoded = match encode_wal_archive_segment(front, aead_key, zstd_level) {
                Ok(b) => b,
                Err(_) => break,
            };

            match target.put_wal_archive(&seg_name, &encoded) {
                Ok(()) => {
                    let done = self.queue.pop_front().unwrap();
                    self.current_ram_bytes -= done.raw_bytes.len();
                    self.archived_count += 1;
                    uploaded += 1;
                }
                Err(_) => {
                    if now_ms.saturating_sub(front.sealed_at_ms) >= self.archive_timeout_ms {
                        let expired = self.queue.pop_front().unwrap();
                        self.current_ram_bytes -= expired.raw_bytes.len();
                        self.gaps.push(PitrArchiveGap {
                            core_id: expired.core_id,
                            segment_seq: expired.segment_seq,
                            min_lsn: expired.min_lsn,
                            max_lsn: expired.max_lsn,
                            reason: PitrGapReason::Timeout,
                        });
                        continue;
                    }
                    break;
                }
            }
        }
        uploaded
    }
}

#[inline]
fn derive_wal_nonce(core_id: u16, segment_seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..2].copy_from_slice(&core_id.to_le_bytes());
    nonce[2..10].copy_from_slice(&segment_seq.to_le_bytes());
    nonce
}

pub fn encode_wal_archive_segment(
    entry: &WalArchiveEntry,
    aead_key: Option<[u8; 32]>,
    zstd_level: i32,
) -> Result<Vec<u8>> {
    let raw_len = u32::try_from(entry.raw_bytes.len())
        .map_err(|_| ZenonError::InvalidArg("WAL archive segment exceeds u32 bytes".into()))?;
    let raw_sha256 = sha256_bytes(&entry.raw_bytes);
    let mut payload = zstd::bulk::compress(&entry.raw_bytes, zstd_level)
        .map_err(|e| ZenonError::Io(std::io::Error::other(format!("zstd compress wal: {e}"))))?;

    let mut flags = ZBK_FLAG_ZSTD;
    if aead_key.is_some() {
        flags |= ZBK_FLAG_AES256GCM;
    }

    let mut header = [0u8; ZWAL_HEADER_LEN];
    header[0..4].copy_from_slice(&ZWAL_MAGIC);
    header[4] = ZWAL_VERSION;
    header[5] = flags;
    header[6..8].copy_from_slice(&entry.core_id.to_le_bytes());
    header[8..16].copy_from_slice(&entry.segment_seq.to_le_bytes());
    header[16..24].copy_from_slice(&entry.min_lsn.to_le_bytes());
    header[24..32].copy_from_slice(&entry.max_lsn.to_le_bytes());
    header[32..40].copy_from_slice(&entry.max_tx_id.to_le_bytes());
    header[40..48].copy_from_slice(&entry.sealed_at_ms.to_le_bytes());
    header[48..52].copy_from_slice(&raw_len.to_le_bytes());
    header[52..84].copy_from_slice(&raw_sha256);

    if let Some(key_bytes) = aead_key {
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| ZenonError::InvalidArg("invalid AES-256-GCM key".into()))?;
        let key = LessSafeKey::new(unbound);
        let nonce = derive_wal_nonce(entry.core_id, entry.segment_seq);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header),
            &mut payload,
        )
        .map_err(|_| ZenonError::Corruption("WAL archive AEAD seal failed".into()))?;
    }

    let mut out = Vec::with_capacity(ZWAL_HEADER_LEN + payload.len() + ZWAL_CRC_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

pub fn decode_wal_archive_with_header(
    bytes: &[u8],
    aead_key: Option<[u8; 32]>,
) -> Result<(WalArchiveHeader, Vec<u8>)> {
    if bytes.len() < ZWAL_HEADER_LEN + ZWAL_CRC_LEN {
        return Err(ZenonError::Corruption(
            "truncated ZWAL archive segment".into(),
        ));
    }
    if bytes[0..4] != ZWAL_MAGIC {
        return Err(ZenonError::Corruption("invalid ZWAL magic".into()));
    }
    if bytes[4] != ZWAL_VERSION {
        return Err(ZenonError::Corruption("unsupported ZWAL version".into()));
    }
    let crc_off = bytes.len() - ZWAL_CRC_LEN;
    let stored_crc = u32::from_le_bytes(bytes[crc_off..].try_into().unwrap());
    if crc32c(&bytes[..crc_off]) != stored_crc {
        return Err(ZenonError::Corruption("ZWAL crc32c mismatch".into()));
    }

    let flags = bytes[5];
    let core_id = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
    let segment_seq = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let min_lsn = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let max_lsn = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let max_tx_id = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let sealed_at_ms = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let raw_len = u32::from_le_bytes(bytes[48..52].try_into().unwrap());
    let mut raw_sha256 = [0u8; 32];
    raw_sha256.copy_from_slice(&bytes[52..84]);

    let is_encrypted = (flags & ZBK_FLAG_AES256GCM) != 0;
    let mut work = bytes[ZWAL_HEADER_LEN..crc_off].to_vec();
    let zstd_slice: &[u8] = match (is_encrypted, aead_key) {
        (true, Some(key_bytes)) => {
            let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
                .map_err(|_| ZenonError::InvalidArg("invalid AES-256-GCM key".into()))?;
            let key = LessSafeKey::new(unbound);
            let nonce = derive_wal_nonce(core_id, segment_seq);
            key.open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&bytes[0..ZWAL_HEADER_LEN]),
                &mut work,
            )
            .map_err(|_| ZenonError::Corruption("ZWAL AEAD authentication failed".into()))?
        }
        (true, None) => {
            return Err(ZenonError::AuthFailed(
                "encrypted ZWAL segment requires aead_key".into(),
            ));
        }
        (false, Some(_)) => {
            return Err(ZenonError::Corruption(
                "unexpected plaintext ZWAL segment when aead_key was required".into(),
            ));
        }
        (false, None) => &work,
    };

    if (flags & ZBK_FLAG_ZSTD) == 0 {
        return Err(ZenonError::Corruption("missing zstd flag in ZWAL".into()));
    }
    let raw = zstd::bulk::decompress(zstd_slice, (raw_len as usize).max(1))
        .map_err(|e| ZenonError::Corruption(format!("ZWAL zstd decompress failed: {e}")))?;
    if raw.len() != raw_len as usize {
        return Err(ZenonError::Corruption("ZWAL raw_len mismatch".into()));
    }
    if sha256_bytes(&raw) != raw_sha256 {
        return Err(ZenonError::Corruption("ZWAL raw SHA-256 mismatch".into()));
    }

    let hdr = WalArchiveHeader {
        core_id,
        segment_seq,
        min_lsn,
        max_lsn,
        max_tx_id,
        sealed_at_ms,
        raw_len,
        raw_sha256,
        flags,
    };
    Ok((hdr, raw))
}

pub fn decode_wal_archive_segment(bytes: &[u8], aead_key: Option<[u8; 32]>) -> Result<Vec<u8>> {
    let (_, raw) = decode_wal_archive_with_header(bytes, aead_key)?;
    Ok(raw)
}

pub fn collect_pitr_wal_segments(
    target: &dyn BackupTarget,
    aead_key: Option<[u8; 32]>,
    to_tx: Option<u64>,
    to_ts_ms: Option<u64>,
) -> Result<Vec<Vec<u8>>> {
    let names = target.list_wal_archives()?;
    let mut decoded: Vec<(WalArchiveHeader, Vec<u8>)> = Vec::with_capacity(names.len());
    for name in names {
        let raw_frame = target.get_wal_archive(&name)?;
        let (hdr, raw) = decode_wal_archive_with_header(&raw_frame, aead_key)?;
        if let Some(ts_limit) = to_ts_ms
            && hdr.sealed_at_ms > ts_limit
        {
            continue;
        }
        decoded.push((hdr, raw));
    }

    decoded.sort_by_key(|(h, _)| (h.min_lsn, h.core_id, h.segment_seq));

    let mut out = Vec::with_capacity(decoded.len());
    for (hdr, raw) in decoded {
        if let Some(tx_limit) = to_tx {
            let records = parse_wal_records_from_segment(&raw)?;
            if !records.is_empty() && records.iter().all(|r| r.tx_id.0 > tx_limit) {
                continue;
            }
            if records.is_empty() && hdr.max_tx_id > tx_limit {
                continue;
            }
        }
        out.push(raw);
    }
    Ok(out)
}

pub fn replay_archived_wal(
    target: &dyn BackupTarget,
    aead_key: Option<[u8; 32]>,
    to_tx: Option<u64>,
    to_ts_ms: Option<u64>,
) -> Result<(Vec<Vec<u8>>, Vec<WalRecord>)> {
    let segments = collect_pitr_wal_segments(target, aead_key, to_tx, to_ts_ms)?;
    let mut records = Vec::new();
    for seg in &segments {
        for rec in parse_wal_records_from_segment(seg)? {
            if let Some(tx_limit) = to_tx
                && rec.tx_id.0 > tx_limit
            {
                continue;
            }
            records.push(rec);
        }
    }
    records.sort_by_key(|r| (r.tablet_lsn.0, r.tx_id.0));
    Ok((segments, records))
}

fn parse_wal_records_from_segment(seg: &[u8]) -> Result<Vec<WalRecord>> {
    if seg.len() < 4 {
        return Ok(Vec::new());
    }
    let first_magic = u32::from_le_bytes([seg[0], seg[1], seg[2], seg[3]]);
    let mut out = Vec::new();
    if first_magic == WAL_BATCH_MAGIC {
        let mut pos = 0usize;
        while pos + BATCH_HEADER_SIZE <= seg.len() {
            let magic = u32::from_le_bytes(seg[pos..pos + 4].try_into().unwrap());
            if magic == 0 {
                break;
            }
            if magic != WAL_BATCH_MAGIC {
                return Err(ZenonError::Corruption(
                    "invalid WAL batch magic during PITR replay".into(),
                ));
            }
            let byte_len = u32::from_le_bytes(seg[pos + 24..pos + 28].try_into().unwrap()) as usize;
            let body_start = pos + BATCH_HEADER_SIZE;
            let Some(body_end) = body_start.checked_add(byte_len) else {
                return Err(ZenonError::Corruption("WAL batch length overflow".into()));
            };
            if body_end > seg.len() {
                return Err(ZenonError::Corruption("truncated WAL batch body".into()));
            }
            let mut rpos = body_start;
            while rpos < body_end {
                let (rec, stride) = decode_record(&seg[rpos..body_end])?;
                out.push(rec);
                rpos += stride;
            }
            pos += align_up(BATCH_HEADER_SIZE + byte_len, SECTOR_SIZE);
        }
    } else if first_magic == WAL_RECORD_MAGIC {
        let mut pos = 0usize;
        while pos < seg.len() {
            if seg[pos..].iter().all(|&b| b == 0) {
                break;
            }
            let (rec, stride) = decode_record(&seg[pos..])?;
            out.push(rec);
            pos += stride;
        }
    }
    Ok(out)
}
