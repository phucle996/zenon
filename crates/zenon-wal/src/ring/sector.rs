use zenon_core::{Result, SECTOR_SIZE, ZenonError, crc32c, crc32c_append};

use super::{
    CHUNK_FLAG_CONT, CHUNK_FLAG_FIRST, CHUNK_FLAG_LAST, MAX_WAL_CHUNK_BYTES, REC_CHECKPOINT_SIZE,
    REC_CHUNK_HDR_SIZE, REC_DATA_HDR_SIZE, REC_TAG_CHECKPOINT, REC_TAG_DATA, REC_TAG_RAFT_TRUNCATE,
    REC_TAG_WAL_CHUNK, REC_TRUNCATE_SIZE, RING_SECTOR_HEADER_SIZE, RING_SECTOR_MAGIC,
    RING_SECTOR_PAYLOAD_CAP, SEC_FLAG_BATCH_END, SEC_FLAG_BATCH_START, SEC_FLAG_HAS_CHUNK,
    SEC_FLAG_HAS_TRUNCATE,
};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn stream_sector_nt_avx2(dst: *mut u8, src: *const u8) {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_stream_si256};

    let mut offset = 0usize;
    while offset < SECTOR_SIZE {
        // SAFETY: caller verified dst/src cover SECTOR_SIZE bytes and dst is 32-byte aligned.
        unsafe {
            let v0 = _mm256_loadu_si256(src.add(offset).cast::<__m256i>());
            let v1 = _mm256_loadu_si256(src.add(offset + 32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(src.add(offset + 64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(src.add(offset + 96).cast::<__m256i>());
            _mm256_stream_si256(dst.add(offset).cast::<__m256i>(), v0);
            _mm256_stream_si256(dst.add(offset + 32).cast::<__m256i>(), v1);
            _mm256_stream_si256(dst.add(offset + 64).cast::<__m256i>(), v2);
            _mm256_stream_si256(dst.add(offset + 96).cast::<__m256i>(), v3);
        }
        offset += 128;
    }
}

#[inline(never)]
pub fn stream_sector_nt(dst_4k_aligned: &mut [u8], src_4k: &[u8]) {
    assert!(dst_4k_aligned.len() == SECTOR_SIZE && src_4k.len() == SECTOR_SIZE);
    assert!((dst_4k_aligned.as_ptr() as usize).is_multiple_of(32));

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: lengths == SECTOR_SIZE, dst is 32B-aligned, AVX2 is enabled at compile time.
        unsafe {
            stream_sector_nt_avx2(dst_4k_aligned.as_mut_ptr(), src_4k.as_ptr());
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: lengths == SECTOR_SIZE, dst is 32B-aligned, runtime check confirmed AVX2.
            unsafe {
                stream_sector_nt_avx2(dst_4k_aligned.as_mut_ptr(), src_4k.as_ptr());
            }
        } else {
            dst_4k_aligned.copy_from_slice(src_4k);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        dst_4k_aligned.copy_from_slice(src_4k);
    }
}

#[inline(never)]
pub fn stream_sector_regular(dst: &mut [u8], src: &[u8]) {
    assert!(dst.len() == SECTOR_SIZE && src.len() == SECTOR_SIZE);
    dst.copy_from_slice(src);
}

#[inline(always)]
pub fn nt_sfence() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: _mm_sfence is baseline SSE2 on all x86_64 processors.
    unsafe {
        std::arch::x86_64::_mm_sfence();
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingRecordKind {
    Data {
        tablet_id: u64,
        raft_term: u64,
        tablet_lsn: u64,
        hlc_ts: u64,
        tx_id: u64,
        payload: Vec<u8>,
    },
    WalChunk {
        tx_id: u64,
        hlc_ts: u64,
        chunk_idx: u32,
        chunk_flags: u8,
        payload: Vec<u8>,
    },
    RaftTruncate {
        tablet_id: u64,
        new_term: u64,
        keep_lsn: u64,
        hlc_ts: u64,
    },
    CheckpointMarker {
        tablet_id: u64,
        durable_lsn: u64,
    },
}

pub fn encode_oversized_as_chunks(tx_id: u64, hlc_ts: u64, payload: &[u8]) -> Vec<RingRecordKind> {
    if payload.len() <= MAX_WAL_CHUNK_BYTES {
        return vec![RingRecordKind::WalChunk {
            tx_id,
            hlc_ts,
            chunk_idx: 0,
            chunk_flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
            payload: payload.to_vec(),
        }];
    }
    let total = payload.len().div_ceil(MAX_WAL_CHUNK_BYTES);
    let mut out = Vec::with_capacity(total);
    for (idx, slice) in payload.chunks(MAX_WAL_CHUNK_BYTES).enumerate() {
        let chunk_flags = if idx == 0 {
            CHUNK_FLAG_FIRST
        } else if idx + 1 == total {
            CHUNK_FLAG_LAST
        } else {
            CHUNK_FLAG_CONT
        };
        out.push(RingRecordKind::WalChunk {
            tx_id,
            hlc_ts,
            chunk_idx: idx as u32,
            chunk_flags,
            payload: slice.to_vec(),
        });
    }
    out
}

#[inline(always)]
fn encoded_ring_record_len(rec: &RingRecordKind) -> usize {
    match rec {
        RingRecordKind::Data { payload, .. } => REC_DATA_HDR_SIZE + payload.len(),
        RingRecordKind::WalChunk { payload, .. } => REC_CHUNK_HDR_SIZE + payload.len(),
        RingRecordKind::RaftTruncate { .. } => REC_TRUNCATE_SIZE,
        RingRecordKind::CheckpointMarker { .. } => REC_CHECKPOINT_SIZE,
    }
}

#[inline(always)]
pub fn batch_encoded_sectors(records: &[RingRecordKind]) -> usize {
    let mut total_bytes = 0usize;
    for rec in records {
        total_bytes += encoded_ring_record_len(rec);
    }
    total_bytes.div_ceil(RING_SECTOR_PAYLOAD_CAP).max(1)
}

pub fn encode_batch_into_sectors(
    segment_gen: u64,
    start_sector_seq: u32,
    records: &[RingRecordKind],
    l1_scratch: &mut [u8; SECTOR_SIZE],
    dst_buf: &mut [u8],
    use_nt: bool,
) -> Result<usize> {
    if segment_gen == 0 {
        return Err(ZenonError::InvalidArg("segment_gen must be > 0".into()));
    }
    if records.is_empty() {
        return Err(ZenonError::InvalidArg(
            "cannot encode empty ring wal batch".into(),
        ));
    }

    let mut total_payload_bytes = 0usize;
    let mut extra_flags = 0u16;
    for rec in records {
        total_payload_bytes += encoded_ring_record_len(rec);
        match rec {
            RingRecordKind::RaftTruncate { .. } => extra_flags |= SEC_FLAG_HAS_TRUNCATE,
            RingRecordKind::WalChunk { .. } => extra_flags |= SEC_FLAG_HAS_CHUNK,
            _ => {}
        }
    }

    let total_sectors = total_payload_bytes.div_ceil(RING_SECTOR_PAYLOAD_CAP).max(1);
    let total_disk_bytes = total_sectors
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| ZenonError::InvalidArg("batch byte size overflow".into()))?;
    if total_disk_bytes > dst_buf.len() {
        return Err(ZenonError::Full(
            "batch exceeds destination fixed buffer capacity".into(),
        ));
    }
    if use_nt && !(dst_buf.as_ptr() as usize).is_multiple_of(32) {
        return Err(ZenonError::InvalidArg(
            "NT destination buffer must be 32-byte aligned".into(),
        ));
    }

    let mut sector_idx = 0usize;
    let mut pos = 0usize;

    let flush_sector = |sector_idx: &mut usize,
                        pos: &mut usize,
                        l1_scratch: &mut [u8; SECTOR_SIZE],
                        dst_buf: &mut [u8]| {
        let used = *pos;
        if used < RING_SECTOR_PAYLOAD_CAP {
            l1_scratch[RING_SECTOR_HEADER_SIZE + used..SECTOR_SIZE].fill(0);
        }
        let mut flags = extra_flags;
        if *sector_idx == 0 {
            flags |= SEC_FLAG_BATCH_START;
        }
        if *sector_idx + 1 == total_sectors {
            flags |= SEC_FLAG_BATCH_END;
        }
        let seq = start_sector_seq.wrapping_add(*sector_idx as u32);
        l1_scratch[0..4].copy_from_slice(&RING_SECTOR_MAGIC.to_le_bytes());
        l1_scratch[4..12].copy_from_slice(&segment_gen.to_le_bytes());
        l1_scratch[12..16].copy_from_slice(&seq.to_le_bytes());
        l1_scratch[16..18].copy_from_slice(&(used as u16).to_le_bytes());
        l1_scratch[18..20].copy_from_slice(&flags.to_le_bytes());
        let csum = crc32c_append(
            crc32c(&l1_scratch[0..20]),
            &l1_scratch[RING_SECTOR_HEADER_SIZE..RING_SECTOR_HEADER_SIZE + used],
        );
        l1_scratch[20..24].copy_from_slice(&csum.to_le_bytes());

        let dst_off = (*sector_idx) * SECTOR_SIZE;
        let dst_sec = &mut dst_buf[dst_off..dst_off + SECTOR_SIZE];
        if use_nt {
            stream_sector_nt(dst_sec, l1_scratch);
        } else {
            stream_sector_regular(dst_sec, l1_scratch);
        }
        *sector_idx += 1;
        *pos = 0;
    };

    let push_bytes = |mut src: &[u8],
                      sector_idx: &mut usize,
                      pos: &mut usize,
                      l1_scratch: &mut [u8; SECTOR_SIZE],
                      dst_buf: &mut [u8]| {
        while !src.is_empty() {
            let avail = RING_SECTOR_PAYLOAD_CAP - *pos;
            let take = avail.min(src.len());
            let dst_start = RING_SECTOR_HEADER_SIZE + *pos;
            l1_scratch[dst_start..dst_start + take].copy_from_slice(&src[..take]);
            *pos += take;
            src = &src[take..];
            if *pos == RING_SECTOR_PAYLOAD_CAP {
                flush_sector(sector_idx, pos, l1_scratch, dst_buf);
            }
        }
    };

    let mut hdr = [0u8; REC_DATA_HDR_SIZE];
    for rec in records {
        match rec {
            RingRecordKind::Data {
                tablet_id,
                raft_term,
                tablet_lsn,
                hlc_ts,
                tx_id,
                payload,
            } => {
                hdr[0] = REC_TAG_DATA;
                hdr[1..9].copy_from_slice(&tablet_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&raft_term.to_le_bytes());
                hdr[17..25].copy_from_slice(&tablet_lsn.to_le_bytes());
                hdr[25..33].copy_from_slice(&hlc_ts.to_le_bytes());
                hdr[33..41].copy_from_slice(&tx_id.to_le_bytes());
                hdr[41..45].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                push_bytes(
                    &hdr[..REC_DATA_HDR_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
                push_bytes(payload, &mut sector_idx, &mut pos, l1_scratch, dst_buf);
            }
            RingRecordKind::WalChunk {
                tx_id,
                hlc_ts,
                chunk_idx,
                chunk_flags,
                payload,
            } => {
                hdr[0] = REC_TAG_WAL_CHUNK;
                hdr[1..9].copy_from_slice(&tx_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&hlc_ts.to_le_bytes());
                hdr[17..21].copy_from_slice(&chunk_idx.to_le_bytes());
                hdr[21] = *chunk_flags;
                hdr[22..26].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                push_bytes(
                    &hdr[..REC_CHUNK_HDR_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
                push_bytes(payload, &mut sector_idx, &mut pos, l1_scratch, dst_buf);
            }
            RingRecordKind::RaftTruncate {
                tablet_id,
                new_term,
                keep_lsn,
                hlc_ts,
            } => {
                hdr[0] = REC_TAG_RAFT_TRUNCATE;
                hdr[1..9].copy_from_slice(&tablet_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&new_term.to_le_bytes());
                hdr[17..25].copy_from_slice(&keep_lsn.to_le_bytes());
                hdr[25..33].copy_from_slice(&hlc_ts.to_le_bytes());
                push_bytes(
                    &hdr[..REC_TRUNCATE_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
            }
            RingRecordKind::CheckpointMarker {
                tablet_id,
                durable_lsn,
            } => {
                hdr[0] = REC_TAG_CHECKPOINT;
                hdr[1..9].copy_from_slice(&tablet_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&durable_lsn.to_le_bytes());
                push_bytes(
                    &hdr[..REC_CHECKPOINT_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
            }
        }
    }

    if pos > 0 || sector_idx < total_sectors {
        flush_sector(&mut sector_idx, &mut pos, l1_scratch, dst_buf);
    }

    if use_nt {
        nt_sfence();
    }
    Ok(total_disk_bytes)
}

#[inline]
pub(super) fn parse_sector_header(sec: &[u8]) -> Option<(u64, u32, u16, u16)> {
    if sec.len() < SECTOR_SIZE {
        return None;
    }
    let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
    if magic != RING_SECTOR_MAGIC {
        return None;
    }
    let segment_gen = u64::from_le_bytes(sec[4..12].try_into().ok()?);
    let sector_seq = u32::from_le_bytes(sec[12..16].try_into().ok()?);
    let used_bytes = u16::from_le_bytes([sec[16], sec[17]]);
    let flags = u16::from_le_bytes([sec[18], sec[19]]);
    let stored_crc = u32::from_le_bytes([sec[20], sec[21], sec[22], sec[23]]);
    if segment_gen == 0 || (used_bytes as usize) > RING_SECTOR_PAYLOAD_CAP {
        return None;
    }
    let computed = crc32c_append(
        crc32c(&sec[0..20]),
        &sec[RING_SECTOR_HEADER_SIZE..RING_SECTOR_HEADER_SIZE + (used_bytes as usize)],
    );
    if computed != stored_crc {
        return None;
    }
    Some((segment_gen, sector_seq, used_bytes, flags))
}
