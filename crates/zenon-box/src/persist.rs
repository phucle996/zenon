use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use zenon_core::{
    BoxId, Lsn, NamespaceId, Result, TableId, ZenonError, crc32c, fsync_dir, namespace_dir,
};

use crate::schema::BoxOpKind;
use crate::slab::BoxSlab;

const BOX_SEG_MAGIC: u32 = 0x5A42_5853;
const BOX_META_MAGIC: u32 = 0x5A42_584D;
const BOX_DISK_VERSION: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxWalPush {
    pub box_id: BoxId,
    pub seq: u64,
    pub created_ms: u64,
    pub source_table: TableId,
    pub op: BoxOpKind,
    pub key: Vec<u8>,
    pub payload: Vec<u8>,
}

pub fn encode_wal_box_push(rec: &BoxWalPush) -> Vec<u8> {
    let mut hdr = [0u8; 31];
    hdr[0..4].copy_from_slice(&rec.box_id.0.to_le_bytes());
    hdr[4..12].copy_from_slice(&rec.seq.to_le_bytes());
    hdr[12..20].copy_from_slice(&rec.created_ms.to_le_bytes());
    hdr[20..24].copy_from_slice(&rec.source_table.0.to_le_bytes());
    hdr[24] = rec.op as u8;
    hdr[25..27].copy_from_slice(&(rec.key.len() as u16).to_le_bytes());
    hdr[27..31].copy_from_slice(&(rec.payload.len() as u32).to_le_bytes());

    let total = 31 + rec.key.len() + rec.payload.len();
    let mut out = Vec::with_capacity(total);
    // SAFETY: `out` was just allocated with capacity `total` (>= 31) and is uniquely owned,
    // so `dst` is valid for `total` bytes and cannot overlap `hdr`, `rec.key`, or `rec.payload`.
    unsafe {
        let mut dst = out.as_mut_ptr();
        std::ptr::copy_nonoverlapping(hdr.as_ptr(), dst, 31);
        dst = dst.add(31);
        std::ptr::copy_nonoverlapping(rec.key.as_ptr(), dst, rec.key.len());
        dst = dst.add(rec.key.len());
        std::ptr::copy_nonoverlapping(rec.payload.as_ptr(), dst, rec.payload.len());
        out.set_len(total);
    }
    out
}

pub fn decode_wal_box_push(buf: &[u8]) -> Result<BoxWalPush> {
    if buf.len() < 31 {
        return Err(ZenonError::Corruption(
            "truncated BoxPush WAL record".into(),
        ));
    }
    let box_id = BoxId(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
    let seq = u64::from_le_bytes([
        buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
    ]);
    let created_ms = u64::from_le_bytes([
        buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
    ]);
    let source_table = TableId(u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]));
    let op = BoxOpKind::from_u8(buf[24])
        .ok_or_else(|| ZenonError::Corruption(format!("invalid BoxOpKind: {}", buf[24])))?;
    let key_len = u16::from_le_bytes([buf[25], buf[26]]) as usize;
    let payload_len = u32::from_le_bytes([buf[27], buf[28], buf[29], buf[30]]) as usize;
    if 31 + key_len + payload_len != buf.len() {
        return Err(ZenonError::Corruption("BoxPush WAL length mismatch".into()));
    }
    let key = buf[31..31 + key_len].to_vec();
    let payload = buf[31 + key_len..].to_vec();
    Ok(BoxWalPush {
        box_id,
        seq,
        created_ms,
        source_table,
        op,
        key,
        payload,
    })
}

pub fn encode_wal_box_ack(box_id: BoxId, seq: u64) -> Vec<u8> {
    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&box_id.0.to_le_bytes());
    hdr[4..12].copy_from_slice(&seq.to_le_bytes());
    hdr.to_vec()
}

pub fn decode_wal_box_ack(buf: &[u8]) -> Result<(BoxId, u64)> {
    if buf.len() != 12 {
        return Err(ZenonError::Corruption("invalid BoxAck WAL record".into()));
    }
    let box_id = BoxId(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
    let seq = u64::from_le_bytes([
        buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
    ]);
    Ok((box_id, seq))
}

#[inline]
pub(crate) fn box_dir(data_dir: &Path, ns_id: NamespaceId, box_id: BoxId) -> PathBuf {
    namespace_dir(data_dir, ns_id.0)
        .join("boxes")
        .join(box_id.0.to_string())
}

#[inline]
pub(crate) fn seg_file_path(dir: &Path, time_bucket: u64, first_seq: u64) -> PathBuf {
    dir.join(format!("seg_w{time_bucket:016}_{first_seq:020}.box"))
}

pub(crate) fn unlink_segments_batch(
    data_dir: &Path,
    ns_id: NamespaceId,
    box_id: BoxId,
    segs: &[(u64, u64)],
) {
    if segs.is_empty() {
        return;
    }
    let dir = box_dir(data_dir, ns_id, box_id);
    let mut removed_any = false;
    for &(time_bucket, first_seq) in segs {
        if fs::remove_file(seg_file_path(&dir, time_bucket, first_seq)).is_ok() {
            removed_any = true;
        }
    }
    if removed_any {
        let _ = fsync_dir(&dir);
    }
}

pub(crate) fn remove_box_dir(data_dir: &Path, ns_id: NamespaceId, box_id: BoxId) {
    let dir = box_dir(data_dir, ns_id, box_id);
    if fs::remove_dir_all(&dir).is_ok()
        && let Some(parent) = dir.parent()
    {
        let _ = fsync_dir(parent);
    }
}

pub(crate) fn write_segment_file(dir: &Path, slab: &BoxSlab) -> Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&BOX_SEG_MAGIC.to_le_bytes());
    hdr[4] = BOX_DISK_VERSION;
    hdr[8..16].copy_from_slice(&slab.time_bucket.to_le_bytes());
    hdr[16..20].copy_from_slice(&(slab.acked_bits.len() as u32).to_le_bytes());
    hdr[20..24].copy_from_slice(&(slab.data.len() as u32).to_le_bytes());

    let mut buf = Vec::with_capacity(24 + slab.acked_bits.len() * 8 + slab.data.len() + 4);
    buf.extend_from_slice(&hdr);
    for &w in &slab.acked_bits {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    buf.extend_from_slice(&slab.data);
    let csum = crc32c(&buf);
    buf.extend_from_slice(&csum.to_le_bytes());
    atomic_write(&seg_file_path(dir, slab.time_bucket, slab.first_seq), &buf)
}

fn parse_segment_raw(raw: &[u8], expected_bucket: u64) -> Result<(u64, Vec<u64>, &[u8])> {
    if raw.len() < 28 {
        return Err(ZenonError::Corruption("truncated box segment file".into()));
    }
    let body_len = raw.len() - 4;
    let stored_crc = u32::from_le_bytes([
        raw[body_len],
        raw[body_len + 1],
        raw[body_len + 2],
        raw[body_len + 3],
    ]);
    let body = &raw[..body_len];
    if crc32c(body) != stored_crc {
        return Err(ZenonError::Corruption("box segment crc32c mismatch".into()));
    }
    let magic = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    if magic != BOX_SEG_MAGIC || body[4] != BOX_DISK_VERSION {
        return Err(ZenonError::Corruption("invalid box segment header".into()));
    }
    let time_bucket = u64::from_le_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]);
    if time_bucket != expected_bucket {
        return Err(ZenonError::Corruption(
            "box segment time bucket mismatch".into(),
        ));
    }
    let ack_words = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
    let data_len = u32::from_le_bytes([body[20], body[21], body[22], body[23]]) as usize;
    let ack_bytes = ack_words.saturating_mul(8);
    if 24 + ack_bytes + data_len != body.len() {
        return Err(ZenonError::Corruption(
            "box segment body length mismatch".into(),
        ));
    }
    let mut acked_bits = Vec::with_capacity(ack_words);
    let mut cursor = 24usize;
    for _ in 0..ack_words {
        acked_bits.push(u64::from_le_bytes([
            body[cursor],
            body[cursor + 1],
            body[cursor + 2],
            body[cursor + 3],
            body[cursor + 4],
            body[cursor + 5],
            body[cursor + 6],
            body[cursor + 7],
        ]));
        cursor += 8;
    }
    Ok((time_bucket, acked_bits, &body[cursor..cursor + data_len]))
}

pub(crate) fn read_segment_file(
    path: &Path,
    expected_bucket: u64,
    first_seq: u64,
    dedup: bool,
    window_ms: u64,
    retention_ms: u64,
) -> Result<BoxSlab> {
    let raw = fs::read(path)?;
    let (time_bucket, acked_bits, data_slice) = parse_segment_raw(&raw, expected_bucket)?;
    let window_end_ms = time_bucket.saturating_add(1).saturating_mul(window_ms);
    let mut slab = BoxSlab::new(
        dedup,
        data_slice.len(),
        time_bucket,
        window_end_ms,
        retention_ms,
    );
    slab.data = data_slice.to_vec();
    slab.acked_bits = acked_bits;
    slab.disk_seg = Some((time_bucket, first_seq));
    slab.dirty = false;
    slab.rebuild_indexes(dedup);
    Ok(slab)
}

pub(crate) fn read_segment_body_bytes(path: &Path, expected_bucket: u64) -> Result<Vec<u8>> {
    let raw = fs::read(path)?;
    let (_, _, data_slice) = parse_segment_raw(&raw, expected_bucket)?;
    Ok(data_slice.to_vec())
}

pub(crate) struct BoxDiskMeta {
    pub(crate) checkpoint_lsn: Lsn,
    pub(crate) next_seq: u64,
    pub(crate) segs: Vec<(u64, u64)>,
}

pub(crate) fn write_box_meta(dir: &Path, meta: &BoxDiskMeta) -> Result<()> {
    let mut hdr = [0u8; 28];
    hdr[0..4].copy_from_slice(&BOX_META_MAGIC.to_le_bytes());
    hdr[4] = BOX_DISK_VERSION;
    hdr[8..16].copy_from_slice(&meta.checkpoint_lsn.0.to_le_bytes());
    hdr[16..24].copy_from_slice(&meta.next_seq.to_le_bytes());
    hdr[24..28].copy_from_slice(&(meta.segs.len() as u32).to_le_bytes());

    let mut buf = Vec::with_capacity(28 + meta.segs.len() * 16 + 4);
    buf.extend_from_slice(&hdr);
    for &(bucket, seq) in &meta.segs {
        buf.extend_from_slice(&bucket.to_le_bytes());
        buf.extend_from_slice(&seq.to_le_bytes());
    }
    let csum = crc32c(&buf);
    buf.extend_from_slice(&csum.to_le_bytes());
    atomic_write(&dir.join("box.meta"), &buf)
}

pub(crate) fn read_box_meta(dir: &Path) -> Result<Option<BoxDiskMeta>> {
    let path = dir.join("box.meta");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(&path)?;
    if raw.len() < 32 {
        return Err(ZenonError::Corruption("truncated box.meta".into()));
    }
    let body_len = raw.len() - 4;
    let stored_crc = u32::from_le_bytes([
        raw[body_len],
        raw[body_len + 1],
        raw[body_len + 2],
        raw[body_len + 3],
    ]);
    let body = &raw[..body_len];
    if crc32c(body) != stored_crc {
        return Err(ZenonError::Corruption("box.meta crc32c mismatch".into()));
    }
    let magic = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    if magic != BOX_META_MAGIC || body[4] != BOX_DISK_VERSION {
        return Err(ZenonError::Corruption("invalid box.meta header".into()));
    }
    let checkpoint_lsn = Lsn(u64::from_le_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]));
    let next_seq = u64::from_le_bytes([
        body[16], body[17], body[18], body[19], body[20], body[21], body[22], body[23],
    ]);
    let count = u32::from_le_bytes([body[24], body[25], body[26], body[27]]) as usize;
    if 28 + count.saturating_mul(16) != body.len() {
        return Err(ZenonError::Corruption("box.meta length mismatch".into()));
    }
    let mut segs = Vec::with_capacity(count);
    let mut cursor = 28usize;
    for _ in 0..count {
        let bucket = u64::from_le_bytes([
            body[cursor],
            body[cursor + 1],
            body[cursor + 2],
            body[cursor + 3],
            body[cursor + 4],
            body[cursor + 5],
            body[cursor + 6],
            body[cursor + 7],
        ]);
        let seq = u64::from_le_bytes([
            body[cursor + 8],
            body[cursor + 9],
            body[cursor + 10],
            body[cursor + 11],
            body[cursor + 12],
            body[cursor + 13],
            body[cursor + 14],
            body[cursor + 15],
        ]);
        segs.push((bucket, seq));
        cursor += 16;
    }
    Ok(Some(BoxDiskMeta {
        checkpoint_lsn,
        next_seq,
        segs,
    }))
}

fn atomic_write(target: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = target.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, target)?;
    if let Some(parent) = target.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}
