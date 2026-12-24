use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use zenon_core::{BoxId, BoxOpKind, Lsn, NamespaceId, Result, TableId, ZenonError, crc32c};

use crate::slab::BoxSlab;

const BOX_SEG_MAGIC: u32 = 0x5A42_5853;
const BOX_META_MAGIC: u32 = 0x5A42_584D;
const BOX_DISK_VERSION: u8 = 1;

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
    let box_id = BoxId(u32::from_le_bytes(buf[0..4].try_into().unwrap()));
    let seq = u64::from_le_bytes(buf[4..12].try_into().unwrap());
    let created_ms = u64::from_le_bytes(buf[12..20].try_into().unwrap());
    let source_table = TableId(u32::from_le_bytes(buf[20..24].try_into().unwrap()));
    let op = BoxOpKind::from_u8(buf[24])
        .ok_or_else(|| ZenonError::Corruption(format!("invalid BoxOpKind: {}", buf[24])))?;
    let key_len = u16::from_le_bytes([buf[25], buf[26]]) as usize;
    let payload_len = u32::from_le_bytes(buf[27..31].try_into().unwrap()) as usize;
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
    let box_id = BoxId(u32::from_le_bytes(buf[0..4].try_into().unwrap()));
    let seq = u64::from_le_bytes(buf[4..12].try_into().unwrap());
    Ok((box_id, seq))
}

#[inline]
pub(crate) fn box_dir(data_dir: &Path, ns_id: NamespaceId, box_id: BoxId) -> PathBuf {
    data_dir
        .join("namespaces")
        .join(ns_id.0.to_string())
        .join("boxes")
        .join(box_id.0.to_string())
}

#[inline]
pub(crate) fn seg_file_path(dir: &Path, first_seq: u64) -> PathBuf {
    dir.join(format!("seg_{first_seq:020}.box"))
}

pub(crate) fn unlink_segment(data_dir: &Path, ns_id: NamespaceId, box_id: BoxId, first_seq: u64) {
    let path = seg_file_path(&box_dir(data_dir, ns_id, box_id), first_seq);
    let _ = fs::remove_file(path);
}

pub(crate) fn remove_box_dir(data_dir: &Path, ns_id: NamespaceId, box_id: BoxId) {
    let _ = fs::remove_dir_all(box_dir(data_dir, ns_id, box_id));
}

pub(crate) fn write_segment_file(dir: &Path, slab: &BoxSlab) -> Result<()> {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&BOX_SEG_MAGIC.to_le_bytes());
    hdr[4] = BOX_DISK_VERSION;
    hdr[8..12].copy_from_slice(&(slab.acked_bits.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&(slab.data.len() as u32).to_le_bytes());

    let mut buf = Vec::with_capacity(16 + slab.acked_bits.len() * 8 + slab.data.len() + 4);
    buf.extend_from_slice(&hdr);
    for &w in &slab.acked_bits {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    buf.extend_from_slice(&slab.data);
    let csum = crc32c(&buf);
    buf.extend_from_slice(&csum.to_le_bytes());
    atomic_write(&seg_file_path(dir, slab.first_seq), &buf)
}

pub(crate) fn read_segment_file(path: &Path, first_seq: u64, dedup: bool) -> Result<BoxSlab> {
    let raw = fs::read(path)?;
    if raw.len() < 20 {
        return Err(ZenonError::Corruption("truncated box segment file".into()));
    }
    let stored_crc = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
    let body = &raw[..raw.len() - 4];
    if crc32c(body) != stored_crc {
        return Err(ZenonError::Corruption("box segment crc32c mismatch".into()));
    }
    let magic = u32::from_le_bytes(body[0..4].try_into().unwrap());
    if magic != BOX_SEG_MAGIC || body[4] != BOX_DISK_VERSION {
        return Err(ZenonError::Corruption("invalid box segment header".into()));
    }
    let ack_words = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
    let data_len = u32::from_le_bytes(body[12..16].try_into().unwrap()) as usize;
    let ack_bytes = ack_words * 8;
    if 16 + ack_bytes + data_len != body.len() {
        return Err(ZenonError::Corruption(
            "box segment body length mismatch".into(),
        ));
    }
    let mut acked_bits = Vec::with_capacity(ack_words);
    let mut cursor = 16usize;
    for _ in 0..ack_words {
        acked_bits.push(u64::from_le_bytes(
            body[cursor..cursor + 8].try_into().unwrap(),
        ));
        cursor += 8;
    }
    let mut slab = BoxSlab::new(dedup, data_len);
    slab.data = body[cursor..cursor + data_len].to_vec();
    slab.acked_bits = acked_bits;
    slab.disk_seg_seq = Some(first_seq);
    slab.dirty = false;
    slab.rebuild_indexes(dedup);
    Ok(slab)
}

pub(crate) struct BoxDiskMeta {
    pub(crate) checkpoint_lsn: Lsn,
    pub(crate) next_seq: u64,
    pub(crate) seg_seqs: Vec<u64>,
}

pub(crate) fn write_box_meta(dir: &Path, meta: &BoxDiskMeta) -> Result<()> {
    let mut hdr = [0u8; 28];
    hdr[0..4].copy_from_slice(&BOX_META_MAGIC.to_le_bytes());
    hdr[4] = BOX_DISK_VERSION;
    hdr[8..16].copy_from_slice(&meta.checkpoint_lsn.0.to_le_bytes());
    hdr[16..24].copy_from_slice(&meta.next_seq.to_le_bytes());
    hdr[24..28].copy_from_slice(&(meta.seg_seqs.len() as u32).to_le_bytes());

    let mut buf = Vec::with_capacity(28 + meta.seg_seqs.len() * 8 + 4);
    buf.extend_from_slice(&hdr);
    for &s in &meta.seg_seqs {
        buf.extend_from_slice(&s.to_le_bytes());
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
    let stored_crc = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
    let body = &raw[..raw.len() - 4];
    if crc32c(body) != stored_crc {
        return Err(ZenonError::Corruption("box.meta crc32c mismatch".into()));
    }
    let magic = u32::from_le_bytes(body[0..4].try_into().unwrap());
    if magic != BOX_META_MAGIC || body[4] != BOX_DISK_VERSION {
        return Err(ZenonError::Corruption("invalid box.meta header".into()));
    }
    let checkpoint_lsn = Lsn(u64::from_le_bytes(body[8..16].try_into().unwrap()));
    let next_seq = u64::from_le_bytes(body[16..24].try_into().unwrap());
    let count = u32::from_le_bytes(body[24..28].try_into().unwrap()) as usize;
    if 28 + count * 8 != body.len() {
        return Err(ZenonError::Corruption("box.meta length mismatch".into()));
    }
    let mut seg_seqs = Vec::with_capacity(count);
    let mut cursor = 28usize;
    for _ in 0..count {
        seg_seqs.push(u64::from_le_bytes(
            body[cursor..cursor + 8].try_into().unwrap(),
        ));
        cursor += 8;
    }
    Ok(Some(BoxDiskMeta {
        checkpoint_lsn,
        next_seq,
        seg_seqs,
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
    Ok(())
}
