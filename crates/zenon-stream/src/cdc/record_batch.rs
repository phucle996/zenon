use std::io::Write as _;

use zenon_core::{
    Result, TableSchema, Value, ZenonError, crc32c, decode_tuple, encode_ulid_26_asm,
    format_uuid_36_asm,
};
use zenon_wal::WalChangeRecord;

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";
pub const KAFKA_RECORD_BATCH_MAGIC_V2: u8 = 2;
const MIN_RECORD_V2_BYTES: usize = 7;
const MIN_HEADER_V2_BYTES: usize = 2;

const _: () = assert!(std::mem::size_of::<WalChangeRecord>() >= 128);

#[inline(always)]
fn prefetch_cdc_l1(ptr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` is a non-faulting architectural cache hint on x86_64.
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(ptr.cast::<i8>());
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ptr;
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CdcRecordMeta<'a> {
    pub namespace: &'a str,
    pub table: &'a str,
    pub schema: Option<&'a TableSchema>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBatchRecord {
    pub offset: i64,
    pub timestamp_ms: i64,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub headers: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRecordBatch {
    pub base_offset: i64,
    pub partition_leader_epoch: i32,
    pub attributes: i16,
    pub first_timestamp_ms: i64,
    pub max_timestamp_ms: i64,
    pub records: Vec<DecodedBatchRecord>,
}

fn push_hex(bytes: &[u8], out: &mut Vec<u8>) {
    for &b in bytes {
        out.push(HEX_LUT[(b >> 4) as usize]);
        out.push(HEX_LUT[(b & 0x0F) as usize]);
    }
}

pub(super) fn push_json_escaped_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LUT[(b >> 4) as usize]);
                out.push(HEX_LUT[(b & 0x0F) as usize]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn push_json_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Int32(v) => {
            let _ = write!(out, "{v}");
        }
        Value::Int64(v) | Value::Timestamp(v) => {
            let _ = write!(out, "{v}");
        }
        Value::Float64(v) => {
            if v.is_finite() {
                let _ = write!(out, "{v}");
            } else {
                out.extend_from_slice(b"null");
            }
        }
        Value::Text(s) => push_json_escaped_str(s, out),
        Value::Bytes(b) | Value::Jsonb(b) => {
            out.push(b'"');
            push_hex(b, out);
            out.push(b'"');
        }
        Value::Uuid(u) => {
            let mut tmp = [0u8; 36];
            format_uuid_36_asm(u, &mut tmp);
            out.push(b'"');
            out.extend_from_slice(&tmp);
            out.push(b'"');
        }
        Value::Ulid(u) => {
            let mut tmp = [0u8; 26];
            encode_ulid_26_asm(u, &mut tmp);
            out.push(b'"');
            out.extend_from_slice(&tmp);
            out.push(b'"');
        }
        Value::Decimal64 { val, scale } => {
            let s = zenon_core::format_decimal64(*val, *scale);
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');
        }
        Value::Decimal128 { raw, scale } => {
            let s = zenon_core::format_decimal128(zenon_core::dec128_to_i128(*raw), *scale);
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');
        }
    }
}

fn push_tuple_json(tuple_opt: Option<&[u8]>, schema: Option<&TableSchema>, out: &mut Vec<u8>) {
    let Some(raw) = tuple_opt else {
        out.extend_from_slice(b"null");
        return;
    };
    if let Some(sch) = schema
        && let Ok(vals) = decode_tuple(sch, raw)
    {
        out.push(b'{');
        for (i, (col, val)) in sch.cols.iter().zip(vals.iter()).enumerate() {
            if i > 0 {
                out.push(b',');
            }
            push_json_escaped_str(&col.name, out);
            out.push(b':');
            push_json_value(val, out);
        }
        out.push(b'}');
        return;
    }
    out.push(b'"');
    push_hex(raw, out);
    out.push(b'"');
}

pub fn encode_wal_change_json_into(
    ev: &WalChangeRecord,
    meta: CdcRecordMeta<'_>,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(b"{\"namespace\":");
    push_json_escaped_str(meta.namespace, out);
    out.extend_from_slice(b",\"table\":");
    push_json_escaped_str(meta.table, out);
    let _ = write!(
        out,
        ",\"bucket\":{},\"lsn\":{},\"hlc\":{},\"op\":\"{}\",\"producer\":",
        ev.bucket_id.0,
        ev.lsn.0,
        ev.hlc_ts,
        ev.op.as_str()
    );
    push_json_escaped_str(ev.producer_str(), out);
    out.extend_from_slice(b",\"pk\":\"");
    push_hex(&ev.pk, out);
    out.extend_from_slice(b"\",\"before\":");
    push_tuple_json(ev.before.as_deref(), meta.schema, out);
    out.extend_from_slice(b",\"after\":");
    push_tuple_json(ev.after.as_deref(), meta.schema, out);
    out.push(b'}');
}

#[inline]
fn push_varint(val: i64, out: &mut Vec<u8>) {
    let mut zigzag = ((val << 1) ^ (val >> 63)) as u64;
    loop {
        if (zigzag & !0x7F) == 0 {
            out.push(zigzag as u8);
            break;
        }
        out.push(((zigzag & 0x7F) as u8) | 0x80);
        zigzag >>= 7;
    }
}

#[inline]
fn read_varint(src: &[u8], cur: &mut usize) -> Result<i64> {
    let mut raw = 0u64;
    let mut shift = 0u32;
    loop {
        let Some(&b) = src.get(*cur) else {
            return Err(ZenonError::Corruption(
                "truncated varint in RecordBatch v2".into(),
            ));
        };
        if shift >= 64 {
            return Err(ZenonError::Corruption(
                "overlong varint in RecordBatch v2".into(),
            ));
        }
        *cur += 1;
        raw |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            let decoded = ((raw >> 1) as i64) ^ -((raw & 1) as i64);
            return Ok(decoded);
        }
        shift += 7;
    }
}

#[inline]
fn push_header(key: &[u8], val: &[u8], out: &mut Vec<u8>) {
    push_varint(key.len() as i64, out);
    out.extend_from_slice(key);
    push_varint(val.len() as i64, out);
    out.extend_from_slice(val);
}

#[inline]
fn format_u64_stack(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    if v == 0 {
        buf[19] = b'0';
        return &buf[19..20];
    }
    let mut i = 20usize;
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    &buf[i..20]
}

#[inline]
fn read_be_i16(src: &[u8], off: usize) -> i16 {
    i16::from_be_bytes([src[off], src[off + 1]])
}

#[inline]
fn read_be_i32(src: &[u8], off: usize) -> i32 {
    i32::from_be_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn read_be_u32(src: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn read_be_i64(src: &[u8], off: usize) -> i64 {
    i64::from_be_bytes([
        src[off],
        src[off + 1],
        src[off + 2],
        src[off + 3],
        src[off + 4],
        src[off + 5],
        src[off + 6],
        src[off + 7],
    ])
}

pub(super) fn encode_record_batch_v2_indexed(
    items: &[(&WalChangeRecord, CdcRecordMeta<'_>)],
    indices: &[usize],
    body_scratch: &mut Vec<u8>,
    rec_scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    let Some(&first_i) = indices.first() else {
        return;
    };
    let Some(&(first_ev, _)) = items.get(first_i) else {
        return;
    };
    let base_offset = first_ev.lsn.0 as i64;
    let first_ts_ms = (first_ev.hlc_ts / 1_000_000) as i64;
    let mut max_ts_ms = first_ts_ms;
    for &i in indices.iter().skip(1) {
        if let Some(&(ev, _)) = items.get(i) {
            let ts = (ev.hlc_ts / 1_000_000) as i64;
            if ts > max_ts_ms {
                max_ts_ms = ts;
            }
        }
    }

    let start = out.len();
    out.extend_from_slice(&base_offset.to_be_bytes());
    let batch_len_pos = out.len();
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.push(KAFKA_RECORD_BATCH_MAGIC_V2);
    let crc_pos = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());

    let crc_start = out.len();
    out.extend_from_slice(&0i16.to_be_bytes());
    out.extend_from_slice(&((indices.len() - 1) as i32).to_be_bytes());
    out.extend_from_slice(&first_ts_ms.to_be_bytes());
    out.extend_from_slice(&max_ts_ms.to_be_bytes());
    out.extend_from_slice(&(-1i64).to_be_bytes());
    out.extend_from_slice(&(-1i16).to_be_bytes());
    out.extend_from_slice(&(-1i32).to_be_bytes());
    out.extend_from_slice(&(indices.len() as i32).to_be_bytes());

    let mut lsn_buf = [0u8; 20];
    for (rel_idx, &item_idx) in indices.iter().enumerate() {
        let Some(&(ev, meta)) = items.get(item_idx) else {
            continue;
        };
        if let Some(&next_item_idx) = indices.get(rel_idx + 2)
            && let Some(&(next_ev, _)) = items.get(next_item_idx)
        {
            let ptr = (next_ev as *const WalChangeRecord).cast::<u8>();
            prefetch_cdc_l1(ptr);
            // SAFETY: Compile-time assertion guarantees `size_of::<WalChangeRecord>() >= 128`.
            prefetch_cdc_l1(unsafe { ptr.add(64) });
        }
        encode_wal_change_json_into(ev, meta, body_scratch);
        let ts_delta = ((ev.hlc_ts / 1_000_000) as i64).saturating_sub(first_ts_ms);

        rec_scratch.clear();
        rec_scratch.push(0u8);
        push_varint(ts_delta, rec_scratch);
        push_varint(rel_idx as i64, rec_scratch);
        push_varint(ev.pk.len() as i64, rec_scratch);
        rec_scratch.extend_from_slice(&ev.pk);
        push_varint(body_scratch.len() as i64, rec_scratch);
        rec_scratch.extend_from_slice(body_scratch);

        push_varint(5, rec_scratch);
        push_header(b"namespace", meta.namespace.as_bytes(), rec_scratch);
        push_header(b"table", meta.table.as_bytes(), rec_scratch);
        push_header(b"op", ev.op.as_str().as_bytes(), rec_scratch);
        let lsn_str = format_u64_stack(ev.lsn.0, &mut lsn_buf);
        push_header(b"lsn", lsn_str, rec_scratch);
        push_header(b"producer", ev.producer_str().as_bytes(), rec_scratch);

        push_varint(rec_scratch.len() as i64, out);
        out.extend_from_slice(rec_scratch);
    }

    let crc = crc32c(&out[crc_start..]);
    out[crc_pos..crc_pos + 4].copy_from_slice(&crc.to_be_bytes());
    let batch_len = (out.len() - start - 12) as i32;
    out[batch_len_pos..batch_len_pos + 4].copy_from_slice(&batch_len.to_be_bytes());
}

pub fn encode_record_batch_v2(
    items: &[(&WalChangeRecord, CdcRecordMeta<'_>)],
    body_scratch: &mut Vec<u8>,
    rec_scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    if items.is_empty() {
        return;
    }
    let base_offset = items[0].0.lsn.0 as i64;
    let first_ts_ms = (items[0].0.hlc_ts / 1_000_000) as i64;
    let mut max_ts_ms = first_ts_ms;
    for (ev, _) in items.iter().skip(1) {
        let ts = (ev.hlc_ts / 1_000_000) as i64;
        if ts > max_ts_ms {
            max_ts_ms = ts;
        }
    }

    let start = out.len();
    out.extend_from_slice(&base_offset.to_be_bytes());
    let batch_len_pos = out.len();
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.push(KAFKA_RECORD_BATCH_MAGIC_V2);
    let crc_pos = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());

    let crc_start = out.len();
    out.extend_from_slice(&0i16.to_be_bytes());
    out.extend_from_slice(&((items.len() - 1) as i32).to_be_bytes());
    out.extend_from_slice(&first_ts_ms.to_be_bytes());
    out.extend_from_slice(&max_ts_ms.to_be_bytes());
    out.extend_from_slice(&(-1i64).to_be_bytes());
    out.extend_from_slice(&(-1i16).to_be_bytes());
    out.extend_from_slice(&(-1i32).to_be_bytes());
    out.extend_from_slice(&(items.len() as i32).to_be_bytes());

    let mut lsn_buf = [0u8; 20];
    for (idx, &(ev, meta)) in items.iter().enumerate() {
        if let Some(&(next_ev, _)) = items.get(idx + 2) {
            let ptr = (next_ev as *const WalChangeRecord).cast::<u8>();
            prefetch_cdc_l1(ptr);
            // SAFETY: Compile-time assertion guarantees `size_of::<WalChangeRecord>() >= 128`.
            prefetch_cdc_l1(unsafe { ptr.add(64) });
        }
        encode_wal_change_json_into(ev, meta, body_scratch);
        let ts_delta = ((ev.hlc_ts / 1_000_000) as i64).saturating_sub(first_ts_ms);

        rec_scratch.clear();
        rec_scratch.push(0u8);
        push_varint(ts_delta, rec_scratch);
        push_varint(idx as i64, rec_scratch);
        push_varint(ev.pk.len() as i64, rec_scratch);
        rec_scratch.extend_from_slice(&ev.pk);
        push_varint(body_scratch.len() as i64, rec_scratch);
        rec_scratch.extend_from_slice(body_scratch);

        push_varint(5, rec_scratch);
        push_header(b"namespace", meta.namespace.as_bytes(), rec_scratch);
        push_header(b"table", meta.table.as_bytes(), rec_scratch);
        push_header(b"op", ev.op.as_str().as_bytes(), rec_scratch);
        let lsn_str = format_u64_stack(ev.lsn.0, &mut lsn_buf);
        push_header(b"lsn", lsn_str, rec_scratch);
        push_header(b"producer", ev.producer_str().as_bytes(), rec_scratch);

        push_varint(rec_scratch.len() as i64, out);
        out.extend_from_slice(rec_scratch);
    }

    let crc = crc32c(&out[crc_start..]);
    out[crc_pos..crc_pos + 4].copy_from_slice(&crc.to_be_bytes());
    let batch_len = (out.len() - start - 12) as i32;
    out[batch_len_pos..batch_len_pos + 4].copy_from_slice(&batch_len.to_be_bytes());
}

fn take_checked<'a>(src: &'a [u8], cur: &mut usize, len: i64, msg: &'static str) -> Result<&'a [u8]> {
    let n = usize::try_from(len).map_err(|_| ZenonError::Corruption(msg.into()))?;
    let end = cur
        .checked_add(n)
        .ok_or_else(|| ZenonError::Corruption(msg.into()))?;
    let slice = src
        .get(*cur..end)
        .ok_or_else(|| ZenonError::Corruption(msg.into()))?;
    *cur = end;
    Ok(slice)
}

pub fn decode_record_batch_v2(src: &[u8]) -> Result<DecodedRecordBatch> {
    if src.len() < 61 {
        return Err(ZenonError::Corruption(
            "truncated RecordBatch v2 header".into(),
        ));
    }
    let base_offset = read_be_i64(src, 0);
    let batch_len = read_be_i32(src, 8);
    if batch_len < 49 {
        return Err(ZenonError::Corruption(
            "invalid RecordBatch v2 length".into(),
        ));
    }
    let end = 12usize
        .checked_add(batch_len as usize)
        .filter(|&e| e <= src.len())
        .ok_or_else(|| ZenonError::Corruption("invalid RecordBatch v2 length".into()))?;
    let partition_leader_epoch = read_be_i32(src, 12);
    if src[16] != KAFKA_RECORD_BATCH_MAGIC_V2 {
        return Err(ZenonError::Corruption(
            "unsupported RecordBatch magic (expected 2)".into(),
        ));
    }
    let stored_crc = read_be_u32(src, 17);
    if crc32c(&src[21..end]) != stored_crc {
        return Err(ZenonError::Corruption(
            "RecordBatch v2 crc32c mismatch".into(),
        ));
    }
    let attributes = read_be_i16(src, 21);
    let first_timestamp_ms = read_be_i64(src, 27);
    let max_timestamp_ms = read_be_i64(src, 35);
    let rec_count_i32 = read_be_i32(src, 57);
    let rec_count = usize::try_from(rec_count_i32)
        .map_err(|_| ZenonError::Corruption("negative RecordBatch v2 count".into()))?;

    let mut cur = 61usize;
    let remaining = end - cur;
    if rec_count
        .checked_mul(MIN_RECORD_V2_BYTES)
        .is_none_or(|need| need > remaining)
    {
        return Err(ZenonError::Corruption(
            "RecordBatch v2 record count exceeds payload".into(),
        ));
    }

    let mut records = Vec::with_capacity(rec_count);
    for _ in 0..rec_count {
        let rec_len = read_varint(&src[..end], &mut cur)?;
        if rec_len < 1 {
            return Err(ZenonError::Corruption("invalid Record v2 length".into()));
        }
        let rec_slice = take_checked(&src[..end], &mut cur, rec_len, "truncated Record v2 body")?;
        let mut rcur = 1usize;
        let ts_delta = read_varint(rec_slice, &mut rcur)?;
        let off_delta = read_varint(rec_slice, &mut rcur)?;
        let key_len = read_varint(rec_slice, &mut rcur)?;
        let key = if key_len < 0 {
            Vec::new()
        } else {
            take_checked(rec_slice, &mut rcur, key_len, "truncated Record v2 key")?.to_vec()
        };
        let val_len = read_varint(rec_slice, &mut rcur)?;
        let value = if val_len < 0 {
            Vec::new()
        } else {
            take_checked(rec_slice, &mut rcur, val_len, "truncated Record v2 value")?.to_vec()
        };
        let hdr_count_i64 = read_varint(rec_slice, &mut rcur)?;
        let hdr_count = usize::try_from(hdr_count_i64)
            .map_err(|_| ZenonError::Corruption("negative Record v2 header count".into()))?;
        if hdr_count
            .checked_mul(MIN_HEADER_V2_BYTES)
            .is_none_or(|need| need > rec_slice.len().saturating_sub(rcur))
        {
            return Err(ZenonError::Corruption(
                "Record v2 header count exceeds record body".into(),
            ));
        }

        let mut headers = Vec::with_capacity(hdr_count);
        for _ in 0..hdr_count {
            let hk_len = read_varint(rec_slice, &mut rcur)?;
            let hk_bytes =
                take_checked(rec_slice, &mut rcur, hk_len, "truncated Record v2 header key")?;
            let hk = String::from_utf8(hk_bytes.to_vec())
                .map_err(|_| ZenonError::Corruption("invalid utf8 Record v2 header key".into()))?;
            let hv_len = read_varint(rec_slice, &mut rcur)?;
            let hv = if hv_len < 0 {
                Vec::new()
            } else {
                take_checked(
                    rec_slice,
                    &mut rcur,
                    hv_len,
                    "truncated Record v2 header value",
                )?
                .to_vec()
            };
            headers.push((hk, hv));
        }
        records.push(DecodedBatchRecord {
            offset: base_offset.saturating_add(off_delta),
            timestamp_ms: first_timestamp_ms.saturating_add(ts_delta),
            key,
            value,
            headers,
        });
    }

    Ok(DecodedRecordBatch {
        base_offset,
        partition_leader_epoch,
        attributes,
        first_timestamp_ms,
        max_timestamp_ms,
        records,
    })
}

pub fn encode_kafka_produce_v3_multi(
    topic: &str,
    client_id: &str,
    corr_id: i32,
    require_ack: bool,
    part_batches: &[(i32, &[u8])],
    out: &mut Vec<u8>,
) {
    let start = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0i16.to_be_bytes());
    out.extend_from_slice(&3i16.to_be_bytes());
    out.extend_from_slice(&corr_id.to_be_bytes());
    out.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    out.extend_from_slice(client_id.as_bytes());
    out.extend_from_slice(&(-1i16).to_be_bytes());
    let acks: i16 = if require_ack { 1 } else { 0 };
    out.extend_from_slice(&acks.to_be_bytes());
    out.extend_from_slice(&5000i32.to_be_bytes());
    out.extend_from_slice(&1i32.to_be_bytes());
    out.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    out.extend_from_slice(topic.as_bytes());
    out.extend_from_slice(&(part_batches.len() as i32).to_be_bytes());
    for &(partition, rb_bytes) in part_batches {
        out.extend_from_slice(&partition.to_be_bytes());
        out.extend_from_slice(&(rb_bytes.len() as i32).to_be_bytes());
        out.extend_from_slice(rb_bytes);
    }
    let frame_len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&frame_len.to_be_bytes());
}
