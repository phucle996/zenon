use zenon_core::{ColType, Result, Value, ZenonError, parse_ulid_str, parse_uuid_str};
use zenon_planner::OutputCol;
use zenon_transport::{
    ErrorRespPayload, HelloAck, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    WireColType, ZNW1_MAGIC, ZNW1_MAX_PAYLOAD, encode_znw1_frame,
};
use zenon_worker::ExecResult;

use super::{NativeConn, ZNW1_COLUMNAR_MIN_ROWS, write_native_frame};

#[inline(always)]
pub(super) fn col_type_to_wire(ty: ColType) -> WireColType {
    match ty {
        ColType::Bool => WireColType::Bool,
        ColType::Int32 | ColType::Int64 => WireColType::Int64,
        ColType::Float64 => WireColType::Float64,
        ColType::Text => WireColType::Text,
        ColType::Bytes | ColType::Jsonb => WireColType::Bytes,
        ColType::Timestamp => WireColType::Timestamp,
        ColType::Uuid => WireColType::Uuid,
        ColType::Ulid => WireColType::Ulid,
    }
}

#[inline(always)]
fn write_len_prefixed(bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| ZenonError::InvalidArg("variable wire value exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[inline]
fn encode_value_direct(wire_ty: WireColType, val: &Value, out: &mut Vec<u8>) -> Result<()> {
    match (wire_ty, val) {
        (WireColType::Bool, Value::Bool(b)) => out.push(u8::from(*b)),
        (WireColType::Int64, Value::Int64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (WireColType::Int64, Value::Int32(v)) => {
            out.extend_from_slice(&i64::from(*v).to_le_bytes());
        }
        (WireColType::Int64, Value::Timestamp(t)) => out.extend_from_slice(&t.to_le_bytes()),
        (WireColType::Float64, Value::Float64(v)) => {
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        (WireColType::Float64, Value::Int64(v)) => {
            out.extend_from_slice(&(*v as f64).to_bits().to_le_bytes());
        }
        (WireColType::Float64, Value::Int32(v)) => {
            out.extend_from_slice(&f64::from(*v).to_bits().to_le_bytes());
        }
        (WireColType::Timestamp, Value::Timestamp(t)) => out.extend_from_slice(&t.to_le_bytes()),
        (WireColType::Timestamp, Value::Int64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (WireColType::Timestamp, Value::Int32(v)) => {
            out.extend_from_slice(&i64::from(*v).to_le_bytes());
        }
        (WireColType::Uuid, Value::Uuid(u)) | (WireColType::Ulid, Value::Ulid(u)) => {
            out.extend_from_slice(u);
        }
        (WireColType::Text, Value::Text(s)) => write_len_prefixed(s.as_bytes(), out)?,
        (WireColType::Text, Value::Bytes(b) | Value::Jsonb(b)) => {
            let s = String::from_utf8_lossy(b);
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Text, Value::Int32(v)) => {
            let s = v.to_string();
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Text, Value::Int64(v) | Value::Timestamp(v)) => {
            let s = v.to_string();
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Text, Value::Float64(v)) => {
            let s = v.to_string();
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Text, Value::Uuid(_) | Value::Ulid(_)) => {
            let s = val.to_pg_text().unwrap_or_default();
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Bytes, Value::Bytes(b) | Value::Jsonb(b)) => write_len_prefixed(b, out)?,
        (WireColType::Bytes, Value::Text(s)) => write_len_prefixed(s.as_bytes(), out)?,
        (WireColType::Bytes, Value::Uuid(u) | Value::Ulid(u)) => write_len_prefixed(u, out)?,
        _ => {
            return Err(ZenonError::InvalidArg(format!(
                "wire value mismatch for column type {wire_ty:?}"
            )));
        }
    }
    Ok(())
}

fn encode_col_descs_direct(cols: &[OutputCol], out: &mut Vec<u8>) -> Result<()> {
    for col in cols {
        let name_len = u16::try_from(col.name.len())
            .map_err(|_| ZenonError::InvalidArg("column name exceeds u16::MAX".into()))?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(col.name.as_bytes());
        out.push(col_type_to_wire(col.col_type) as u8);
    }
    Ok(())
}

fn encode_row_chunk_direct(
    cols: &[OutputCol],
    rows: &[Vec<Value>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let col_count = u16::try_from(cols.len())
        .map_err(|_| ZenonError::InvalidArg("column count exceeds u16::MAX".into()))?;
    let row_count = u32::try_from(rows.len())
        .map_err(|_| ZenonError::InvalidArg("row count exceeds u32::MAX".into()))?;

    out.extend_from_slice(&col_count.to_le_bytes());
    out.extend_from_slice(&row_count.to_le_bytes());
    out.push(u8::from(include_schema));
    if include_schema {
        encode_col_descs_direct(cols, out)?;
    }

    let bitmap_len = cols.len().div_ceil(8);
    for row in rows {
        if row.len() != cols.len() {
            return Err(ZenonError::InvalidArg(format!(
                "row width {} does not match schema width {}",
                row.len(),
                cols.len()
            )));
        }
        let bm_start = out.len();
        out.resize(bm_start + bitmap_len, 0);
        for (c, val) in row.iter().enumerate() {
            if matches!(val, Value::Null) {
                out[bm_start + (c >> 3)] |= 1u8 << (c & 7);
            }
        }
        for (col, val) in cols.iter().zip(row.iter()) {
            if matches!(val, Value::Null) {
                continue;
            }
            encode_value_direct(col_type_to_wire(col.col_type), val, out)?;
        }
    }
    Ok(())
}

fn encode_columnar_chunk_direct(
    cols: &[OutputCol],
    rows: &[Vec<Value>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let col_count = u16::try_from(cols.len())
        .map_err(|_| ZenonError::InvalidArg("column count exceeds u16::MAX".into()))?;
    let row_count = u32::try_from(rows.len())
        .map_err(|_| ZenonError::InvalidArg("row count exceeds u32::MAX".into()))?;

    for row in rows {
        if row.len() != cols.len() {
            return Err(ZenonError::InvalidArg(format!(
                "row width {} does not match schema width {}",
                row.len(),
                cols.len()
            )));
        }
    }

    out.extend_from_slice(&col_count.to_le_bytes());
    out.extend_from_slice(&row_count.to_le_bytes());
    out.push(u8::from(include_schema));
    if include_schema {
        encode_col_descs_direct(cols, out)?;
    }

    let bitmap_len = rows.len().div_ceil(8);
    for (c, col) in cols.iter().enumerate() {
        let bm_start = out.len();
        out.resize(bm_start + bitmap_len, 0);
        for (r, row) in rows.iter().enumerate() {
            if matches!(row[c], Value::Null) {
                out[bm_start + (r >> 3)] |= 1u8 << (r & 7);
            }
        }

        let wire_ty = col_type_to_wire(col.col_type);
        match wire_ty {
            WireColType::Null => {
                for row in rows {
                    if !matches!(row[c], Value::Null) {
                        return Err(ZenonError::InvalidArg(
                            "non-null value in WireColType::Null column".into(),
                        ));
                    }
                }
            }
            WireColType::Bool => {
                out.reserve(rows.len());
                for row in rows {
                    if matches!(row[c], Value::Null) {
                        out.push(0);
                    } else {
                        encode_value_direct(wire_ty, &row[c], out)?;
                    }
                }
            }
            WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    if matches!(row[c], Value::Null) {
                        out.extend_from_slice(&0u64.to_le_bytes());
                    } else {
                        encode_value_direct(wire_ty, &row[c], out)?;
                    }
                }
            }
            WireColType::Uuid | WireColType::Ulid => {
                out.reserve(rows.len() * 16);
                for row in rows {
                    if matches!(row[c], Value::Null) {
                        out.extend_from_slice(&[0u8; 16]);
                    } else {
                        encode_value_direct(wire_ty, &row[c], out)?;
                    }
                }
            }
            WireColType::Text | WireColType::Bytes => {
                for row in rows {
                    if !matches!(row[c], Value::Null) {
                        encode_value_direct(wire_ty, &row[c], out)?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn decode_exec_prepared_header(buf: &[u8]) -> Result<(u32, usize)> {
    if buf.len() < 6 {
        return Err(ZenonError::Corruption("truncated ExecPreparedReq".into()));
    }
    let stmt_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let count = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    Ok((stmt_id, count))
}

pub(super) fn decode_exec_prepared_params_into(
    buf: &[u8],
    count: usize,
    param_oids: &[u32],
    param_types: &[Option<ColType>],
    out: &mut Vec<Value>,
) -> Result<()> {
    out.clear();
    let mut cursor = 6usize;
    if buf.len().saturating_sub(cursor) < count {
        return Err(ZenonError::Corruption("truncated params payload".into()));
    }
    for i in 0..count {
        if cursor >= buf.len() {
            return Err(ZenonError::Corruption("truncated param type tag".into()));
        }
        let col_type = WireColType::from_u8(buf[cursor]).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid param WireColType tag: {}", buf[cursor]))
        })?;
        cursor += 1;
        let expected_oid = param_oids.get(i).copied().unwrap_or(0);
        let expected_ty = param_types.get(i).copied().flatten();
        let v = match col_type {
            WireColType::Null => Value::Null,
            WireColType::Bool => {
                if cursor >= buf.len() {
                    return Err(ZenonError::Corruption("truncated bool value".into()));
                }
                let b = buf[cursor];
                cursor += 1;
                match b {
                    0 => Value::Bool(false),
                    1 => Value::Bool(true),
                    _ => return Err(ZenonError::Corruption(format!("invalid bool byte: {b}"))),
                }
            }
            WireColType::Int64 => {
                if cursor + 8 > buf.len() {
                    return Err(ZenonError::Corruption("truncated i64 value".into()));
                }
                let n = i64::from_le_bytes(buf[cursor..cursor + 8].try_into().unwrap());
                cursor += 8;
                if (expected_ty == Some(ColType::Int32) || expected_oid == ColType::Int32.pg_oid())
                    && let Ok(n32) = i32::try_from(n)
                {
                    Value::Int32(n32)
                } else {
                    Value::Int64(n)
                }
            }
            WireColType::Float64 => {
                if cursor + 8 > buf.len() {
                    return Err(ZenonError::Corruption("truncated f64 value".into()));
                }
                let bits = u64::from_le_bytes(buf[cursor..cursor + 8].try_into().unwrap());
                cursor += 8;
                Value::Float64(f64::from_bits(bits))
            }
            WireColType::Timestamp => {
                if cursor + 8 > buf.len() {
                    return Err(ZenonError::Corruption("truncated timestamp value".into()));
                }
                let t = i64::from_le_bytes(buf[cursor..cursor + 8].try_into().unwrap());
                cursor += 8;
                Value::Timestamp(t)
            }
            WireColType::Uuid => {
                if cursor + 16 > buf.len() {
                    return Err(ZenonError::Corruption("truncated uuid value".into()));
                }
                let u: [u8; 16] = buf[cursor..cursor + 16].try_into().unwrap();
                cursor += 16;
                Value::Uuid(u)
            }
            WireColType::Ulid => {
                if cursor + 16 > buf.len() {
                    return Err(ZenonError::Corruption("truncated ulid value".into()));
                }
                let u: [u8; 16] = buf[cursor..cursor + 16].try_into().unwrap();
                cursor += 16;
                Value::Ulid(u)
            }
            WireColType::Text => {
                if cursor + 4 > buf.len() {
                    return Err(ZenonError::Corruption("truncated text length".into()));
                }
                let len = u32::from_le_bytes(buf[cursor..cursor + 4].try_into().unwrap()) as usize;
                cursor += 4;
                if cursor + len > buf.len() {
                    return Err(ZenonError::Corruption("truncated text value".into()));
                }
                let s = std::str::from_utf8(&buf[cursor..cursor + len])
                    .map_err(|_| ZenonError::Corruption("invalid UTF-8 text value".into()))?;
                cursor += len;
                if expected_ty == Some(ColType::Uuid) || expected_oid == ColType::Uuid.pg_oid() {
                    let b = parse_uuid_str(s).ok_or_else(|| {
                        ZenonError::InvalidArg(format!("invalid UUID literal '{s}'"))
                    })?;
                    Value::Uuid(b)
                } else if expected_ty == Some(ColType::Ulid) {
                    let b = parse_ulid_str(s).ok_or_else(|| {
                        ZenonError::InvalidArg(format!("invalid ULID literal '{s}'"))
                    })?;
                    Value::Ulid(b)
                } else {
                    Value::Text(s.to_owned())
                }
            }
            WireColType::Bytes => {
                if cursor + 4 > buf.len() {
                    return Err(ZenonError::Corruption("truncated bytes length".into()));
                }
                let len = u32::from_le_bytes(buf[cursor..cursor + 4].try_into().unwrap()) as usize;
                cursor += 4;
                if cursor + len > buf.len() {
                    return Err(ZenonError::Corruption("truncated bytes value".into()));
                }
                let b = &buf[cursor..cursor + len];
                cursor += len;
                if (expected_ty == Some(ColType::Uuid) || expected_oid == ColType::Uuid.pg_oid())
                    && b.len() == 16
                {
                    Value::Uuid(b.try_into().unwrap())
                } else if expected_ty == Some(ColType::Ulid) && b.len() == 16 {
                    Value::Ulid(b.try_into().unwrap())
                } else {
                    Value::Bytes(b.to_vec())
                }
            }
        };
        out.push(v);
    }
    if cursor != buf.len() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in params payload: {} unread",
            buf.len() - cursor
        )));
    }
    Ok(())
}

fn schema_encoded_bytes(cols: &[OutputCol]) -> usize {
    cols.iter().map(|c| 3 + c.name.len()).sum()
}

#[inline]
fn var_value_encoded_bytes(wire_ty: WireColType, val: &Value) -> usize {
    match (wire_ty, val) {
        (WireColType::Text, Value::Text(s)) => 4 + s.len(),
        (WireColType::Text, Value::Bytes(b) | Value::Jsonb(b)) => {
            4 + String::from_utf8_lossy(b).len()
        }
        (WireColType::Text, Value::Uuid(_)) => 4 + 36,
        (WireColType::Text, Value::Ulid(_)) => 4 + 26,
        (WireColType::Text, Value::Int32(_) | Value::Int64(_) | Value::Timestamp(_)) => 4 + 20,
        (WireColType::Text, Value::Float64(_)) => 4 + 24,
        (WireColType::Bytes, Value::Bytes(b) | Value::Jsonb(b)) => 4 + b.len(),
        (WireColType::Bytes, Value::Text(s)) => 4 + s.len(),
        (WireColType::Bytes, Value::Uuid(_) | Value::Ulid(_)) => 4 + 16,
        _ => 8,
    }
}

fn row_encoded_bytes(cols: &[OutputCol], row: &[Value]) -> usize {
    let mut bytes = cols.len().div_ceil(8);
    for (col, val) in cols.iter().zip(row.iter()) {
        if matches!(val, Value::Null) {
            continue;
        }
        let wire_ty = col_type_to_wire(col.col_type);
        bytes += match wire_ty {
            WireColType::Null => 0,
            WireColType::Bool => 1,
            WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp => 8,
            WireColType::Uuid | WireColType::Ulid => 16,
            WireColType::Text | WireColType::Bytes => var_value_encoded_bytes(wire_ty, val),
        };
    }
    bytes
}

fn columnar_fixed_bytes_per_row(cols: &[OutputCol]) -> usize {
    cols.iter()
        .map(|c| match col_type_to_wire(c.col_type) {
            WireColType::Null => 0,
            WireColType::Bool => 1,
            WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp => 8,
            WireColType::Uuid | WireColType::Ulid => 16,
            WireColType::Text | WireColType::Bytes => 0,
        })
        .sum()
}

fn columnar_row_var_bytes(cols: &[OutputCol], row: &[Value]) -> usize {
    let mut bytes = 0usize;
    for (col, val) in cols.iter().zip(row.iter()) {
        if matches!(val, Value::Null) {
            continue;
        }
        let wire_ty = col_type_to_wire(col.col_type);
        if matches!(wire_ty, WireColType::Text | WireColType::Bytes) {
            bytes += var_value_encoded_bytes(wire_ty, val);
        }
    }
    bytes
}

#[derive(Clone, Copy)]
pub(super) struct WireHeader {
    pub(super) stream_id: u32,
    pub(super) ns_id: u32,
    pub(super) tx_id: u64,
    pub(super) crc_flag: u8,
}

pub(super) struct FrameBufs<'a> {
    pub(super) frame_slot: &'a mut [u8],
    pub(super) payload_scratch: &'a mut Vec<u8>,
}

pub(super) fn send_exec_result(
    conn: &mut NativeConn,
    target: WireHeader,
    req_flags: u8,
    exec: &ExecResult,
    bufs: &mut FrameBufs<'_>,
) -> bool {
    let WireHeader {
        stream_id,
        ns_id,
        tx_id,
        crc_flag,
    } = target;
    if exec.columns.is_empty() {
        return send_ok_ack(conn, target, exec.rows_affected, &exec.command_tag, bufs);
    }

    let cols = &exec.columns;
    let rows = &exec.rows;
    let use_columnar =
        rows.len() >= ZNW1_COLUMNAR_MIN_ROWS || (req_flags & NativeFlags::COLUMNAR) != 0;
    let col_flag = if use_columnar {
        NativeFlags::COLUMNAR
    } else {
        0
    };

    if rows.is_empty() {
        bufs.payload_scratch.clear();
        let enc_res = if use_columnar {
            encode_columnar_chunk_direct(cols, &[], true, bufs.payload_scratch)
        } else {
            encode_row_chunk_direct(cols, &[], true, bufs.payload_scratch)
        };
        if enc_res.is_err() || bufs.payload_scratch.len() > ZNW1_MAX_PAYLOAD {
            return send_error_resp(
                conn,
                target,
                *b"54000",
                500,
                "result schema exceeds ZNW1 max chunk size",
                bufs,
            );
        }
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: NativeOp::ChunkData as u8,
            flags: NativeFlags::EOS | col_flag | crc_flag,
            bucket_id: 0,
            tx_id,
            payload_len: bufs.payload_scratch.len() as u32,
            crc32c: 0,
        };
        return send_znw1_frame(conn, &hdr, bufs.payload_scratch, bufs.frame_slot);
    }

    let schema_bytes = schema_encoded_bytes(cols);
    let fixed_per_row = columnar_fixed_bytes_per_row(cols);
    let mut start = 0usize;

    while start < rows.len() {
        let include_schema = start == 0;
        let base_overhead = 7 + if include_schema { schema_bytes } else { 0 };
        let mut end = start;

        if use_columnar {
            let mut var_bytes = 0usize;
            while end < rows.len() {
                let next_n = end - start + 1;
                let next_var = var_bytes + columnar_row_var_bytes(cols, &rows[end]);
                let est = base_overhead
                    + cols.len() * next_n.div_ceil(8)
                    + fixed_per_row * next_n
                    + next_var;
                if est > ZNW1_MAX_PAYLOAD {
                    break;
                }
                var_bytes = next_var;
                end += 1;
            }
        } else {
            let mut used = base_overhead;
            while end < rows.len() {
                let rb = row_encoded_bytes(cols, &rows[end]);
                if used + rb > ZNW1_MAX_PAYLOAD {
                    break;
                }
                used += rb;
                end += 1;
            }
        }

        if end == start {
            return send_error_resp(
                conn,
                target,
                *b"54000",
                500,
                "single row exceeds ZNW1 32 KiB max chunk payload",
                bufs,
            );
        }

        bufs.payload_scratch.clear();
        let enc_res = if use_columnar {
            encode_columnar_chunk_direct(
                cols,
                &rows[start..end],
                include_schema,
                bufs.payload_scratch,
            )
        } else {
            encode_row_chunk_direct(
                cols,
                &rows[start..end],
                include_schema,
                bufs.payload_scratch,
            )
        };
        if enc_res.is_err() || bufs.payload_scratch.len() > ZNW1_MAX_PAYLOAD {
            return send_error_resp(
                conn,
                target,
                *b"XX000",
                500,
                "failed to encode ZNW1 result chunk",
                bufs,
            );
        }

        let eos_flag = if end == rows.len() {
            NativeFlags::EOS
        } else {
            0
        };
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: NativeOp::ChunkData as u8,
            flags: eos_flag | col_flag | crc_flag,
            bucket_id: 0,
            tx_id,
            payload_len: bufs.payload_scratch.len() as u32,
            crc32c: 0,
        };
        if send_znw1_frame(conn, &hdr, bufs.payload_scratch, bufs.frame_slot) {
            return true;
        }
        start = end;
    }

    false
}

pub(super) fn send_hello_ack(
    conn: &mut NativeConn,
    stream_id: u32,
    ack: &HelloAck,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    payload_scratch.clear();
    if ack.encode(payload_scratch).is_err() {
        return true;
    }
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id: ack.ns_id,
        op: NativeOp::Hello as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id: 0,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
}

pub(super) fn send_ok_ack(
    conn: &mut NativeConn,
    target: WireHeader,
    rows_affected: u64,
    tag: &str,
    bufs: &mut FrameBufs<'_>,
) -> bool {
    let WireHeader {
        stream_id,
        ns_id,
        tx_id,
        crc_flag,
    } = target;
    let ok = OkAckPayload {
        rows_affected,
        tx_id,
        tag: tag.to_owned(),
    };
    bufs.payload_scratch.clear();
    if ok.encode(bufs.payload_scratch).is_err() {
        return true;
    }
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id,
        op: NativeOp::OkAck as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id,
        payload_len: bufs.payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, bufs.payload_scratch, bufs.frame_slot)
}

#[inline]
fn sqlstate_and_code_for_error(err: &ZenonError) -> ([u8; 5], u16) {
    match err {
        ZenonError::AuthFailed(_) => (*b"42501", 403),
        ZenonError::DuplicateKey(_) => (*b"23505", 409),
        ZenonError::TxConflict(_) => (*b"40001", 409),
        ZenonError::TxAborted(_) => (*b"25P02", 400),
        ZenonError::InvalidSql(_) => (*b"42601", 400),
        ZenonError::NotFound(_) => (*b"42P01", 404),
        ZenonError::QuotaExceeded(_) | ZenonError::Full(_) => (*b"53300", 429),
        ZenonError::WireProtocol(_) => (*b"08P01", 400),
        ZenonError::Timeout(_) => (*b"57014", 408),
        ZenonError::LockNotAvailable(_) => (*b"55P03", 409),
        ZenonError::DeadlockDetected(_) => (*b"40P01", 409),
        ZenonError::InvalidArg(_) => (*b"22000", 400),
        ZenonError::Io(_) | ZenonError::KernelUnsupported(_) | ZenonError::Corruption(_) => {
            (*b"XX000", 500)
        }
    }
}

pub(super) fn send_zenon_error(
    conn: &mut NativeConn,
    target: WireHeader,
    err: &ZenonError,
    bufs: &mut FrameBufs<'_>,
) -> bool {
    let (sqlstate, code) = sqlstate_and_code_for_error(err);
    send_error_resp(conn, target, sqlstate, code, &err.to_string(), bufs)
}

pub(super) fn send_error_resp(
    conn: &mut NativeConn,
    target: WireHeader,
    sqlstate: [u8; 5],
    code: u16,
    message: &str,
    bufs: &mut FrameBufs<'_>,
) -> bool {
    let WireHeader {
        stream_id,
        ns_id,
        tx_id,
        crc_flag,
    } = target;
    let max_msg = ZNW1_MAX_PAYLOAD.saturating_sub(16);
    let truncated = if message.len() > max_msg {
        &message[..message.floor_char_boundary(max_msg)]
    } else {
        message
    };
    let err = ErrorRespPayload {
        sqlstate,
        code,
        message: truncated.to_owned(),
    };
    bufs.payload_scratch.clear();
    if err.encode(bufs.payload_scratch).is_err() {
        return true;
    }
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id,
        op: NativeOp::ErrorResp as u8,
        flags: NativeFlags::EOS | NativeFlags::ERROR | crc_flag,
        bucket_id: 0,
        tx_id,
        payload_len: bufs.payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, bufs.payload_scratch, bufs.frame_slot)
}

pub(super) fn send_znw1_frame(
    conn: &mut NativeConn,
    hdr: &NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
) -> bool {
    let Ok(frame_len) = encode_znw1_frame(hdr, payload, frame_slot) else {
        return true;
    };
    write_native_frame(conn, &frame_slot[..frame_len])
}

#[cfg(test)]
mod tests {
    use zenon_transport::{WireValue, decode_columnar_chunk, decode_row_chunk};

    use super::*;

    #[test]
    fn encode_chunks_direct() {
        let cols = vec![
            OutputCol {
                name: "b".into(),
                col_type: ColType::Bool,
            },
            OutputCol {
                name: "i".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "t".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "j".into(),
                col_type: ColType::Jsonb,
            },
            OutputCol {
                name: "u".into(),
                col_type: ColType::Uuid,
            },
        ];
        let rows = vec![
            vec![
                Value::Bool(true),
                Value::Int64(42),
                Value::Text("zenon".into()),
                Value::Jsonb(b"{\"k\":1}".to_vec()),
                Value::Uuid([7u8; 16]),
            ],
            vec![
                Value::Null,
                Value::Int32(-5),
                Value::Null,
                Value::Null,
                Value::Null,
            ],
        ];
        let mut row_buf = Vec::new();
        encode_row_chunk_direct(&cols, &rows, true, &mut row_buf).unwrap();
        let (dc, dr) = decode_row_chunk(&row_buf, None).unwrap();
        assert_eq!(dc.len(), 5);
        assert_eq!(dr[0][2], WireValue::Text("zenon".into()));
        assert_eq!(dr[1][1], WireValue::Int64(-5));
        assert_eq!(dr[1][2], WireValue::Null);

        let mut col_buf = Vec::new();
        encode_columnar_chunk_direct(&cols, &rows, true, &mut col_buf).unwrap();
        let (cc, cr) = decode_columnar_chunk(&col_buf, None).unwrap();
        assert_eq!(cc, dc);
        assert_eq!(cr, dr);
    }
}
