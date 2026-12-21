use zenon_core::{ColType, Result, Value, ZenonError, parse_ulid_str, parse_uuid_str};
use zenon_transport::{
    ErrorRespPayload, HelloAck, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    WireColDesc, WireColType, WireValue, ZNW1_MAGIC, ZNW1_MAX_PAYLOAD, encode_columnar_chunk,
    encode_row_chunk, encode_znw1_frame,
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

fn value_to_wire(col_type: WireColType, val: &Value) -> WireValue {
    match val {
        Value::Null => WireValue::Null,
        Value::Bool(b) => WireValue::Bool(*b),
        Value::Int32(v) => match col_type {
            WireColType::Float64 => WireValue::Float64(f64::from(*v)),
            WireColType::Timestamp => WireValue::Timestamp(i64::from(*v)),
            WireColType::Text => WireValue::Text(v.to_string()),
            _ => WireValue::Int64(i64::from(*v)),
        },
        Value::Int64(v) => match col_type {
            WireColType::Float64 => WireValue::Float64(*v as f64),
            WireColType::Timestamp => WireValue::Timestamp(*v),
            WireColType::Text => WireValue::Text(v.to_string()),
            _ => WireValue::Int64(*v),
        },
        Value::Float64(v) => match col_type {
            WireColType::Text => WireValue::Text(v.to_string()),
            _ => WireValue::Float64(*v),
        },
        Value::Text(s) => match col_type {
            WireColType::Bytes => WireValue::Bytes(s.as_bytes().to_vec()),
            _ => WireValue::Text(s.clone()),
        },
        Value::Bytes(b) => match col_type {
            WireColType::Text => WireValue::Text(String::from_utf8_lossy(b).into_owned()),
            _ => WireValue::Bytes(b.clone()),
        },
        Value::Timestamp(t) => match col_type {
            WireColType::Int64 => WireValue::Int64(*t),
            WireColType::Text => WireValue::Text(t.to_string()),
            _ => WireValue::Timestamp(*t),
        },
        Value::Uuid(u) => match col_type {
            WireColType::Text => WireValue::Text(val.to_pg_text().unwrap_or_default()),
            WireColType::Bytes => WireValue::Bytes(u.to_vec()),
            _ => WireValue::Uuid(*u),
        },
        Value::Ulid(u) => match col_type {
            WireColType::Text => WireValue::Text(val.to_pg_text().unwrap_or_default()),
            WireColType::Bytes => WireValue::Bytes(u.to_vec()),
            _ => WireValue::Ulid(*u),
        },
        Value::Jsonb(j) => match col_type {
            WireColType::Text => WireValue::Text(String::from_utf8_lossy(j).into_owned()),
            _ => WireValue::Bytes(j.clone()),
        },
    }
}

pub(super) fn convert_wire_params(
    wire_params: &[WireValue],
    param_oids: &[u32],
    param_types: &[Option<ColType>],
) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(wire_params.len());
    for (i, wv) in wire_params.iter().enumerate() {
        let expected_oid = param_oids.get(i).copied().unwrap_or(0);
        let expected_ty = param_types.get(i).copied().flatten();
        let v = match wv {
            WireValue::Null => Value::Null,
            WireValue::Bool(b) => Value::Bool(*b),
            WireValue::Int64(n) => {
                if (expected_ty == Some(ColType::Int32) || expected_oid == ColType::Int32.pg_oid())
                    && let Ok(n32) = i32::try_from(*n)
                {
                    Value::Int32(n32)
                } else {
                    Value::Int64(*n)
                }
            }
            WireValue::Float64(f) => Value::Float64(*f),
            WireValue::Text(s) => {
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
                    Value::Text(s.clone())
                }
            }
            WireValue::Bytes(b) => {
                if (expected_ty == Some(ColType::Uuid) || expected_oid == ColType::Uuid.pg_oid())
                    && b.len() == 16
                {
                    Value::Uuid(b.as_slice().try_into().unwrap())
                } else if expected_ty == Some(ColType::Ulid) && b.len() == 16 {
                    Value::Ulid(b.as_slice().try_into().unwrap())
                } else {
                    Value::Bytes(b.clone())
                }
            }
            WireValue::Timestamp(t) => Value::Timestamp(*t),
            WireValue::Uuid(u) => Value::Uuid(*u),
            WireValue::Ulid(u) => Value::Ulid(*u),
        };
        out.push(v);
    }
    Ok(out)
}

fn schema_encoded_bytes(cols: &[WireColDesc]) -> usize {
    cols.iter().map(|c| 3 + c.name.len()).sum()
}

fn row_encoded_bytes(cols: &[WireColDesc], row: &[WireValue]) -> usize {
    let mut bytes = cols.len().div_ceil(8);
    for (col, val) in cols.iter().zip(row.iter()) {
        if matches!(val, WireValue::Null) {
            continue;
        }
        bytes += match (col.col_type, val) {
            (WireColType::Null, _) => 0,
            (WireColType::Bool, _) => 1,
            (WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp, _) => 8,
            (WireColType::Uuid | WireColType::Ulid, _) => 16,
            (WireColType::Text, WireValue::Text(s)) => 4 + s.len(),
            (WireColType::Bytes, WireValue::Bytes(b)) => 4 + b.len(),
            _ => 8,
        };
    }
    bytes
}

fn columnar_fixed_bytes_per_row(cols: &[WireColDesc]) -> usize {
    cols.iter()
        .map(|c| match c.col_type {
            WireColType::Null => 0,
            WireColType::Bool => 1,
            WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp => 8,
            WireColType::Uuid | WireColType::Ulid => 16,
            WireColType::Text | WireColType::Bytes => 0,
        })
        .sum()
}

fn columnar_row_var_bytes(row: &[WireValue]) -> usize {
    let mut bytes = 0usize;
    for val in row {
        match val {
            WireValue::Text(s) => bytes += 4 + s.len(),
            WireValue::Bytes(b) => bytes += 4 + b.len(),
            _ => {}
        }
    }
    bytes
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_exec_result(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    req_flags: u8,
    crc_flag: u8,
    exec: &ExecResult,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    if exec.columns.is_empty() {
        return send_ok_ack(
            conn,
            stream_id,
            ns_id,
            tx_id,
            exec.rows_affected,
            &exec.command_tag,
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }

    let wire_cols: Vec<WireColDesc> = exec
        .columns
        .iter()
        .map(|c| WireColDesc {
            name: c.name.clone(),
            col_type: col_type_to_wire(c.col_type),
        })
        .collect();
    let wire_rows: Vec<Vec<WireValue>> = exec
        .rows
        .iter()
        .map(|r| {
            wire_cols
                .iter()
                .zip(r.iter())
                .map(|(col, val)| value_to_wire(col.col_type, val))
                .collect()
        })
        .collect();

    let use_columnar =
        wire_rows.len() >= ZNW1_COLUMNAR_MIN_ROWS || (req_flags & NativeFlags::COLUMNAR) != 0;
    let col_flag = if use_columnar {
        NativeFlags::COLUMNAR
    } else {
        0
    };

    if wire_rows.is_empty() {
        payload_scratch.clear();
        let enc_res = if use_columnar {
            encode_columnar_chunk(&wire_cols, &[], true, payload_scratch)
        } else {
            encode_row_chunk(&wire_cols, &[], true, payload_scratch)
        };
        if enc_res.is_err() || payload_scratch.len() > ZNW1_MAX_PAYLOAD {
            return send_error_resp(
                conn,
                stream_id,
                ns_id,
                tx_id,
                *b"54000",
                500,
                "result schema exceeds ZNW1 max chunk size",
                crc_flag,
                frame_slot,
                payload_scratch,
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
            payload_len: payload_scratch.len() as u32,
            crc32c: 0,
        };
        conn.stream_credits = conn.stream_credits.saturating_sub(1);
        return send_znw1_frame(conn, &hdr, payload_scratch, frame_slot);
    }

    let schema_bytes = schema_encoded_bytes(&wire_cols);
    let fixed_per_row = columnar_fixed_bytes_per_row(&wire_cols);
    let mut start = 0usize;

    while start < wire_rows.len() {
        let include_schema = start == 0;
        let base_overhead = 7 + if include_schema { schema_bytes } else { 0 };
        let mut end = start;

        if use_columnar {
            let mut var_bytes = 0usize;
            while end < wire_rows.len() {
                let next_n = end - start + 1;
                let next_var = var_bytes + columnar_row_var_bytes(&wire_rows[end]);
                let est = base_overhead
                    + wire_cols.len() * next_n.div_ceil(8)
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
            while end < wire_rows.len() {
                let rb = row_encoded_bytes(&wire_cols, &wire_rows[end]);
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
                stream_id,
                ns_id,
                tx_id,
                *b"54000",
                500,
                "single row exceeds ZNW1 32 KiB max chunk payload",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }

        payload_scratch.clear();
        let enc_res = if use_columnar {
            encode_columnar_chunk(
                &wire_cols,
                &wire_rows[start..end],
                include_schema,
                payload_scratch,
            )
        } else {
            encode_row_chunk(
                &wire_cols,
                &wire_rows[start..end],
                include_schema,
                payload_scratch,
            )
        };
        if enc_res.is_err() || payload_scratch.len() > ZNW1_MAX_PAYLOAD {
            return send_error_resp(
                conn,
                stream_id,
                ns_id,
                tx_id,
                *b"XX000",
                500,
                "failed to encode ZNW1 result chunk",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }

        let eos_flag = if end == wire_rows.len() {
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
            payload_len: payload_scratch.len() as u32,
            crc32c: 0,
        };
        conn.stream_credits = conn.stream_credits.saturating_sub(1);
        if send_znw1_frame(conn, &hdr, payload_scratch, frame_slot) {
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

#[allow(clippy::too_many_arguments)]
pub(super) fn send_ok_ack(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    rows_affected: u64,
    tag: &str,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let ok = OkAckPayload {
        rows_affected,
        tx_id,
        tag: tag.to_owned(),
    };
    payload_scratch.clear();
    if ok.encode(payload_scratch).is_err() {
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
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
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
        ZenonError::InvalidArg(_) => (*b"22000", 400),
        ZenonError::Io(_) | ZenonError::KernelUnsupported(_) | ZenonError::Corruption(_) => {
            (*b"XX000", 500)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_zenon_error(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    err: &ZenonError,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let (sqlstate, code) = sqlstate_and_code_for_error(err);
    send_error_resp(
        conn,
        stream_id,
        ns_id,
        tx_id,
        sqlstate,
        code,
        &err.to_string(),
        crc_flag,
        frame_slot,
        payload_scratch,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_error_resp(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    sqlstate: [u8; 5],
    code: u16,
    message: &str,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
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
    payload_scratch.clear();
    if err.encode(payload_scratch).is_err() {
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
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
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
