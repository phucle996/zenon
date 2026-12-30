use zenon_core::{Value, ZenonError};
use zenon_planner::OutputCol;
use zenon_transport::{
    ErrorRespPayload, HelloAck, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    WireColType, ZNW1_MAGIC, ZNW1_MAX_PAYLOAD, col_type_to_wire, core_value_var_encoded_bytes,
    encode_columnar_chunk_values, encode_row_chunk_values, encode_znw1_frame,
};
use zenon_worker::ExecResult;

use super::{NativeConn, ZNW1_COLUMNAR_MIN_ROWS, write_native_frame};

fn schema_encoded_bytes(cols: &[OutputCol]) -> usize {
    cols.iter().map(|c| 3 + c.name.len()).sum()
}

fn row_encoded_bytes(cols: &[OutputCol], row: &[Value]) -> usize {
    let mut bytes = cols.len().div_ceil(8);
    for (col, val) in cols.iter().zip(row.iter()) {
        if matches!(val, Value::Null) {
            continue;
        }
        let wire_ty = col_type_to_wire(col.col_type);
        let fixed = wire_ty.fixed_wire_size();
        bytes += if fixed > 0 {
            fixed
        } else if matches!(wire_ty, WireColType::Text | WireColType::Bytes) {
            core_value_var_encoded_bytes(wire_ty, val)
        } else {
            0
        };
    }
    bytes
}

fn columnar_fixed_bytes_per_row(cols: &[OutputCol]) -> usize {
    cols.iter()
        .map(|c| col_type_to_wire(c.col_type).fixed_wire_size())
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
            bytes += core_value_var_encoded_bytes(wire_ty, val);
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
            encode_columnar_chunk_values(
                cols,
                |c| (c.name.as_str(), c.col_type),
                &[],
                true,
                bufs.payload_scratch,
            )
        } else {
            encode_row_chunk_values(
                cols,
                |c| (c.name.as_str(), c.col_type),
                &[],
                true,
                bufs.payload_scratch,
            )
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
            encode_columnar_chunk_values(
                cols,
                |c| (c.name.as_str(), c.col_type),
                &rows[start..end],
                include_schema,
                bufs.payload_scratch,
            )
        } else {
            encode_row_chunk_values(
                cols,
                |c| (c.name.as_str(), c.col_type),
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
    bufs.payload_scratch.clear();
    if OkAckPayload::encode_borrowed(rows_affected, tx_id, tag, bufs.payload_scratch).is_err() {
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
pub(crate) fn sqlstate_and_code_for_error(err: &ZenonError) -> ([u8; 5], u16) {
    match err {
        ZenonError::AuthFailed(_) => (*b"42501", 403),
        ZenonError::DuplicateKey(_) => (*b"23505", 409),
        ZenonError::TxConflict(_) => (*b"40001", 409),
        ZenonError::TxAborted(_) => (*b"25P02", 400),
        ZenonError::InvalidSql(_) => (*b"42601", 400),
        ZenonError::NotFound(_) => (*b"42P01", 404),
        ZenonError::QuotaExceeded(_) | ZenonError::Full(_) => (*b"53300", 429),
        ZenonError::WireProtocol(_) => (*b"08P01", 400),
        ZenonError::Timeout(_) | ZenonError::QueryCanceled(_) => (*b"57014", 408),
        ZenonError::OutOfMemory(_) => (*b"53200", 503),
        ZenonError::LockNotAvailable(_) => (*b"55P03", 409),
        ZenonError::DeadlockDetected(_) => (*b"40P01", 409),
        ZenonError::NumericOverflow(_) => (*b"22003", 400),
        ZenonError::DivisionByZero(_) => (*b"22012", 400),
        ZenonError::CheckViolation(_) => (*b"23514", 400),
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
    bufs.payload_scratch.clear();
    if ErrorRespPayload::encode_borrowed(sqlstate, code, truncated, bufs.payload_scratch).is_err() {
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
    use zenon_core::ColType;
    use zenon_transport::{WireValue, decode_columnar_chunk, decode_row_chunk};

    use super::*;

    #[test]
    fn encode_chunks_values() {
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
        encode_row_chunk_values(&cols, |c| (c.name.as_str(), c.col_type), &rows, true, &mut row_buf)
            .unwrap();
        let (dc, dr) = decode_row_chunk(&row_buf, None).unwrap();
        assert_eq!(dc.len(), 5);
        assert_eq!(dr[0][2], WireValue::Text("zenon".into()));
        assert_eq!(dr[1][1], WireValue::Int64(-5));
        assert_eq!(dr[1][2], WireValue::Null);

        let mut col_buf = Vec::new();
        encode_columnar_chunk_values(
            &cols,
            |c| (c.name.as_str(), c.col_type),
            &rows,
            true,
            &mut col_buf,
        )
        .unwrap();
        let (cc, cr) = decode_columnar_chunk(&col_buf, None).unwrap();
        assert_eq!(cc, dc);
        assert_eq!(cr, dr);
    }
}
