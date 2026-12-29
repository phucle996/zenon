use zenon_core::{ColType, Result, Value, ZenonError, parse_ulid_str, parse_uuid_str};

use super::{
    WireColDesc, WireColType, WireValue, col_type_to_wire, decode_col_descs_slice,
    decode_typed_value, encode_core_value, encode_typed_value, err_corruption, err_invalid_arg,
    parse_chunk_meta, take_chunk, take_slice, take_u8, write_col_desc,
};

fn encode_row_chunk_generic<C, V>(
    cols: &[C],
    col_meta: impl Fn(&C) -> (&str, WireColType),
    rows: &[Vec<V>],
    is_null: impl Fn(&V) -> bool,
    encode_val: impl Fn(WireColType, &V, &mut Vec<u8>) -> Result<()>,
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let col_count =
        u16::try_from(cols.len()).map_err(|_| err_invalid_arg("column count exceeds u16::MAX"))?;
    let row_count =
        u32::try_from(rows.len()).map_err(|_| err_invalid_arg("row count exceeds u32::MAX"))?;

    out.extend_from_slice(&col_count.to_le_bytes());
    out.extend_from_slice(&row_count.to_le_bytes());
    out.push(u8::from(include_schema));
    if include_schema {
        for col in cols {
            let (name, col_type) = col_meta(col);
            write_col_desc(name, col_type, out)?;
        }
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
        out.reserve(bitmap_len);
        for chunk in row.chunks(8) {
            let mut mask = 0u8;
            for (bit, val) in chunk.iter().enumerate() {
                if is_null(val) {
                    mask |= 1u8 << bit;
                }
            }
            out.push(mask);
        }
        for (col, val) in cols.iter().zip(row.iter()) {
            if is_null(val) {
                continue;
            }
            let (_, col_type) = col_meta(col);
            encode_val(col_type, val, out)?;
        }
    }
    Ok(())
}

pub fn encode_row_chunk(
    cols: &[WireColDesc],
    rows: &[Vec<WireValue>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    encode_row_chunk_generic(
        cols,
        |c| (c.name.as_str(), c.col_type),
        rows,
        |v| matches!(v, WireValue::Null),
        encode_typed_value,
        include_schema,
        out,
    )
}

pub fn encode_row_chunk_values<C>(
    cols: &[C],
    col_meta: impl Fn(&C) -> (&str, ColType),
    rows: &[Vec<Value>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    encode_row_chunk_generic(
        cols,
        |c| {
            let (name, ty) = col_meta(c);
            (name, col_type_to_wire(ty))
        },
        rows,
        |v| matches!(v, Value::Null),
        encode_core_value,
        include_schema,
        out,
    )
}

pub fn decode_row_chunk(
    payload: &[u8],
    schema_hint: Option<&[WireColDesc]>,
) -> Result<(Vec<WireColDesc>, Vec<Vec<WireValue>>)> {
    let (col_count, row_count, include_schema) = parse_chunk_meta(payload)
        .ok_or_else(|| err_corruption("truncated or invalid znw1 chunk header"))?;
    let Some((_, mut rest)) = payload.split_at_checked(7) else {
        return Err(err_corruption("truncated or invalid znw1 chunk header"));
    };
    let col_count = col_count as usize;
    let row_count = row_count as usize;

    let cols = if include_schema {
        decode_col_descs_slice(&mut rest, col_count)?
    } else if col_count == 0 {
        Vec::new()
    } else {
        let hint = schema_hint
            .ok_or_else(|| err_invalid_arg("schema_hint required for schemaless chunk"))?;
        if hint.len() != col_count {
            return Err(ZenonError::InvalidArg(format!(
                "schema_hint width {} does not match chunk width {col_count}",
                hint.len()
            )));
        }
        hint.to_vec()
    };

    let bitmap_len = col_count.div_ceil(8);
    let min_bytes = row_count
        .checked_mul(bitmap_len)
        .ok_or_else(|| err_corruption("row chunk size overflow"))?;
    if rest.len() < min_bytes {
        return Err(err_corruption("truncated row chunk data"));
    }
    if col_count == 0 && row_count > 0 {
        return Err(err_corruption("non-zero rows with zero columns"));
    }

    let mut rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        let bitmap = take_slice(&mut rest, bitmap_len, "truncated row null bitmap")?;
        let mut row = Vec::with_capacity(col_count);
        for (&mask, col_chunk) in bitmap.iter().zip(cols.chunks(8)) {
            for (bit, col) in col_chunk.iter().enumerate() {
                if (mask & (1u8 << bit)) != 0 {
                    row.push(WireValue::Null);
                } else {
                    row.push(decode_typed_value(col.col_type, &mut rest)?);
                }
            }
        }
        rows.push(row);
    }

    if !rest.is_empty() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in row chunk: {} unread",
            rest.len()
        )));
    }
    Ok((cols, rows))
}

pub fn encode_params(params: &[WireValue], out: &mut Vec<u8>) -> Result<()> {
    let count =
        u16::try_from(params.len()).map_err(|_| err_invalid_arg("param count exceeds u16::MAX"))?;
    out.extend_from_slice(&count.to_le_bytes());
    for param in params {
        let ty = param.wire_type();
        out.push(ty as u8);
        if ty != WireColType::Null {
            encode_typed_value(ty, param, out)?;
        }
    }
    Ok(())
}

pub fn decode_params(buf: &[u8]) -> Result<Vec<WireValue>> {
    let mut rest = buf;
    let count = u16::from_le_bytes(*take_chunk::<2>(&mut rest, "truncated params count")?) as usize;
    if rest.len() < count {
        return Err(err_corruption("truncated params payload"));
    }
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        let raw_ty = take_u8(&mut rest, "truncated param type tag")?;
        let col_type = WireColType::from_u8(raw_ty).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid param WireColType tag: {raw_ty}"))
        })?;
        params.push(decode_typed_value(col_type, &mut rest)?);
    }
    if !rest.is_empty() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in params payload: {} unread",
            rest.len()
        )));
    }
    Ok(params)
}

pub fn decode_exec_prepared_header(buf: &[u8]) -> Result<(u32, usize)> {
    let Some((&head, _)) = buf.split_first_chunk::<6>() else {
        return Err(err_corruption("truncated ExecPreparedReq"));
    };
    let stmt_id = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let count = u16::from_le_bytes([head[4], head[5]]) as usize;
    Ok((stmt_id, count))
}

pub fn decode_exec_prepared_params_into(
    buf: &[u8],
    count: usize,
    param_oids: &[u32],
    param_types: &[Option<ColType>],
    out: &mut Vec<Value>,
) -> Result<()> {
    out.clear();
    let Some((_, mut rest)) = buf.split_at_checked(6) else {
        return Err(err_corruption("truncated ExecPreparedReq"));
    };
    if rest.len() < count {
        return Err(err_corruption("truncated params payload"));
    }
    for i in 0..count {
        let raw_ty = take_u8(&mut rest, "truncated param type tag")?;
        let col_type = WireColType::from_u8(raw_ty).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid param WireColType tag: {raw_ty}"))
        })?;
        let expected_oid = param_oids.get(i).copied().unwrap_or(0);
        let expected_ty = param_types.get(i).copied().flatten();
        let v = match col_type {
            WireColType::Null => Value::Null,
            WireColType::Bool => match take_u8(&mut rest, "truncated bool value")? {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                b => return Err(ZenonError::Corruption(format!("invalid bool byte: {b}"))),
            },
            WireColType::Int64 => {
                let n = i64::from_le_bytes(*take_chunk::<8>(&mut rest, "truncated i64 value")?);
                if (expected_ty == Some(ColType::Int32) || expected_oid == ColType::Int32.pg_oid())
                    && let Ok(n32) = i32::try_from(n)
                {
                    Value::Int32(n32)
                } else {
                    Value::Int64(n)
                }
            }
            WireColType::Float64 => {
                let bits = u64::from_le_bytes(*take_chunk::<8>(&mut rest, "truncated f64 value")?);
                Value::Float64(f64::from_bits(bits))
            }
            WireColType::Timestamp => {
                let t =
                    i64::from_le_bytes(*take_chunk::<8>(&mut rest, "truncated timestamp value")?);
                Value::Timestamp(t)
            }
            WireColType::Uuid => Value::Uuid(*take_chunk::<16>(&mut rest, "truncated uuid value")?),
            WireColType::Ulid => Value::Ulid(*take_chunk::<16>(&mut rest, "truncated ulid value")?),
            WireColType::Decimal64 => {
                let bytes = *take_chunk::<9>(&mut rest, "truncated decimal64 value")?;
                let val = i64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                Value::Decimal64 {
                    val,
                    scale: bytes[8],
                }
            }
            WireColType::Decimal128 => {
                let bytes = *take_chunk::<17>(&mut rest, "truncated decimal128 value")?;
                let raw = [
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ];
                Value::Decimal128 {
                    raw,
                    scale: bytes[16],
                }
            }
            WireColType::Text => {
                let len =
                    u32::from_le_bytes(*take_chunk::<4>(&mut rest, "truncated text length")?)
                        as usize;
                let bytes = take_slice(&mut rest, len, "truncated text value")?;
                let s = std::str::from_utf8(bytes)
                    .map_err(|_| err_corruption("invalid UTF-8 text value"))?;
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
                let len =
                    u32::from_le_bytes(*take_chunk::<4>(&mut rest, "truncated bytes length")?)
                        as usize;
                let b = take_slice(&mut rest, len, "truncated bytes value")?;
                if let Ok(arr) = <[u8; 16]>::try_from(b)
                    && (expected_ty == Some(ColType::Uuid)
                        || expected_oid == ColType::Uuid.pg_oid())
                {
                    Value::Uuid(arr)
                } else if let Ok(arr) = <[u8; 16]>::try_from(b)
                    && expected_ty == Some(ColType::Ulid)
                {
                    Value::Ulid(arr)
                } else {
                    Value::Bytes(b.to_vec())
                }
            }
        };
        out.push(v);
    }
    if !rest.is_empty() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in params payload: {} unread",
            rest.len()
        )));
    }
    Ok(())
}
