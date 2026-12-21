use zenon_core::{Result, ZenonError};

use super::{
    WireColDesc, WireColType, WireValue, decode_col_descs, decode_typed_value,
    decode_znw1_chunk_meta_asm, encode_col_descs, encode_typed_value,
};

pub fn encode_row_chunk(
    cols: &[WireColDesc],
    rows: &[Vec<WireValue>],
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
        encode_col_descs(cols, out)?;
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
            if matches!(val, WireValue::Null) {
                out[bm_start + (c >> 3)] |= 1u8 << (c & 7);
            }
        }
        for (col, val) in cols.iter().zip(row.iter()) {
            if matches!(val, WireValue::Null) {
                continue;
            }
            encode_typed_value(col.col_type, val, out)?;
        }
    }
    Ok(())
}

pub fn decode_row_chunk(
    payload: &[u8],
    schema_hint: Option<&[WireColDesc]>,
) -> Result<(Vec<WireColDesc>, Vec<Vec<WireValue>>)> {
    let (col_count, row_count, include_schema) = decode_znw1_chunk_meta_asm(payload)
        .ok_or_else(|| ZenonError::Corruption("truncated or invalid znw1 chunk header".into()))?;
    let col_count = col_count as usize;
    let row_count = row_count as usize;
    let mut cursor = 7usize;

    let cols = if include_schema {
        decode_col_descs(payload, &mut cursor, col_count)?
    } else if col_count == 0 {
        Vec::new()
    } else {
        let hint = schema_hint.ok_or_else(|| {
            ZenonError::InvalidArg("schema_hint required for schemaless chunk".into())
        })?;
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
        .ok_or_else(|| ZenonError::Corruption("row chunk size overflow".into()))?;
    if payload.len() - cursor < min_bytes {
        return Err(ZenonError::Corruption("truncated row chunk data".into()));
    }
    if col_count == 0 && row_count > 0 {
        return Err(ZenonError::Corruption(
            "non-zero rows with zero columns".into(),
        ));
    }

    let mut rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        if cursor + bitmap_len > payload.len() {
            return Err(ZenonError::Corruption("truncated row null bitmap".into()));
        }
        let bitmap = &payload[cursor..cursor + bitmap_len];
        cursor += bitmap_len;
        let mut row = Vec::with_capacity(col_count);
        for (c, col) in cols.iter().enumerate() {
            if (bitmap[c >> 3] & (1u8 << (c & 7))) != 0 {
                row.push(WireValue::Null);
            } else {
                row.push(decode_typed_value(col.col_type, payload, &mut cursor)?);
            }
        }
        rows.push(row);
    }

    if cursor != payload.len() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in row chunk: {} unread",
            payload.len() - cursor
        )));
    }
    Ok((cols, rows))
}

pub fn encode_params(params: &[WireValue], out: &mut Vec<u8>) -> Result<()> {
    let count = u16::try_from(params.len())
        .map_err(|_| ZenonError::InvalidArg("param count exceeds u16::MAX".into()))?;
    out.extend_from_slice(&count.to_le_bytes());
    for param in params {
        match param {
            WireValue::Null => out.push(WireColType::Null as u8),
            WireValue::Bool(v) => {
                out.push(WireColType::Bool as u8);
                out.push(u8::from(*v));
            }
            WireValue::Int64(v) => {
                out.push(WireColType::Int64 as u8);
                out.extend_from_slice(&v.to_le_bytes());
            }
            WireValue::Float64(v) => {
                out.push(WireColType::Float64 as u8);
                out.extend_from_slice(&v.to_bits().to_le_bytes());
            }
            WireValue::Text(s) => {
                let len = u32::try_from(s.len())
                    .map_err(|_| ZenonError::InvalidArg("text param exceeds u32::MAX".into()))?;
                out.push(WireColType::Text as u8);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            WireValue::Bytes(b) => {
                let len = u32::try_from(b.len())
                    .map_err(|_| ZenonError::InvalidArg("bytes param exceeds u32::MAX".into()))?;
                out.push(WireColType::Bytes as u8);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(b);
            }
            WireValue::Timestamp(v) => {
                out.push(WireColType::Timestamp as u8);
                out.extend_from_slice(&v.to_le_bytes());
            }
            WireValue::Uuid(u) => {
                out.push(WireColType::Uuid as u8);
                out.extend_from_slice(u);
            }
            WireValue::Ulid(u) => {
                out.push(WireColType::Ulid as u8);
                out.extend_from_slice(u);
            }
        }
    }
    Ok(())
}

pub fn decode_params(buf: &[u8]) -> Result<Vec<WireValue>> {
    if buf.len() < 2 {
        return Err(ZenonError::Corruption("truncated params count".into()));
    }
    let count = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let mut cursor = 2usize;
    if buf.len() - cursor < count {
        return Err(ZenonError::Corruption("truncated params payload".into()));
    }
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor >= buf.len() {
            return Err(ZenonError::Corruption("truncated param type tag".into()));
        }
        let col_type = WireColType::from_u8(buf[cursor]).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid param WireColType tag: {}", buf[cursor]))
        })?;
        cursor += 1;
        params.push(decode_typed_value(col_type, buf, &mut cursor)?);
    }
    if cursor != buf.len() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in params payload: {} unread",
            buf.len() - cursor
        )));
    }
    Ok(params)
}
