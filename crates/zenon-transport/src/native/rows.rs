use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireColType {
    Null = 0,
    Bool = 1,
    Int64 = 2,
    Float64 = 3,
    Text = 4,
    Bytes = 5,
    Timestamp = 6,
    Uuid = 7,
    Ulid = 8,
}

impl WireColType {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Null),
            1 => Some(Self::Bool),
            2 => Some(Self::Int64),
            3 => Some(Self::Float64),
            4 => Some(Self::Text),
            5 => Some(Self::Bytes),
            6 => Some(Self::Timestamp),
            7 => Some(Self::Uuid),
            8 => Some(Self::Ulid),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireColDesc {
    pub name: String,
    pub col_type: WireColType,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WireValue {
    Null,
    Bool(bool),
    Int64(i64),
    Float64(f64),
    Text(String),
    Bytes(Vec<u8>),
    Timestamp(i64),
    Uuid([u8; 16]),
    Ulid([u8; 16]),
}

pub(crate) fn encode_col_descs(cols: &[WireColDesc], out: &mut Vec<u8>) -> Result<()> {
    for col in cols {
        let name_len = u16::try_from(col.name.len())
            .map_err(|_| ZenonError::InvalidArg("column name exceeds u16::MAX".into()))?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(col.name.as_bytes());
        out.push(col.col_type as u8);
    }
    Ok(())
}

pub(crate) fn decode_col_descs(
    buf: &[u8],
    cursor: &mut usize,
    count: usize,
) -> Result<Vec<WireColDesc>> {
    if buf.len().saturating_sub(*cursor) < count.saturating_mul(3) {
        return Err(ZenonError::Corruption(
            "truncated column descriptors".into(),
        ));
    }
    let mut cols = Vec::with_capacity(count);
    for _ in 0..count {
        if *cursor + 2 > buf.len() {
            return Err(ZenonError::Corruption(
                "truncated column name length".into(),
            ));
        }
        let name_len = u16::from_le_bytes([buf[*cursor], buf[*cursor + 1]]) as usize;
        *cursor += 2;
        if *cursor + name_len + 1 > buf.len() {
            return Err(ZenonError::Corruption("truncated column descriptor".into()));
        }
        let name = std::str::from_utf8(&buf[*cursor..*cursor + name_len])
            .map_err(|_| ZenonError::Corruption("invalid UTF-8 column name".into()))?
            .to_owned();
        *cursor += name_len;
        let col_type = WireColType::from_u8(buf[*cursor]).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid WireColType tag: {}", buf[*cursor]))
        })?;
        *cursor += 1;
        cols.push(WireColDesc { name, col_type });
    }
    Ok(cols)
}

fn encode_typed_value(col_type: WireColType, val: &WireValue, out: &mut Vec<u8>) -> Result<()> {
    match (col_type, val) {
        (WireColType::Bool, WireValue::Bool(v)) => out.push(u8::from(*v)),
        (WireColType::Int64, WireValue::Int64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (WireColType::Float64, WireValue::Float64(v)) => {
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        (WireColType::Timestamp, WireValue::Timestamp(v)) => {
            out.extend_from_slice(&v.to_le_bytes());
        }
        (WireColType::Uuid, WireValue::Uuid(u)) | (WireColType::Ulid, WireValue::Ulid(u)) => {
            out.extend_from_slice(u);
        }
        (WireColType::Text, WireValue::Text(s)) => {
            let len = u32::try_from(s.len())
                .map_err(|_| ZenonError::InvalidArg("text value exceeds u32::MAX".into()))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        (WireColType::Bytes, WireValue::Bytes(b)) => {
            let len = u32::try_from(b.len())
                .map_err(|_| ZenonError::InvalidArg("bytes value exceeds u32::MAX".into()))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(b);
        }
        _ => {
            return Err(ZenonError::InvalidArg(format!(
                "wire value mismatch for column type {col_type:?}"
            )));
        }
    }
    Ok(())
}

fn decode_typed_value(col_type: WireColType, buf: &[u8], cursor: &mut usize) -> Result<WireValue> {
    match col_type {
        WireColType::Null => Ok(WireValue::Null),
        WireColType::Bool => {
            if *cursor >= buf.len() {
                return Err(ZenonError::Corruption("truncated bool value".into()));
            }
            let b = buf[*cursor];
            *cursor += 1;
            match b {
                0 => Ok(WireValue::Bool(false)),
                1 => Ok(WireValue::Bool(true)),
                _ => Err(ZenonError::Corruption(format!("invalid bool byte: {b}"))),
            }
        }
        WireColType::Int64 => {
            if *cursor + 8 > buf.len() {
                return Err(ZenonError::Corruption("truncated i64 value".into()));
            }
            let v = i64::from_le_bytes(buf[*cursor..*cursor + 8].try_into().unwrap());
            *cursor += 8;
            Ok(WireValue::Int64(v))
        }
        WireColType::Float64 => {
            if *cursor + 8 > buf.len() {
                return Err(ZenonError::Corruption("truncated f64 value".into()));
            }
            let bits = u64::from_le_bytes(buf[*cursor..*cursor + 8].try_into().unwrap());
            *cursor += 8;
            Ok(WireValue::Float64(f64::from_bits(bits)))
        }
        WireColType::Timestamp => {
            if *cursor + 8 > buf.len() {
                return Err(ZenonError::Corruption("truncated timestamp value".into()));
            }
            let v = i64::from_le_bytes(buf[*cursor..*cursor + 8].try_into().unwrap());
            *cursor += 8;
            Ok(WireValue::Timestamp(v))
        }
        WireColType::Uuid => {
            if *cursor + 16 > buf.len() {
                return Err(ZenonError::Corruption("truncated uuid value".into()));
            }
            let u: [u8; 16] = buf[*cursor..*cursor + 16].try_into().unwrap();
            *cursor += 16;
            Ok(WireValue::Uuid(u))
        }
        WireColType::Ulid => {
            if *cursor + 16 > buf.len() {
                return Err(ZenonError::Corruption("truncated ulid value".into()));
            }
            let u: [u8; 16] = buf[*cursor..*cursor + 16].try_into().unwrap();
            *cursor += 16;
            Ok(WireValue::Ulid(u))
        }
        WireColType::Text => {
            if *cursor + 4 > buf.len() {
                return Err(ZenonError::Corruption("truncated text length".into()));
            }
            let len = u32::from_le_bytes(buf[*cursor..*cursor + 4].try_into().unwrap()) as usize;
            *cursor += 4;
            if *cursor + len > buf.len() {
                return Err(ZenonError::Corruption("truncated text value".into()));
            }
            let s = std::str::from_utf8(&buf[*cursor..*cursor + len])
                .map_err(|_| ZenonError::Corruption("invalid UTF-8 text value".into()))?
                .to_owned();
            *cursor += len;
            Ok(WireValue::Text(s))
        }
        WireColType::Bytes => {
            if *cursor + 4 > buf.len() {
                return Err(ZenonError::Corruption("truncated bytes length".into()));
            }
            let len = u32::from_le_bytes(buf[*cursor..*cursor + 4].try_into().unwrap()) as usize;
            *cursor += 4;
            if *cursor + len > buf.len() {
                return Err(ZenonError::Corruption("truncated bytes value".into()));
            }
            let b = buf[*cursor..*cursor + len].to_vec();
            *cursor += len;
            Ok(WireValue::Bytes(b))
        }
    }
}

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

pub fn encode_columnar_chunk(
    cols: &[WireColDesc],
    rows: &[Vec<WireValue>],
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
        encode_col_descs(cols, out)?;
    }

    let bitmap_len = rows.len().div_ceil(8);
    for (c, col) in cols.iter().enumerate() {
        let bm_start = out.len();
        out.resize(bm_start + bitmap_len, 0);
        for (r, row) in rows.iter().enumerate() {
            if matches!(row[c], WireValue::Null) {
                out[bm_start + (r >> 3)] |= 1u8 << (r & 7);
            }
        }

        match col.col_type {
            WireColType::Null => {
                for row in rows {
                    if !matches!(row[c], WireValue::Null) {
                        return Err(ZenonError::InvalidArg(
                            "non-null value in WireColType::Null column".into(),
                        ));
                    }
                }
            }
            WireColType::Bool => {
                out.reserve(rows.len());
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.push(0),
                        WireValue::Bool(v) => out.push(u8::from(v)),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Bool column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Int64 => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&0i64.to_le_bytes()),
                        WireValue::Int64(v) => out.extend_from_slice(&v.to_le_bytes()),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Int64 column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Float64 => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&0u64.to_le_bytes()),
                        WireValue::Float64(v) => out.extend_from_slice(&v.to_bits().to_le_bytes()),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Float64 column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Timestamp => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&0i64.to_le_bytes()),
                        WireValue::Timestamp(v) => out.extend_from_slice(&v.to_le_bytes()),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Timestamp column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Uuid => {
                out.reserve(rows.len() * 16);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&[0u8; 16]),
                        WireValue::Uuid(u) => out.extend_from_slice(&u),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Uuid column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Ulid => {
                out.reserve(rows.len() * 16);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&[0u8; 16]),
                        WireValue::Ulid(u) => out.extend_from_slice(&u),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Ulid column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Text => {
                for row in rows {
                    match &row[c] {
                        WireValue::Null => {}
                        WireValue::Text(s) => {
                            let len = u32::try_from(s.len()).map_err(|_| {
                                ZenonError::InvalidArg("text value exceeds u32::MAX".into())
                            })?;
                            out.extend_from_slice(&len.to_le_bytes());
                            out.extend_from_slice(s.as_bytes());
                        }
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Text column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Bytes => {
                for row in rows {
                    match &row[c] {
                        WireValue::Null => {}
                        WireValue::Bytes(b) => {
                            let len = u32::try_from(b.len()).map_err(|_| {
                                ZenonError::InvalidArg("bytes value exceeds u32::MAX".into())
                            })?;
                            out.extend_from_slice(&len.to_le_bytes());
                            out.extend_from_slice(b);
                        }
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Bytes column".into(),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn decode_columnar_chunk(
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

    let bitmap_len = row_count.div_ceil(8);
    let min_bytes = col_count
        .checked_mul(bitmap_len)
        .ok_or_else(|| ZenonError::Corruption("columnar chunk size overflow".into()))?;
    if payload.len() - cursor < min_bytes {
        return Err(ZenonError::Corruption(
            "truncated columnar chunk data".into(),
        ));
    }
    if col_count == 0 && row_count > 0 {
        return Err(ZenonError::Corruption(
            "non-zero rows with zero columns".into(),
        ));
    }

    let mut rows: Vec<Vec<WireValue>> = (0..row_count)
        .map(|_| Vec::with_capacity(col_count))
        .collect();

    for col in &cols {
        if cursor + bitmap_len > payload.len() {
            return Err(ZenonError::Corruption(
                "truncated columnar null bitmap".into(),
            ));
        }
        let bitmap = &payload[cursor..cursor + bitmap_len];
        cursor += bitmap_len;

        match col.col_type {
            WireColType::Null => {
                for row in &mut rows {
                    row.push(WireValue::Null);
                }
            }
            WireColType::Bool => {
                if cursor + row_count > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar bool values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + row_count];
                cursor += row_count;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        match data[r] {
                            0 => row.push(WireValue::Bool(false)),
                            1 => row.push(WireValue::Bool(true)),
                            b => {
                                return Err(ZenonError::Corruption(format!(
                                    "invalid columnar bool byte: {b}"
                                )));
                            }
                        }
                    }
                }
            }
            WireColType::Int64 => {
                let byte_len = row_count
                    .checked_mul(8)
                    .ok_or_else(|| ZenonError::Corruption("columnar i64 length overflow".into()))?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar i64 values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 8;
                        let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                        row.push(WireValue::Int64(v));
                    }
                }
            }
            WireColType::Float64 => {
                let byte_len = row_count
                    .checked_mul(8)
                    .ok_or_else(|| ZenonError::Corruption("columnar f64 length overflow".into()))?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar f64 values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 8;
                        let bits = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                        row.push(WireValue::Float64(f64::from_bits(bits)));
                    }
                }
            }
            WireColType::Timestamp => {
                let byte_len = row_count
                    .checked_mul(8)
                    .ok_or_else(|| ZenonError::Corruption("columnar ts length overflow".into()))?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar timestamp values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 8;
                        let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                        row.push(WireValue::Timestamp(v));
                    }
                }
            }
            WireColType::Uuid => {
                let byte_len = row_count.checked_mul(16).ok_or_else(|| {
                    ZenonError::Corruption("columnar uuid length overflow".into())
                })?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar uuid values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 16;
                        let u: [u8; 16] = data[off..off + 16].try_into().unwrap();
                        row.push(WireValue::Uuid(u));
                    }
                }
            }
            WireColType::Ulid => {
                let byte_len = row_count.checked_mul(16).ok_or_else(|| {
                    ZenonError::Corruption("columnar ulid length overflow".into())
                })?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar ulid values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 16;
                        let u: [u8; 16] = data[off..off + 16].try_into().unwrap();
                        row.push(WireValue::Ulid(u));
                    }
                }
            }
            WireColType::Text => {
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        row.push(decode_typed_value(WireColType::Text, payload, &mut cursor)?);
                    }
                }
            }
            WireColType::Bytes => {
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        row.push(decode_typed_value(
                            WireColType::Bytes,
                            payload,
                            &mut cursor,
                        )?);
                    }
                }
            }
        }
    }

    if cursor != payload.len() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in columnar chunk: {} unread",
            payload.len() - cursor
        )));
    }
    Ok((cols, rows))
}

pub fn encode_columnar_i64_slice(
    col_name: &str,
    values: &[i64],
    null_bitmap: Option<&[u8]>,
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let row_count = u32::try_from(values.len())
        .map_err(|_| ZenonError::InvalidArg("row count exceeds u32::MAX".into()))?;
    let bitmap_len = values.len().div_ceil(8);
    if let Some(bm) = null_bitmap
        && bm.len() != bitmap_len
    {
        return Err(ZenonError::InvalidArg(format!(
            "null bitmap length {} does not match expected {bitmap_len}",
            bm.len()
        )));
    }

    let extra =
        7 + if include_schema {
            2 + col_name.len() + 1
        } else {
            0
        } + bitmap_len
            + values.len() * 8;
    out.reserve(extra);

    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&row_count.to_le_bytes());
    out.push(u8::from(include_schema));
    if include_schema {
        let name_len = u16::try_from(col_name.len())
            .map_err(|_| ZenonError::InvalidArg("column name exceeds u16::MAX".into()))?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(col_name.as_bytes());
        out.push(WireColType::Int64 as u8);
    }

    match null_bitmap {
        Some(bm) => out.extend_from_slice(bm),
        None => out.resize(out.len() + bitmap_len, 0),
    }

    #[cfg(target_endian = "little")]
    {
        // SAFETY: `values` is a valid aligned slice of `i64` (no padding bytes, initialized) and little-endian byte representation matches wire order directly.
        let raw_bytes = unsafe {
            std::slice::from_raw_parts(values.as_ptr().cast::<u8>(), std::mem::size_of_val(values))
        };
        out.extend_from_slice(raw_bytes);
    }
    #[cfg(not(target_endian = "little"))]
    {
        for &v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    Ok(())
}

#[inline(always)]
fn parse_chunk_meta(payload: &[u8]) -> Option<(u16, u32, bool)> {
    let head = payload.get(0..7)?;
    let col_count = u16::from_le_bytes([head[0], head[1]]);
    let row_count = u32::from_le_bytes([head[2], head[3], head[4], head[5]]);
    let inc = head[6];
    if inc > 1 {
        return None;
    }
    Some((col_count, row_count, inc == 1))
}

#[inline(never)]
pub fn decode_znw1_chunk_meta_asm(payload: &[u8]) -> Option<(u16, u32, bool)> {
    parse_chunk_meta(payload)
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn sum_i64_le_avx2(data: &[u8]) -> i64 {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_setzero_si256, _mm256_storeu_si256,
    };

    let ptr = data.as_ptr();
    let len = data.len();
    let mut off = 0usize;
    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    while off + 64 <= len {
        // SAFETY: off + 64 <= len guarantees 64 readable bytes from ptr.
        unsafe {
            let v0 = _mm256_loadu_si256(ptr.add(off).cast::<__m256i>());
            let v1 = _mm256_loadu_si256(ptr.add(off + 32).cast::<__m256i>());
            acc0 = _mm256_add_epi64(acc0, v0);
            acc1 = _mm256_add_epi64(acc1, v1);
        }
        off += 64;
    }
    acc0 = _mm256_add_epi64(acc0, acc1);
    let mut lanes = [0i64; 4];
    // SAFETY: lanes has 32 writable bytes for _mm256_storeu_si256.
    unsafe {
        _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc0);
    }
    let mut total = lanes[0]
        .wrapping_add(lanes[1])
        .wrapping_add(lanes[2])
        .wrapping_add(lanes[3]);
    while off + 8 <= len {
        // SAFETY: off + 8 <= len guarantees 8 readable bytes from ptr.
        let v = unsafe { std::ptr::read_unaligned(ptr.add(off).cast::<i64>()) };
        total = total.wrapping_add(i64::from_le(v));
        off += 8;
    }
    total
}

#[inline(never)]
pub fn decode_znw1_i64_col_sum_asm(chunk: &[u8]) -> Option<i64> {
    let (col_count, row_count, include_schema) = parse_chunk_meta(chunk)?;
    if col_count == 0 {
        return None;
    }
    let mut cursor = 7usize;
    if include_schema {
        for idx in 0..col_count {
            let len_bytes = chunk.get(cursor..cursor + 2)?;
            let name_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
            cursor = cursor.checked_add(2)?.checked_add(name_len)?;
            let ty = *chunk.get(cursor)?;
            cursor = cursor.checked_add(1)?;
            if idx == 0 && ty != WireColType::Int64 as u8 {
                return None;
            }
        }
    }

    let rows = row_count as usize;
    let bitmap_len = rows.div_ceil(8);
    let data_bytes = rows.checked_mul(8)?;
    let data_start = cursor.checked_add(bitmap_len)?;
    let data_end = data_start.checked_add(data_bytes)?;
    let bitmap = chunk.get(cursor..data_start)?;
    let data = chunk.get(data_start..data_end)?;

    if bitmap.iter().all(|&b| b == 0) {
        #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
        {
            // SAFETY: AVX2 is enabled at compile time.
            return Some(unsafe { sum_i64_le_avx2(data) });
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
        {
            let (lanes, _) = data.as_chunks::<8>();
            let mut acc = 0i64;
            for &lane in lanes {
                acc = acc.wrapping_add(i64::from_le_bytes(lane));
            }
            return Some(acc);
        }
    }

    let (lanes, _) = data.as_chunks::<8>();
    let mut acc = 0i64;
    for (r, &lane) in lanes.iter().enumerate() {
        let mask_byte = bitmap.get(r >> 3).copied().unwrap_or(0);
        if (mask_byte & (1u8 << (r & 7))) == 0 {
            acc = acc.wrapping_add(i64::from_le_bytes(lane));
        }
    }
    Some(acc)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_ulid_row_columnar_and_params() {
        let u1 = zenon_core::Uuid7Gen::next_at(1_740_000_001_000);
        let u2 = zenon_core::Uuid4Gen::next_id();
        let l1 = zenon_core::UlidGen::next_at(1_740_000_001_000);
        let cols = vec![
            WireColDesc {
                name: "uid".into(),
                col_type: WireColType::Uuid,
            },
            WireColDesc {
                name: "ulid".into(),
                col_type: WireColType::Ulid,
            },
        ];
        let rows = vec![
            vec![WireValue::Uuid(u1), WireValue::Ulid(l1)],
            vec![WireValue::Uuid(u2), WireValue::Null],
        ];

        let mut row_buf = Vec::new();
        encode_row_chunk(&cols, &rows, true, &mut row_buf).unwrap();
        let (d_cols, d_rows) = decode_row_chunk(&row_buf, None).unwrap();
        assert_eq!(d_cols, cols);
        assert_eq!(d_rows, rows);

        let mut col_buf = Vec::new();
        encode_columnar_chunk(&cols, &rows, true, &mut col_buf).unwrap();
        let (c_cols, c_rows) = decode_columnar_chunk(&col_buf, None).unwrap();
        assert_eq!(c_cols, cols);
        assert_eq!(c_rows, rows);

        let params = vec![WireValue::Uuid(u1), WireValue::Ulid(l1), WireValue::Null];
        let mut p_buf = Vec::new();
        encode_params(&params, &mut p_buf).unwrap();
        assert_eq!(decode_params(&p_buf).unwrap(), params);
    }
}
