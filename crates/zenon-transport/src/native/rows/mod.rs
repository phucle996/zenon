mod columnar;
mod row_bin;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError};

pub use columnar::{
    decode_columnar_chunk, decode_znw1_i64_col_sum_asm, encode_columnar_chunk,
    encode_columnar_i64_slice,
};
pub use row_bin::{decode_params, decode_row_chunk, encode_params, encode_row_chunk};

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

pub(super) fn encode_typed_value(
    col_type: WireColType,
    val: &WireValue,
    out: &mut Vec<u8>,
) -> Result<()> {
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

pub(super) fn decode_typed_value(
    col_type: WireColType,
    buf: &[u8],
    cursor: &mut usize,
) -> Result<WireValue> {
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

#[inline(always)]
pub(super) fn parse_chunk_meta(payload: &[u8]) -> Option<(u16, u32, bool)> {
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
