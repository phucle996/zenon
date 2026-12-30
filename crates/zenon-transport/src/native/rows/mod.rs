mod columnar;
mod row_bin;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use zenon_core::{ColType, Result, Value, ZenonError};

pub use columnar::{
    decode_columnar_chunk, decode_znw1_i64_col_sum_asm, encode_columnar_chunk,
    encode_columnar_chunk_values, encode_columnar_i64_slice,
};
pub use row_bin::{
    decode_exec_prepared_header, decode_exec_prepared_params_into, decode_params, decode_row_chunk,
    encode_params, encode_row_chunk, encode_row_chunk_values,
};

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
    Decimal64 = 9,
    Decimal128 = 10,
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
            9 => Some(Self::Decimal64),
            10 => Some(Self::Decimal128),
            _ => None,
        }
    }

    #[inline(always)]
    pub const fn from_col_type(ty: ColType) -> Self {
        col_type_to_wire(ty)
    }

    #[inline(always)]
    pub const fn fixed_wire_size(self) -> usize {
        match self {
            Self::Null | Self::Text | Self::Bytes => 0,
            Self::Bool => 1,
            Self::Int64 | Self::Float64 | Self::Timestamp => 8,
            Self::Uuid | Self::Ulid => 16,
            Self::Decimal64 => 9,
            Self::Decimal128 => 17,
        }
    }
}

#[inline(always)]
pub const fn col_type_to_wire(ty: ColType) -> WireColType {
    match ty {
        ColType::Bool => WireColType::Bool,
        ColType::Int32 | ColType::Int64 => WireColType::Int64,
        ColType::Float64 => WireColType::Float64,
        ColType::Text => WireColType::Text,
        ColType::Bytes | ColType::Jsonb => WireColType::Bytes,
        ColType::Timestamp => WireColType::Timestamp,
        ColType::Uuid => WireColType::Uuid,
        ColType::Ulid => WireColType::Ulid,
        ColType::Decimal64(_) => WireColType::Decimal64,
        ColType::Decimal128(_) => WireColType::Decimal128,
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
    Decimal64 { val: i64, scale: u8 },
    Decimal128 { raw: [u8; 16], scale: u8 },
}

impl WireValue {
    #[inline(always)]
    pub const fn wire_type(&self) -> WireColType {
        match self {
            Self::Null => WireColType::Null,
            Self::Bool(_) => WireColType::Bool,
            Self::Int64(_) => WireColType::Int64,
            Self::Float64(_) => WireColType::Float64,
            Self::Text(_) => WireColType::Text,
            Self::Bytes(_) => WireColType::Bytes,
            Self::Timestamp(_) => WireColType::Timestamp,
            Self::Uuid(_) => WireColType::Uuid,
            Self::Ulid(_) => WireColType::Ulid,
            Self::Decimal64 { .. } => WireColType::Decimal64,
            Self::Decimal128 { .. } => WireColType::Decimal128,
        }
    }
}

#[inline]
fn format_i64_stack(v: i64, buf: &mut [u8; 24]) -> &[u8] {
    let neg = v < 0;
    let mut mag = v.unsigned_abs();
    let mut i = 24usize;
    if mag == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while mag > 0 {
            i -= 1;
            buf[i] = b'0' + (mag % 10) as u8;
            mag /= 10;
        }
        if neg {
            i -= 1;
            buf[i] = b'-';
        }
    }
    &buf[i..24]
}

#[inline(always)]
pub(super) fn write_len_prefixed(bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| ZenonError::InvalidArg("variable wire value exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[inline]
pub(super) fn write_col_desc(name: &str, col_type: WireColType, out: &mut Vec<u8>) -> Result<()> {
    let name_len = u16::try_from(name.len())
        .map_err(|_| ZenonError::InvalidArg("column name exceeds u16::MAX".into()))?;
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(col_type as u8);
    Ok(())
}

pub(crate) fn encode_col_descs(cols: &[WireColDesc], out: &mut Vec<u8>) -> Result<()> {
    for col in cols {
        write_col_desc(&col.name, col.col_type, out)?;
    }
    Ok(())
}

pub fn encode_col_descs_from_types<'a, I>(cols: I, out: &mut Vec<u8>) -> Result<()>
where
    I: IntoIterator<Item = (&'a str, ColType)>,
{
    for (name, col_type) in cols {
        write_col_desc(name, col_type_to_wire(col_type), out)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(super) fn err_corruption(msg: &'static str) -> ZenonError {
    ZenonError::Corruption(msg.into())
}

#[cold]
#[inline(never)]
pub(super) fn err_invalid_arg(msg: &'static str) -> ZenonError {
    ZenonError::InvalidArg(msg.into())
}

#[inline(always)]
pub(super) fn take_chunk<'a, const N: usize>(
    rest: &mut &'a [u8],
    err_msg: &'static str,
) -> Result<&'a [u8; N]> {
    let Some((chunk, tail)) = rest.split_first_chunk::<N>() else {
        return Err(err_corruption(err_msg));
    };
    *rest = tail;
    Ok(chunk)
}

#[inline(always)]
pub(super) fn take_slice<'a>(
    rest: &mut &'a [u8],
    len: usize,
    err_msg: &'static str,
) -> Result<&'a [u8]> {
    let Some((head, tail)) = rest.split_at_checked(len) else {
        return Err(err_corruption(err_msg));
    };
    *rest = tail;
    Ok(head)
}

#[inline(always)]
pub(super) fn take_u8(rest: &mut &[u8], err_msg: &'static str) -> Result<u8> {
    let Some((&b, tail)) = rest.split_first() else {
        return Err(err_corruption(err_msg));
    };
    *rest = tail;
    Ok(b)
}

pub(super) fn decode_col_descs_slice(
    rest: &mut &[u8],
    count: usize,
) -> Result<Vec<WireColDesc>> {
    if rest.len() < count.saturating_mul(3) {
        return Err(err_corruption("truncated column descriptors"));
    }
    let mut cols = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = u16::from_le_bytes(*take_chunk::<2>(rest, "truncated column name length")?)
            as usize;
        let name_bytes = take_slice(rest, name_len, "truncated column descriptor")?;
        let raw_ty = take_u8(rest, "truncated column descriptor")?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| err_corruption("invalid UTF-8 column name"))?
            .to_owned();
        let col_type = WireColType::from_u8(raw_ty).ok_or_else(|| {
            ZenonError::Corruption(format!("invalid WireColType tag: {raw_ty}"))
        })?;
        cols.push(WireColDesc { name, col_type });
    }
    Ok(cols)
}

pub(crate) fn decode_col_descs(
    buf: &[u8],
    cursor: &mut usize,
    count: usize,
) -> Result<Vec<WireColDesc>> {
    let Some(mut rest) = buf.get(*cursor..) else {
        return Err(err_corruption("truncated column descriptors"));
    };
    let start_len = rest.len();
    let cols = decode_col_descs_slice(&mut rest, count)?;
    *cursor += start_len - rest.len();
    Ok(cols)
}

#[inline]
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
        (WireColType::Decimal64, WireValue::Decimal64 { val, scale }) => {
            out.extend_from_slice(&val.to_le_bytes());
            out.push(*scale);
        }
        (WireColType::Decimal128, WireValue::Decimal128 { raw, scale }) => {
            out.extend_from_slice(raw);
            out.push(*scale);
        }
        (WireColType::Text, WireValue::Text(s)) => write_len_prefixed(s.as_bytes(), out)?,
        (WireColType::Bytes, WireValue::Bytes(b)) => write_len_prefixed(b, out)?,
        _ => {
            return Err(ZenonError::InvalidArg(format!(
                "wire value mismatch for column type {col_type:?}"
            )));
        }
    }
    Ok(())
}

#[inline]
pub(super) fn encode_core_value(wire_ty: WireColType, val: &Value, out: &mut Vec<u8>) -> Result<()> {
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
        (WireColType::Decimal64, Value::Decimal64 { val, scale }) => {
            out.extend_from_slice(&val.to_le_bytes());
            out.push(*scale);
        }
        (WireColType::Decimal128, Value::Decimal128 { raw, scale }) => {
            out.extend_from_slice(raw);
            out.push(*scale);
        }
        (WireColType::Decimal128, Value::Decimal64 { val, scale }) => {
            out.extend_from_slice(&(*val as i128).to_le_bytes());
            out.push(*scale);
        }
        (WireColType::Text, Value::Decimal64 { .. } | Value::Decimal128 { .. }) => {
            let s = val.to_pg_text().unwrap_or_default();
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Text, Value::Text(s)) => write_len_prefixed(s.as_bytes(), out)?,
        (WireColType::Text, Value::Bytes(b) | Value::Jsonb(b)) => {
            let s = String::from_utf8_lossy(b);
            write_len_prefixed(s.as_bytes(), out)?;
        }
        (WireColType::Text, Value::Int32(v)) => {
            let mut tmp = [0u8; 24];
            write_len_prefixed(format_i64_stack(i64::from(*v), &mut tmp), out)?;
        }
        (WireColType::Text, Value::Int64(v) | Value::Timestamp(v)) => {
            let mut tmp = [0u8; 24];
            write_len_prefixed(format_i64_stack(*v, &mut tmp), out)?;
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

#[inline]
pub fn core_value_var_encoded_bytes(wire_ty: WireColType, val: &Value) -> usize {
    match (wire_ty, val) {
        (WireColType::Text, Value::Text(s)) => 4 + s.len(),
        (WireColType::Text, Value::Bytes(b) | Value::Jsonb(b)) => {
            4 + String::from_utf8_lossy(b).len()
        }
        (WireColType::Text, Value::Uuid(_)) => 4 + 36,
        (WireColType::Text, Value::Ulid(_)) => 4 + 26,
        (WireColType::Text, Value::Int32(_) | Value::Int64(_) | Value::Timestamp(_)) => 4 + 20,
        (WireColType::Text, Value::Float64(_)) => 4 + 24,
        (WireColType::Text, Value::Decimal64 { .. }) => 4 + 22,
        (WireColType::Text, Value::Decimal128 { .. }) => 4 + 44,
        (WireColType::Bytes, Value::Bytes(b) | Value::Jsonb(b)) => 4 + b.len(),
        (WireColType::Bytes, Value::Text(s)) => 4 + s.len(),
        (WireColType::Bytes, Value::Uuid(_) | Value::Ulid(_)) => 4 + 16,
        _ => 8,
    }
}

pub(super) fn decode_typed_value(col_type: WireColType, rest: &mut &[u8]) -> Result<WireValue> {
    match col_type {
        WireColType::Null => Ok(WireValue::Null),
        WireColType::Bool => match take_u8(rest, "truncated bool value")? {
            0 => Ok(WireValue::Bool(false)),
            1 => Ok(WireValue::Bool(true)),
            b => Err(ZenonError::Corruption(format!("invalid bool byte: {b}"))),
        },
        WireColType::Int64 => {
            let bytes = *take_chunk::<8>(rest, "truncated i64 value")?;
            Ok(WireValue::Int64(i64::from_le_bytes(bytes)))
        }
        WireColType::Float64 => {
            let bytes = *take_chunk::<8>(rest, "truncated f64 value")?;
            Ok(WireValue::Float64(f64::from_bits(u64::from_le_bytes(
                bytes,
            ))))
        }
        WireColType::Timestamp => {
            let bytes = *take_chunk::<8>(rest, "truncated timestamp value")?;
            Ok(WireValue::Timestamp(i64::from_le_bytes(bytes)))
        }
        WireColType::Uuid => Ok(WireValue::Uuid(*take_chunk::<16>(
            rest,
            "truncated uuid value",
        )?)),
        WireColType::Ulid => Ok(WireValue::Ulid(*take_chunk::<16>(
            rest,
            "truncated ulid value",
        )?)),
        WireColType::Decimal64 => {
            let bytes = *take_chunk::<9>(rest, "truncated decimal64 value")?;
            let val = i64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            Ok(WireValue::Decimal64 {
                val,
                scale: bytes[8],
            })
        }
        WireColType::Decimal128 => {
            let bytes = *take_chunk::<17>(rest, "truncated decimal128 value")?;
            let raw = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ];
            Ok(WireValue::Decimal128 {
                raw,
                scale: bytes[16],
            })
        }
        WireColType::Text => {
            let len = u32::from_le_bytes(*take_chunk::<4>(rest, "truncated text length")?) as usize;
            let bytes = take_slice(rest, len, "truncated text value")?;
            let s = std::str::from_utf8(bytes)
                .map_err(|_| err_corruption("invalid UTF-8 text value"))?
                .to_owned();
            Ok(WireValue::Text(s))
        }
        WireColType::Bytes => {
            let len =
                u32::from_le_bytes(*take_chunk::<4>(rest, "truncated bytes length")?) as usize;
            let bytes = take_slice(rest, len, "truncated bytes value")?;
            Ok(WireValue::Bytes(bytes.to_vec()))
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

#[inline]
pub fn decode_znw1_chunk_meta_asm(payload: &[u8]) -> Option<(u16, u32, bool)> {
    parse_chunk_meta(payload)
}
