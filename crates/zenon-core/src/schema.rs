use serde::{Deserialize, Serialize};

use crate::error::{Result, ZenonError};
use crate::ids::{BucketId, DbId, IndexId, TableId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ColType {
    Bool = 1,
    Int32 = 2,
    Int64 = 3,
    Float64 = 4,
    Text = 5,
    Bytes = 6,
    Timestamp = 7,
    Uuid = 8,
    Jsonb = 9,
}

impl ColType {
    #[inline(always)]
    pub const fn fixed_width(self) -> Option<u16> {
        match self {
            Self::Bool => Some(1),
            Self::Int32 => Some(4),
            Self::Int64 | Self::Float64 | Self::Timestamp => Some(8),
            Self::Uuid => Some(16),
            Self::Text | Self::Bytes | Self::Jsonb => None,
        }
    }

    #[inline(always)]
    pub const fn pg_oid(self) -> u32 {
        match self {
            Self::Bool => 16,
            Self::Int32 => 23,
            Self::Int64 => 20,
            Self::Float64 => 701,
            Self::Text => 25,
            Self::Bytes => 17,
            Self::Timestamp => 1184,
            Self::Uuid => 2950,
            Self::Jsonb => 3802,
        }
    }

    #[inline(always)]
    pub const fn pg_type_len(self) -> i16 {
        match self {
            Self::Bool => 1,
            Self::Int32 => 4,
            Self::Int64 | Self::Float64 | Self::Timestamp => 8,
            Self::Uuid => 16,
            Self::Text | Self::Bytes | Self::Jsonb => -1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColDef {
    pub name: String,
    pub col_type: ColType,
    pub nullable: bool,
    pub fixed_offset: u16,
    pub var_slot: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TupleLayout {
    pub col_count: u16,
    pub null_bitmap_bytes: u16,
    pub fixed_region_bytes: u16,
    pub var_count: u16,
    pub pk_cols: Vec<u16>,
    pub partition_cols: Vec<u16>,
}

impl TupleLayout {
    pub fn compile(cols: &mut [ColDef], pk_cols: Vec<u16>, partition_cols: Vec<u16>) -> Self {
        let col_count = cols.len() as u16;
        let null_bitmap_bytes = col_count.div_ceil(8);
        let mut fixed_offset = null_bitmap_bytes;
        let mut var_count = 0u16;

        for col in cols.iter_mut() {
            if let Some(w) = col.col_type.fixed_width() {
                col.fixed_offset = fixed_offset;
                col.var_slot = u16::MAX;
                fixed_offset = fixed_offset.saturating_add(w);
            } else {
                col.fixed_offset = u16::MAX;
                col.var_slot = var_count;
                var_count = var_count.saturating_add(1);
            }
        }

        let partition_cols = if partition_cols.is_empty() {
            pk_cols.clone()
        } else {
            partition_cols
        };

        Self {
            col_count,
            null_bitmap_bytes,
            fixed_region_bytes: fixed_offset,
            var_count,
            pk_cols,
            partition_cols,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexKind {
    Global,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    pub id: IndexId,
    pub name: String,
    pub table_id: TableId,
    pub cols: Vec<u16>,
    pub unique: bool,
    pub kind: IndexKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub id: TableId,
    pub tenant_id: TenantId,
    pub db_id: DbId,
    pub name: String,
    pub cols: Vec<ColDef>,
    pub layout: TupleLayout,
    pub indexes: Vec<IndexDef>,
    pub bucket_count: u16,
    pub pure_range: bool,
}

impl TableSchema {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: TableId,
        tenant_id: TenantId,
        db_id: DbId,
        name: String,
        mut cols: Vec<ColDef>,
        pk_cols: Vec<u16>,
        partition_cols: Vec<u16>,
        bucket_count: u16,
        pure_range: bool,
    ) -> Self {
        let layout = TupleLayout::compile(&mut cols, pk_cols, partition_cols);
        let bucket_count = if pure_range {
            1
        } else {
            bucket_count.max(1).next_power_of_two()
        };
        Self {
            id,
            tenant_id,
            db_id,
            name,
            cols,
            layout,
            indexes: Vec::new(),
            bucket_count,
            pure_range,
        }
    }

    #[inline]
    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.cols
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    Null,
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Float64(f64),
    Text(String),
    Bytes(Vec<u8>),
    Timestamp(i64),
    Uuid([u8; 16]),
    Jsonb(Vec<u8>),
}

impl Value {
    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int32(v) => Some(v as i64),
            Self::Int64(v) | Self::Timestamp(v) => Some(v),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Int32(v) => Some(v as f64),
            Self::Int64(v) => Some(v as f64),
            Self::Float64(v) => Some(v),
            _ => None,
        }
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn cmp_sql(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Null, _) => Ordering::Greater,
            (_, Self::Null) => Ordering::Less,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int32(a), Self::Int32(b)) => a.cmp(b),
            (Self::Int64(a), Self::Int64(b)) => a.cmp(b),
            (Self::Int32(a), Self::Int64(b)) => (*a as i64).cmp(b),
            (Self::Int64(a), Self::Int32(b)) => a.cmp(&(*b as i64)),
            (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::Float64(a), Self::Float64(b)) => a.total_cmp(b),
            (Self::Int64(a), Self::Float64(b)) => (*a as f64).total_cmp(b),
            (Self::Float64(a), Self::Int64(b)) => a.total_cmp(&(*b as f64)),
            (Self::Int32(a), Self::Float64(b)) => (*a as f64).total_cmp(b),
            (Self::Float64(a), Self::Int32(b)) => a.total_cmp(&(*b as f64)),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Bytes(a), Self::Bytes(b)) | (Self::Jsonb(a), Self::Jsonb(b)) => a.cmp(b),
            (Self::Uuid(a), Self::Uuid(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }

    pub fn to_pg_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if *b { "t" } else { "f" }.to_string()),
            Self::Int32(v) => Some(v.to_string()),
            Self::Int64(v) => Some(v.to_string()),
            Self::Float64(v) => Some(v.to_string()),
            Self::Text(s) => Some(s.clone()),
            Self::Bytes(b) => {
                let mut s = String::with_capacity(2 + b.len() * 2);
                s.push_str("\\x");
                for byte in b {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{byte:02x}");
                }
                Some(s)
            }
            Self::Timestamp(v) => Some(v.to_string()),
            Self::Uuid(u) => Some(format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                u[0],
                u[1],
                u[2],
                u[3],
                u[4],
                u[5],
                u[6],
                u[7],
                u[8],
                u[9],
                u[10],
                u[11],
                u[12],
                u[13],
                u[14],
                u[15]
            )),
            Self::Jsonb(b) => Some(String::from_utf8_lossy(b).into_owned()),
        }
    }
}

#[inline]
pub fn hash_partition_bucket(key_bytes: &[u8], bucket_count: u16) -> BucketId {
    if bucket_count <= 1 {
        return BucketId(0);
    }
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in key_bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    BucketId((h as u16) & (bucket_count - 1))
}

pub fn encode_key_into(values: &[Value], out: &mut Vec<u8>) {
    for v in values {
        match v {
            Value::Null => out.push(0x00),
            Value::Bool(b) => {
                out.push(0x01);
                out.push(u8::from(*b));
            }
            Value::Int32(n) => {
                out.push(0x02);
                let ordered = (*n as u32) ^ 0x8000_0000;
                out.extend_from_slice(&ordered.to_be_bytes());
            }
            Value::Int64(n) | Value::Timestamp(n) => {
                out.push(0x03);
                let ordered = (*n as u64) ^ 0x8000_0000_0000_0000;
                out.extend_from_slice(&ordered.to_be_bytes());
            }
            Value::Float64(f) => {
                out.push(0x04);
                let bits = f.to_bits();
                let ordered = if (bits & 0x8000_0000_0000_0000) != 0 {
                    !bits
                } else {
                    bits ^ 0x8000_0000_0000_0000
                };
                out.extend_from_slice(&ordered.to_be_bytes());
            }
            Value::Text(s) => {
                out.push(0x05);
                for &b in s.as_bytes() {
                    if b == 0 {
                        out.push(0x00);
                        out.push(0xFF);
                    } else {
                        out.push(b);
                    }
                }
                out.push(0x00);
                out.push(0x00);
            }
            Value::Bytes(b) | Value::Jsonb(b) => {
                out.push(0x06);
                for &byte in b {
                    if byte == 0 {
                        out.push(0x00);
                        out.push(0xFF);
                    } else {
                        out.push(byte);
                    }
                }
                out.push(0x00);
                out.push(0x00);
            }
            Value::Uuid(u) => {
                out.push(0x07);
                out.extend_from_slice(u);
            }
        }
    }
}

pub fn encode_tuple_into(schema: &TableSchema, row: &[Value], out: &mut Vec<u8>) -> Result<()> {
    if row.len() != schema.cols.len() {
        return Err(ZenonError::InvalidArg(format!(
            "row has {} columns, schema expects {}",
            row.len(),
            schema.cols.len()
        )));
    }
    let start = out.len();
    let fixed_len = schema.layout.fixed_region_bytes as usize;
    let var_dir_len = (schema.layout.var_count as usize) * 4;
    out.resize(start + fixed_len + var_dir_len, 0);

    for (idx, (col, val)) in schema.cols.iter().zip(row.iter()).enumerate() {
        if val.is_null() {
            if !col.nullable {
                return Err(ZenonError::InvalidArg(format!(
                    "column '{}' is NOT NULL",
                    col.name
                )));
            }
            out[start + (idx >> 3)] |= 1u8 << (idx & 7);
            continue;
        }
        if col.fixed_offset != u16::MAX {
            let pos = start + col.fixed_offset as usize;
            match (col.col_type, val) {
                (ColType::Bool, Value::Bool(b)) => out[pos] = u8::from(*b),
                (ColType::Int32, Value::Int32(n)) => {
                    out[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
                }
                (ColType::Int32, Value::Int64(n)) => {
                    out[pos..pos + 4].copy_from_slice(&(*n as i32).to_le_bytes());
                }
                (ColType::Int64, Value::Int64(n)) => {
                    out[pos..pos + 8].copy_from_slice(&n.to_le_bytes());
                }
                (ColType::Int64, Value::Int32(n)) => {
                    out[pos..pos + 8].copy_from_slice(&(*n as i64).to_le_bytes());
                }
                (ColType::Float64, Value::Float64(f)) => {
                    out[pos..pos + 8].copy_from_slice(&f.to_le_bytes());
                }
                (ColType::Float64, Value::Int64(n)) => {
                    out[pos..pos + 8].copy_from_slice(&(*n as f64).to_le_bytes());
                }
                (ColType::Float64, Value::Int32(n)) => {
                    out[pos..pos + 8].copy_from_slice(&(*n as f64).to_le_bytes());
                }
                (ColType::Timestamp, Value::Timestamp(t))
                | (ColType::Timestamp, Value::Int64(t)) => {
                    out[pos..pos + 8].copy_from_slice(&t.to_le_bytes());
                }
                (ColType::Uuid, Value::Uuid(u)) => out[pos..pos + 16].copy_from_slice(u),
                _ => {
                    return Err(ZenonError::InvalidArg(format!(
                        "type mismatch for fixed column '{}'",
                        col.name
                    )));
                }
            }
        } else {
            let payload: &[u8] = match (col.col_type, val) {
                (ColType::Text, Value::Text(s)) => s.as_bytes(),
                (ColType::Bytes, Value::Bytes(b)) => b.as_slice(),
                (ColType::Jsonb, Value::Jsonb(b)) => b.as_slice(),
                (ColType::Jsonb, Value::Text(s)) => s.as_bytes(),
                _ => {
                    return Err(ZenonError::InvalidArg(format!(
                        "type mismatch for var column '{}'",
                        col.name
                    )));
                }
            };
            let rel_off = (out.len() - start) as u32;
            let dir_pos = start + fixed_len + (col.var_slot as usize) * 4;
            out[dir_pos..dir_pos + 4].copy_from_slice(&rel_off.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(payload);
        }
    }
    Ok(())
}

pub fn decode_tuple(schema: &TableSchema, raw: &[u8]) -> Result<Vec<Value>> {
    let fixed_len = schema.layout.fixed_region_bytes as usize;
    let var_dir_len = (schema.layout.var_count as usize) * 4;
    if raw.len() < fixed_len + var_dir_len {
        return Err(ZenonError::Corruption("truncated tuple payload".into()));
    }
    let mut vals = Vec::with_capacity(schema.cols.len());
    for (idx, col) in schema.cols.iter().enumerate() {
        let is_null = (raw[idx >> 3] & (1u8 << (idx & 7))) != 0;
        if is_null {
            vals.push(Value::Null);
            continue;
        }
        if col.fixed_offset != u16::MAX {
            let pos = col.fixed_offset as usize;
            let v = match col.col_type {
                ColType::Bool => Value::Bool(raw[pos] != 0),
                ColType::Int32 => {
                    Value::Int32(i32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()))
                }
                ColType::Int64 => {
                    Value::Int64(i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()))
                }
                ColType::Float64 => {
                    Value::Float64(f64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()))
                }
                ColType::Timestamp => {
                    Value::Timestamp(i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap()))
                }
                ColType::Uuid => Value::Uuid(raw[pos..pos + 16].try_into().unwrap()),
                _ => unreachable!(),
            };
            vals.push(v);
        } else {
            let dir_pos = fixed_len + (col.var_slot as usize) * 4;
            let rel_off =
                u32::from_le_bytes(raw[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
            if rel_off + 4 > raw.len() {
                return Err(ZenonError::Corruption("corrupt var column offset".into()));
            }
            let len = u32::from_le_bytes(raw[rel_off..rel_off + 4].try_into().unwrap()) as usize;
            let end = rel_off + 4 + len;
            if end > raw.len() {
                return Err(ZenonError::Corruption("corrupt var column length".into()));
            }
            let slice = &raw[rel_off + 4..end];
            let v = match col.col_type {
                ColType::Text => Value::Text(
                    std::str::from_utf8(slice)
                        .map_err(|_| ZenonError::Corruption("invalid utf8".into()))?
                        .to_string(),
                ),
                ColType::Bytes => Value::Bytes(slice.to_vec()),
                ColType::Jsonb => Value::Jsonb(slice.to_vec()),
                _ => unreachable!(),
            };
            vals.push(v);
        }
    }
    Ok(vals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuple_and_key_order() {
        let cols = vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "name".into(),
                col_type: ColType::Text,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "score".into(),
                col_type: ColType::Float64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
        ];
        let schema = TableSchema::new(
            TableId(1),
            TenantId(1),
            DbId(1),
            "users".into(),
            cols,
            vec![0],
            vec![0],
            64,
            false,
        );
        let row = vec![
            Value::Int64(42),
            Value::Text("alice".into()),
            Value::Float64(9.5),
        ];
        let mut buf = Vec::new();
        encode_tuple_into(&schema, &row, &mut buf).unwrap();
        assert_eq!(decode_tuple(&schema, &buf).unwrap(), row);

        let mut k1 = Vec::new();
        let mut k2 = Vec::new();
        encode_key_into(&[Value::Int64(-10)], &mut k1);
        encode_key_into(&[Value::Int64(5)], &mut k2);
        assert!(k1 < k2);
    }
}
