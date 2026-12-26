use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use super::auto_id::{AutoIdKind, format_ulid_string, format_uuid_string};
use super::error::{Result, ZenonError};
use super::ids::{BucketId, DbId, IndexId, TableId, TenantId};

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
    Ulid = 10,
}

impl ColType {
    #[inline(always)]
    pub const fn fixed_width(self) -> Option<u16> {
        match self {
            Self::Bool => Some(1),
            Self::Int32 => Some(4),
            Self::Int64 | Self::Float64 | Self::Timestamp => Some(8),
            Self::Uuid | Self::Ulid => Some(16),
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
            Self::Text | Self::Ulid => 25,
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
            Self::Text | Self::Bytes | Self::Jsonb | Self::Ulid => -1,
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
    #[serde(default)]
    pub auto_id: AutoIdKind,
}

impl ColDef {
    pub fn new(name: impl Into<String>, col_type: ColType, nullable: bool) -> Self {
        Self {
            name: name.into(),
            col_type,
            nullable,
            fixed_offset: 0,
            var_slot: 0,
            auto_id: AutoIdKind::None,
        }
    }

    pub fn with_auto_id(mut self, kind: AutoIdKind) -> Self {
        self.auto_id = kind;
        self
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionSpec {
    pub cols: Vec<u16>,
    pub bucket_count: u16,
    pub pure_range: bool,
}

impl PartitionSpec {
    #[inline]
    pub fn hash(cols: Vec<u16>, bucket_count: u16) -> Self {
        Self {
            cols,
            bucket_count,
            pure_range: false,
        }
    }

    #[inline]
    pub fn pure_range() -> Self {
        Self {
            cols: Vec::new(),
            bucket_count: 1,
            pure_range: true,
        }
    }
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
    pub fn new(
        id: TableId,
        tenant_id: TenantId,
        db_id: DbId,
        name: String,
        mut cols: Vec<ColDef>,
        pk_cols: Vec<u16>,
        partition: PartitionSpec,
    ) -> Self {
        let layout = TupleLayout::compile(&mut cols, pk_cols, partition.cols);
        let bucket_count = if partition.pure_range {
            1
        } else {
            partition.bucket_count.max(1).next_power_of_two()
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
            pure_range: partition.pure_range,
        }
    }

    #[inline]
    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.cols
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }

    #[inline(always)]
    pub const fn seq_owner_shard(&self, ns_shards: u16) -> u16 {
        crate::shard_for_u64(self.id.0 as u64, ns_shards)
    }

    #[inline]
    pub fn part_key_is_single_i64(&self) -> bool {
        if self.layout.partition_cols.len() != 1 {
            return false;
        }
        let col_idx = self.layout.partition_cols[0] as usize;
        matches!(
            self.cols.get(col_idx).map(|c| c.col_type),
            Some(ColType::Int64 | ColType::Timestamp)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    Ulid([u8; 16]),
}

#[inline(always)]
fn canonical_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int32(a), Self::Int32(b)) => a == b,
            (Self::Int64(a), Self::Int64(b)) => a == b,
            (Self::Float64(a), Self::Float64(b)) => {
                canonical_f64_bits(*a) == canonical_f64_bits(*b)
            }
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
            (Self::Uuid(a), Self::Uuid(b)) => a == b,
            (Self::Jsonb(a), Self::Jsonb(b)) => a == b,
            (Self::Ulid(a), Self::Ulid(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let ord = self.discriminant().cmp(&other.discriminant());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        match (self, other) {
            (Self::Null, Self::Null) => std::cmp::Ordering::Equal,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int32(a), Self::Int32(b)) => a.cmp(b),
            (Self::Int64(a), Self::Int64(b)) => a.cmp(b),
            (Self::Float64(a), Self::Float64(b)) => {
                let fa = if *a == 0.0 { 0.0 } else { *a };
                let fb = if *b == 0.0 { 0.0 } else { *b };
                fa.total_cmp(&fb)
            }
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
            (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::Uuid(a), Self::Uuid(b)) => a.cmp(b),
            (Self::Jsonb(a), Self::Jsonb(b)) => a.cmp(b),
            (Self::Ulid(a), Self::Ulid(b)) => a.cmp(b),
            _ => unreachable!(),
        }
    }
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.discriminant().hash(state);
        match self {
            Self::Null => {}
            Self::Bool(b) => b.hash(state),
            Self::Int32(v) => v.hash(state),
            Self::Int64(v) | Self::Timestamp(v) => v.hash(state),
            Self::Float64(f) => canonical_f64_bits(*f).hash(state),
            Self::Text(s) => s.hash(state),
            Self::Bytes(b) | Self::Jsonb(b) => b.hash(state),
            Self::Uuid(u) | Self::Ulid(u) => u.hash(state),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int32(v) => write!(f, "{v}"),
            Self::Int64(v) | Self::Timestamp(v) => write!(f, "{v}"),
            Self::Float64(v) => write!(f, "{v}"),
            Self::Text(s) => f.write_str(s),
            Self::Bytes(b) => {
                f.write_str("\\x")?;
                for byte in b {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
            Self::Uuid(u) => f.write_str(&format_uuid_string(u)),
            Self::Ulid(u) => f.write_str(&format_ulid_string(u)),
            Self::Jsonb(b) => f.write_str(&String::from_utf8_lossy(b)),
        }
    }
}

impl Value {
    #[inline(always)]
    const fn discriminant(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(_) => 1,
            Self::Int32(_) => 2,
            Self::Int64(_) => 3,
            Self::Float64(_) => 4,
            Self::Text(_) => 5,
            Self::Bytes(_) => 6,
            Self::Timestamp(_) => 7,
            Self::Uuid(_) => 8,
            Self::Jsonb(_) => 9,
            Self::Ulid(_) => 10,
        }
    }

    #[inline(always)]
    pub const fn col_type(&self) -> Option<ColType> {
        match self {
            Self::Null => None,
            Self::Bool(_) => Some(ColType::Bool),
            Self::Int32(_) => Some(ColType::Int32),
            Self::Int64(_) => Some(ColType::Int64),
            Self::Float64(_) => Some(ColType::Float64),
            Self::Text(_) => Some(ColType::Text),
            Self::Bytes(_) => Some(ColType::Bytes),
            Self::Timestamp(_) => Some(ColType::Timestamp),
            Self::Uuid(_) => Some(ColType::Uuid),
            Self::Jsonb(_) => Some(ColType::Jsonb),
            Self::Ulid(_) => Some(ColType::Ulid),
        }
    }

    #[inline]
    pub fn as_bytes16(&self) -> Option<[u8; 16]> {
        match *self {
            Self::Uuid(u) | Self::Ulid(u) => Some(u),
            _ => None,
        }
    }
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
            (Self::Uuid(a), Self::Uuid(b)) | (Self::Ulid(a), Self::Ulid(b)) => a.cmp(b),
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
            Self::Uuid(u) => Some(format_uuid_string(u)),
            Self::Ulid(u) => Some(format_ulid_string(u)),
            Self::Jsonb(b) => Some(String::from_utf8_lossy(b).into_owned()),
        }
    }
}

#[inline]
pub fn hash_partition_bucket(key_bytes: &[u8], bucket_count: u16) -> BucketId {
    BucketId(crate::shard_for_bytes(key_bytes, bucket_count))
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
            Value::Ulid(u) => {
                out.push(0x08);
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
                (ColType::Uuid, Value::Uuid(u)) | (ColType::Ulid, Value::Ulid(u)) => {
                    out[pos..pos + 16].copy_from_slice(u);
                }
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
                ColType::Ulid => Value::Ulid(raw[pos..pos + 16].try_into().unwrap()),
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
            ColDef::new("id", ColType::Int64, false),
            ColDef::new("name", ColType::Text, true),
            ColDef::new("score", ColType::Float64, false),
            ColDef::new("uid", ColType::Uuid, false).with_auto_id(AutoIdKind::Uuid7),
            ColDef::new("ulid", ColType::Ulid, false).with_auto_id(AutoIdKind::Ulid),
        ];
        let schema = TableSchema::new(
            TableId(1),
            TenantId(1),
            DbId(1),
            "users".into(),
            cols,
            vec![0],
            PartitionSpec {
                cols: vec![0],
                bucket_count: 64,
                pure_range: false,
            },
        );
        let u1 = crate::Uuid7Gen::next_at(1_740_000_000_001);
        let u2 = crate::Uuid7Gen::next_at(1_740_000_000_002);
        let l1 = crate::UlidGen::next_at(1_740_000_000_001);
        let l2 = crate::UlidGen::next_at(1_740_000_000_002);
        let row = vec![
            Value::Int64(42),
            Value::Text("alice".into()),
            Value::Float64(9.5),
            Value::Uuid(u1),
            Value::Ulid(l1),
        ];
        let mut buf = Vec::new();
        encode_tuple_into(&schema, &row, &mut buf).unwrap();
        assert_eq!(decode_tuple(&schema, &buf).unwrap(), row);
        assert_eq!(Value::Uuid(u1).col_type(), Some(ColType::Uuid));
        assert_eq!(Value::Ulid(l1).col_type(), Some(ColType::Ulid));
        assert_eq!(format!("{}", Value::Uuid(u1)).len(), 36);
        assert_eq!(format!("{}", Value::Ulid(l1)).len(), 26);

        let mut k1 = Vec::new();
        let mut k2 = Vec::new();
        encode_key_into(&[Value::Int64(-10)], &mut k1);
        encode_key_into(&[Value::Int64(5)], &mut k2);
        assert!(k1 < k2);

        k1.clear();
        k2.clear();
        encode_key_into(&[Value::Uuid(u1)], &mut k1);
        encode_key_into(&[Value::Uuid(u2)], &mut k2);
        assert_eq!(k1.len(), 17);
        assert!(k1 < k2);

        k1.clear();
        k2.clear();
        encode_key_into(&[Value::Ulid(l1)], &mut k1);
        encode_key_into(&[Value::Ulid(l2)], &mut k2);
        assert_eq!(k1.len(), 17);
        assert!(k1 < k2);
    }
}
