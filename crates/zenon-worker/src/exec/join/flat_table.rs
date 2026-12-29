use zenon_core::{ColType, Value, bootstrap_probe};

use crate::batch::{ColumnVector, VectorBatch};

pub const FLAT_CHUNK_TARGET_BYTES: usize = 32 * 1024;
pub const DEFAULT_MAX_JOIN_BUILD_BYTES: usize = 64 * 1024 * 1024;
pub const EMPTY_ROW_IDX: u32 = u32::MAX;

#[inline]
pub fn l2_join_batch_rows(row_width_bytes: usize) -> usize {
    let l2_bytes = bootstrap_probe()
        .map(|p| (p.cpu.l2_kib as usize) * 1024)
        .unwrap_or(512 * 1024);
    let l2_budget = (l2_bytes / 4).clamp(64 * 1024, 256 * 1024);
    let chunk_target = FLAT_CHUNK_TARGET_BYTES.min(l2_budget / 2);
    (chunk_target / row_width_bytes.max(16)).clamp(256, 2048)
}

#[inline]
pub fn estimate_row_width_bytes(types: &[ColType]) -> usize {
    if types.is_empty() {
        return 16;
    }
    let mut width = 0usize;
    for &t in types {
        width += match t {
            ColType::Bool => 1,
            ColType::Int32 => 4,
            ColType::Int64 | ColType::Float64 | ColType::Timestamp | ColType::Decimal64(_) => 8,
            ColType::Uuid | ColType::Ulid | ColType::Decimal128(_) => 16,
            ColType::Text | ColType::Bytes | ColType::Jsonb => 24,
        };
    }
    width.max(16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarKind {
    Text,
    Bytes,
    Jsonb,
}

#[derive(Debug, Clone)]
pub enum FlatCol {
    Bool {
        vals: Vec<u8>,
        nulls: Vec<u64>,
    },
    Int32 {
        vals: Vec<i32>,
        nulls: Vec<u64>,
    },
    Int64 {
        vals: Vec<i64>,
        nulls: Vec<u64>,
    },
    Float64 {
        vals: Vec<f64>,
        nulls: Vec<u64>,
    },
    Timestamp {
        vals: Vec<i64>,
        nulls: Vec<u64>,
    },
    Uuid {
        vals: Vec<[u8; 16]>,
        nulls: Vec<u64>,
    },
    Ulid {
        vals: Vec<[u8; 16]>,
        nulls: Vec<u64>,
    },
    Decimal64 {
        vals: Vec<i64>,
        scale: u8,
        nulls: Vec<u64>,
    },
    Decimal128 {
        vals: Vec<[u8; 16]>,
        scale: u8,
        nulls: Vec<u64>,
    },
    VarBytes {
        kind: VarKind,
        data: Vec<u8>,
        offsets: Vec<u32>,
        nulls: Vec<u64>,
    },
}

#[inline(always)]
fn set_null_bit(nulls: &mut Vec<u64>, idx: usize, is_null: bool) {
    let word = idx >> 6;
    let bit = idx & 63;
    if word >= nulls.len() {
        nulls.resize(word + 1, 0);
    }
    if is_null {
        nulls[word] |= 1u64 << bit;
    } else {
        nulls[word] &= !(1u64 << bit);
    }
}

#[inline(always)]
fn is_null_bit(nulls: &[u64], idx: usize) -> bool {
    let word = idx >> 6;
    match nulls.get(word) {
        Some(&w) => (w >> (idx & 63)) & 1 != 0,
        None => false,
    }
}

impl FlatCol {
    pub fn with_capacity(col_type: ColType, cap: usize) -> Self {
        let null_words = cap.div_ceil(64);
        match col_type {
            ColType::Bool => Self::Bool {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Int32 => Self::Int32 {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Int64 => Self::Int64 {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Float64 => Self::Float64 {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Timestamp => Self::Timestamp {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Uuid => Self::Uuid {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Ulid => Self::Ulid {
                vals: Vec::with_capacity(cap),
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Decimal64(scale) => Self::Decimal64 {
                vals: Vec::with_capacity(cap),
                scale,
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Decimal128(scale) => Self::Decimal128 {
                vals: Vec::with_capacity(cap),
                scale,
                nulls: Vec::with_capacity(null_words),
            },
            ColType::Text => {
                let mut offsets = Vec::with_capacity(cap + 1);
                offsets.push(0);
                Self::VarBytes {
                    kind: VarKind::Text,
                    data: Vec::with_capacity(cap.saturating_mul(16)),
                    offsets,
                    nulls: Vec::with_capacity(null_words),
                }
            }
            ColType::Bytes => {
                let mut offsets = Vec::with_capacity(cap + 1);
                offsets.push(0);
                Self::VarBytes {
                    kind: VarKind::Bytes,
                    data: Vec::with_capacity(cap.saturating_mul(16)),
                    offsets,
                    nulls: Vec::with_capacity(null_words),
                }
            }
            ColType::Jsonb => {
                let mut offsets = Vec::with_capacity(cap + 1);
                offsets.push(0);
                Self::VarBytes {
                    kind: VarKind::Jsonb,
                    data: Vec::with_capacity(cap.saturating_mul(16)),
                    offsets,
                    nulls: Vec::with_capacity(null_words),
                }
            }
        }
    }

    pub fn clear(&mut self) {
        match self {
            Self::Bool { vals, nulls } => {
                vals.clear();
                nulls.clear();
            }
            Self::Int32 { vals, nulls } => {
                vals.clear();
                nulls.clear();
            }
            Self::Int64 { vals, nulls }
            | Self::Timestamp { vals, nulls }
            | Self::Decimal64 { vals, nulls, .. } => {
                vals.clear();
                nulls.clear();
            }
            Self::Float64 { vals, nulls } => {
                vals.clear();
                nulls.clear();
            }
            Self::Uuid { vals, nulls }
            | Self::Ulid { vals, nulls }
            | Self::Decimal128 { vals, nulls, .. } => {
                vals.clear();
                nulls.clear();
            }
            Self::VarBytes {
                data,
                offsets,
                nulls,
                ..
            } => {
                data.clear();
                offsets.clear();
                offsets.push(0);
                nulls.clear();
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Bool { vals, .. } => vals.is_empty(),
            Self::Int32 { vals, .. } => vals.is_empty(),
            Self::Int64 { vals, .. }
            | Self::Timestamp { vals, .. }
            | Self::Decimal64 { vals, .. } => vals.is_empty(),
            Self::Float64 { vals, .. } => vals.is_empty(),
            Self::Uuid { vals, .. }
            | Self::Ulid { vals, .. }
            | Self::Decimal128 { vals, .. } => vals.is_empty(),
            Self::VarBytes { offsets, .. } => offsets.len() <= 1,
        }
    }

    #[inline(always)]
    pub fn has_nulls(&self) -> bool {
        let nulls = match self {
            Self::Bool { nulls, .. }
            | Self::Int32 { nulls, .. }
            | Self::Int64 { nulls, .. }
            | Self::Float64 { nulls, .. }
            | Self::Timestamp { nulls, .. }
            | Self::Uuid { nulls, .. }
            | Self::Ulid { nulls, .. }
            | Self::Decimal64 { nulls, .. }
            | Self::Decimal128 { nulls, .. }
            | Self::VarBytes { nulls, .. } => nulls,
        };
        nulls.iter().any(|&w| w != 0)
    }

    #[inline(always)]
    pub fn is_null(&self, idx: usize) -> bool {
        let nulls = match self {
            Self::Bool { nulls, .. }
            | Self::Int32 { nulls, .. }
            | Self::Int64 { nulls, .. }
            | Self::Float64 { nulls, .. }
            | Self::Timestamp { nulls, .. }
            | Self::Uuid { nulls, .. }
            | Self::Ulid { nulls, .. }
            | Self::Decimal64 { nulls, .. }
            | Self::Decimal128 { nulls, .. }
            | Self::VarBytes { nulls, .. } => nulls,
        };
        is_null_bit(nulls, idx)
    }

    #[inline(always)]
    pub fn as_i64_slice(&self) -> Option<&[i64]> {
        match self {
            Self::Int64 { vals, .. } | Self::Timestamp { vals, .. } => Some(vals.as_slice()),
            _ => None,
        }
    }

    #[inline(always)]
    pub fn as_i32_slice(&self) -> Option<&[i32]> {
        match self {
            Self::Int32 { vals, .. } => Some(vals.as_slice()),
            _ => None,
        }
    }

    pub fn append_from_vector(
        &mut self,
        src: &ColumnVector,
        sel: Option<&[u16]>,
        row_count: usize,
    ) {
        if let Some(sel_slice) = sel {
            match (self, src) {
                (Self::Bool { vals, nulls }, ColumnVector::Bool { data, nulls: sn }) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = vals.len();
                        let n = has_n && sn.is_null(r);
                        vals.push(if n { 0 } else { data[r] });
                        set_null_bit(nulls, dst, n);
                    }
                }
                (Self::Int32 { vals, nulls }, ColumnVector::Int32 { data, nulls: sn }) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = vals.len();
                        let n = has_n && sn.is_null(r);
                        vals.push(if n { 0 } else { data[r] });
                        set_null_bit(nulls, dst, n);
                    }
                }
                (Self::Int64 { vals, nulls }, ColumnVector::Int64 { data, nulls: sn })
                | (Self::Timestamp { vals, nulls }, ColumnVector::Timestamp { data, nulls: sn }) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = vals.len();
                        let n = has_n && sn.is_null(r);
                        vals.push(if n { 0 } else { data[r] });
                        set_null_bit(nulls, dst, n);
                    }
                }
                (Self::Float64 { vals, nulls }, ColumnVector::Float64 { data, nulls: sn }) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = vals.len();
                        let n = has_n && sn.is_null(r);
                        vals.push(if n { 0.0 } else { data[r] });
                        set_null_bit(nulls, dst, n);
                    }
                }
                (Self::Uuid { vals, nulls }, ColumnVector::Uuid { data, nulls: sn })
                | (Self::Ulid { vals, nulls }, ColumnVector::Ulid { data, nulls: sn })
                | (
                    Self::Decimal128 { vals, nulls, .. },
                    ColumnVector::Decimal128 { data, nulls: sn, .. },
                ) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = vals.len();
                        let n = has_n && sn.is_null(r);
                        vals.push(if n { [0u8; 16] } else { data[r] });
                        set_null_bit(nulls, dst, n);
                    }
                }
                (
                    Self::Decimal64 { vals, nulls, .. },
                    ColumnVector::Decimal64 { data, nulls: sn, .. },
                ) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = vals.len();
                        let n = has_n && sn.is_null(r);
                        vals.push(if n { 0 } else { data[r] });
                        set_null_bit(nulls, dst, n);
                    }
                }
                (
                    Self::VarBytes {
                        data,
                        offsets,
                        nulls,
                        ..
                    },
                    ColumnVector::Text {
                        offsets: soff,
                        data: sdata,
                        nulls: sn,
                    }
                    | ColumnVector::Bytes {
                        offsets: soff,
                        data: sdata,
                        nulls: sn,
                    }
                    | ColumnVector::Jsonb {
                        offsets: soff,
                        data: sdata,
                        nulls: sn,
                    },
                ) => {
                    let has_n = sn.has_nulls();
                    for &ri in sel_slice {
                        let r = ri as usize;
                        let dst = offsets.len() - 1;
                        let n = has_n && sn.is_null(r);
                        if !n {
                            data.extend_from_slice(&sdata[soff[r] as usize..soff[r + 1] as usize]);
                        }
                        offsets.push(data.len() as u32);
                        set_null_bit(nulls, dst, n);
                    }
                }
                (dst, _) => {
                    for _ in sel_slice {
                        dst.push_null();
                    }
                }
            }
            return;
        }

        match (self, src) {
            (Self::Bool { vals, nulls }, ColumnVector::Bool { data, nulls: sn }) => {
                let base = vals.len();
                vals.extend_from_slice(&data[..row_count.min(data.len())]);
                if sn.has_nulls() {
                    for r in 0..row_count {
                        set_null_bit(nulls, base + r, sn.is_null(r));
                    }
                }
            }
            (Self::Int32 { vals, nulls }, ColumnVector::Int32 { data, nulls: sn }) => {
                let base = vals.len();
                vals.extend_from_slice(&data[..row_count.min(data.len())]);
                if sn.has_nulls() {
                    for r in 0..row_count {
                        set_null_bit(nulls, base + r, sn.is_null(r));
                    }
                }
            }
            (Self::Int64 { vals, nulls }, ColumnVector::Int64 { data, nulls: sn })
            | (Self::Timestamp { vals, nulls }, ColumnVector::Timestamp { data, nulls: sn })
            | (
                Self::Decimal64 { vals, nulls, .. },
                ColumnVector::Decimal64 { data, nulls: sn, .. },
            ) => {
                let base = vals.len();
                vals.extend_from_slice(&data[..row_count.min(data.len())]);
                if sn.has_nulls() {
                    for r in 0..row_count {
                        set_null_bit(nulls, base + r, sn.is_null(r));
                    }
                }
            }
            (Self::Float64 { vals, nulls }, ColumnVector::Float64 { data, nulls: sn }) => {
                let base = vals.len();
                vals.extend_from_slice(&data[..row_count.min(data.len())]);
                if sn.has_nulls() {
                    for r in 0..row_count {
                        set_null_bit(nulls, base + r, sn.is_null(r));
                    }
                }
            }
            (Self::Uuid { vals, nulls }, ColumnVector::Uuid { data, nulls: sn })
            | (Self::Ulid { vals, nulls }, ColumnVector::Ulid { data, nulls: sn })
            | (
                Self::Decimal128 { vals, nulls, .. },
                ColumnVector::Decimal128 { data, nulls: sn, .. },
            ) => {
                let base = vals.len();
                vals.extend_from_slice(&data[..row_count.min(data.len())]);
                if sn.has_nulls() {
                    for r in 0..row_count {
                        set_null_bit(nulls, base + r, sn.is_null(r));
                    }
                }
            }
            (
                Self::VarBytes {
                    data,
                    offsets,
                    nulls,
                    ..
                },
                ColumnVector::Text {
                    offsets: soff,
                    data: sdata,
                    nulls: sn,
                }
                | ColumnVector::Bytes {
                    offsets: soff,
                    data: sdata,
                    nulls: sn,
                }
                | ColumnVector::Jsonb {
                    offsets: soff,
                    data: sdata,
                    nulls: sn,
                },
            ) => {
                let count = row_count.min(soff.len().saturating_sub(1));
                if !sn.has_nulls() && count > 0 {
                    let base_off = data.len() as u32;
                    let start_byte = soff[0] as usize;
                    let end_byte = soff[count] as usize;
                    data.extend_from_slice(&sdata[start_byte..end_byte]);
                    offsets.reserve(count);
                    for &o in &soff[1..=count] {
                        offsets.push(base_off + (o - soff[0]));
                    }
                } else {
                    let base = offsets.len() - 1;
                    for r in 0..count {
                        let n = sn.is_null(r);
                        if !n {
                            data.extend_from_slice(&sdata[soff[r] as usize..soff[r + 1] as usize]);
                        }
                        offsets.push(data.len() as u32);
                        if n {
                            set_null_bit(nulls, base + r, true);
                        }
                    }
                }
            }
            (dst, _) => {
                for _ in 0..row_count {
                    dst.push_null();
                }
            }
        }
    }

    pub fn estimated_bytes(&self) -> usize {
        match self {
            Self::Bool { vals, nulls } => vals.capacity() + nulls.capacity() * 8,
            Self::Int32 { vals, nulls } => vals.capacity() * 4 + nulls.capacity() * 8,
            Self::Int64 { vals, nulls }
            | Self::Timestamp { vals, nulls }
            | Self::Decimal64 { vals, nulls, .. } => vals.capacity() * 8 + nulls.capacity() * 8,
            Self::Float64 { vals, nulls } => vals.capacity() * 8 + nulls.capacity() * 8,
            Self::Uuid { vals, nulls }
            | Self::Ulid { vals, nulls }
            | Self::Decimal128 { vals, nulls, .. } => vals.capacity() * 16 + nulls.capacity() * 8,
            Self::VarBytes {
                data,
                offsets,
                nulls,
                ..
            } => data.capacity() + offsets.capacity() * 4 + nulls.capacity() * 8,
        }
    }

    pub fn push_null(&mut self) {
        match self {
            Self::Bool { vals, nulls } => {
                let idx = vals.len();
                vals.push(0);
                set_null_bit(nulls, idx, true);
            }
            Self::Int32 { vals, nulls } => {
                let idx = vals.len();
                vals.push(0);
                set_null_bit(nulls, idx, true);
            }
            Self::Int64 { vals, nulls }
            | Self::Timestamp { vals, nulls }
            | Self::Decimal64 { vals, nulls, .. } => {
                let idx = vals.len();
                vals.push(0);
                set_null_bit(nulls, idx, true);
            }
            Self::Float64 { vals, nulls } => {
                let idx = vals.len();
                vals.push(0.0);
                set_null_bit(nulls, idx, true);
            }
            Self::Uuid { vals, nulls }
            | Self::Ulid { vals, nulls }
            | Self::Decimal128 { vals, nulls, .. } => {
                let idx = vals.len();
                vals.push([0u8; 16]);
                set_null_bit(nulls, idx, true);
            }
            Self::VarBytes {
                data,
                offsets,
                nulls,
                ..
            } => {
                let idx = offsets.len() - 1;
                offsets.push(data.len() as u32);
                set_null_bit(nulls, idx, true);
            }
        }
    }

    pub fn push_value(&mut self, val: &Value) {
        if matches!(val, Value::Null) {
            self.push_null();
            return;
        }
        match (self, val) {
            (Self::Bool { vals, nulls }, Value::Bool(b)) => {
                let idx = vals.len();
                vals.push(u8::from(*b));
                set_null_bit(nulls, idx, false);
            }
            (Self::Int32 { vals, nulls }, Value::Int32(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Int32 { vals, nulls }, Value::Int64(v)) => {
                let idx = vals.len();
                vals.push(*v as i32);
                set_null_bit(nulls, idx, false);
            }
            (Self::Int64 { vals, nulls }, Value::Int64(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Int64 { vals, nulls }, Value::Int32(v)) => {
                let idx = vals.len();
                vals.push(*v as i64);
                set_null_bit(nulls, idx, false);
            }
            (Self::Int64 { vals, nulls }, Value::Timestamp(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Float64 { vals, nulls }, Value::Float64(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Float64 { vals, nulls }, Value::Int64(v)) => {
                let idx = vals.len();
                vals.push(*v as f64);
                set_null_bit(nulls, idx, false);
            }
            (Self::Float64 { vals, nulls }, Value::Int32(v)) => {
                let idx = vals.len();
                vals.push(*v as f64);
                set_null_bit(nulls, idx, false);
            }
            (Self::Timestamp { vals, nulls }, Value::Timestamp(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Timestamp { vals, nulls }, Value::Int64(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Uuid { vals, nulls }, Value::Uuid(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Ulid { vals, nulls }, Value::Ulid(v)) => {
                let idx = vals.len();
                vals.push(*v);
                set_null_bit(nulls, idx, false);
            }
            (Self::Decimal64 { vals, nulls, .. }, Value::Decimal64 { val, .. }) => {
                let idx = vals.len();
                vals.push(*val);
                set_null_bit(nulls, idx, false);
            }
            (Self::Decimal128 { vals, nulls, .. }, Value::Decimal128 { raw, .. }) => {
                let idx = vals.len();
                vals.push(*raw);
                set_null_bit(nulls, idx, false);
            }
            (
                Self::VarBytes {
                    data,
                    offsets,
                    nulls,
                    ..
                },
                Value::Text(s),
            ) => {
                let idx = offsets.len() - 1;
                data.extend_from_slice(s.as_bytes());
                offsets.push(data.len() as u32);
                set_null_bit(nulls, idx, false);
            }
            (
                Self::VarBytes {
                    data,
                    offsets,
                    nulls,
                    ..
                },
                Value::Bytes(b) | Value::Jsonb(b),
            ) => {
                let idx = offsets.len() - 1;
                data.extend_from_slice(b);
                offsets.push(data.len() as u32);
                set_null_bit(nulls, idx, false);
            }
            (col, _) => col.push_null(),
        }
    }

    pub fn copy_from(&mut self, src: &FlatCol, src_idx: usize) {
        if src_idx == EMPTY_ROW_IDX as usize {
            self.push_null();
            return;
        }
        match (self, src) {
            (
                Self::Bool { vals, nulls },
                Self::Bool {
                    vals: svals,
                    nulls: snulls,
                },
            ) => {
                let dst = vals.len();
                let is_null = is_null_bit(snulls, src_idx);
                vals.push(if is_null { 0 } else { svals[src_idx] });
                set_null_bit(nulls, dst, is_null);
            }
            (
                Self::Int32 { vals, nulls },
                Self::Int32 {
                    vals: svals,
                    nulls: snulls,
                },
            ) => {
                let dst = vals.len();
                let is_null = is_null_bit(snulls, src_idx);
                vals.push(if is_null { 0 } else { svals[src_idx] });
                set_null_bit(nulls, dst, is_null);
            }
            (
                Self::Int64 { vals, nulls },
                Self::Int64 {
                    vals: svals,
                    nulls: snulls,
                },
            )
            | (
                Self::Timestamp { vals, nulls },
                Self::Timestamp {
                    vals: svals,
                    nulls: snulls,
                },
            ) => {
                let dst = vals.len();
                let is_null = is_null_bit(snulls, src_idx);
                vals.push(if is_null { 0 } else { svals[src_idx] });
                set_null_bit(nulls, dst, is_null);
            }
            (
                Self::Float64 { vals, nulls },
                Self::Float64 {
                    vals: svals,
                    nulls: snulls,
                },
            ) => {
                let dst = vals.len();
                let is_null = is_null_bit(snulls, src_idx);
                vals.push(if is_null { 0.0 } else { svals[src_idx] });
                set_null_bit(nulls, dst, is_null);
            }
            (
                Self::Uuid { vals, nulls },
                Self::Uuid {
                    vals: svals,
                    nulls: snulls,
                },
            )
            | (
                Self::Ulid { vals, nulls },
                Self::Ulid {
                    vals: svals,
                    nulls: snulls,
                },
            )
            | (
                Self::Decimal128 { vals, nulls, .. },
                Self::Decimal128 {
                    vals: svals,
                    nulls: snulls,
                    ..
                },
            ) => {
                let dst = vals.len();
                let is_null = is_null_bit(snulls, src_idx);
                vals.push(if is_null { [0u8; 16] } else { svals[src_idx] });
                set_null_bit(nulls, dst, is_null);
            }
            (
                Self::Decimal64 { vals, nulls, .. },
                Self::Decimal64 {
                    vals: svals,
                    nulls: snulls,
                    ..
                },
            ) => {
                let dst = vals.len();
                let is_null = is_null_bit(snulls, src_idx);
                vals.push(if is_null { 0 } else { svals[src_idx] });
                set_null_bit(nulls, dst, is_null);
            }
            (
                Self::VarBytes {
                    data,
                    offsets,
                    nulls,
                    ..
                },
                Self::VarBytes {
                    data: sdata,
                    offsets: soffsets,
                    nulls: snulls,
                    ..
                },
            ) => {
                let dst = offsets.len() - 1;
                let is_null = is_null_bit(snulls, src_idx);
                if !is_null {
                    let start = soffsets[src_idx] as usize;
                    let end = soffsets[src_idx + 1] as usize;
                    data.extend_from_slice(&sdata[start..end]);
                }
                offsets.push(data.len() as u32);
                set_null_bit(nulls, dst, is_null);
            }
            (dst, _) => dst.push_null(),
        }
    }

    pub fn get_value(&self, idx: usize) -> Value {
        match self {
            Self::Bool { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Bool(vals[idx] != 0)
                }
            }
            Self::Int32 { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Int32(vals[idx])
                }
            }
            Self::Int64 { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Int64(vals[idx])
                }
            }
            Self::Float64 { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Float64(vals[idx])
                }
            }
            Self::Timestamp { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Timestamp(vals[idx])
                }
            }
            Self::Uuid { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Uuid(vals[idx])
                }
            }
            Self::Ulid { vals, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Ulid(vals[idx])
                }
            }
            Self::Decimal64 { vals, scale, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Decimal64 {
                        val: vals[idx],
                        scale: *scale,
                    }
                }
            }
            Self::Decimal128 { vals, scale, nulls } => {
                if is_null_bit(nulls, idx) {
                    Value::Null
                } else {
                    Value::Decimal128 {
                        raw: vals[idx],
                        scale: *scale,
                    }
                }
            }
            Self::VarBytes {
                kind,
                data,
                offsets,
                nulls,
            } => {
                if is_null_bit(nulls, idx) {
                    return Value::Null;
                }
                let start = offsets[idx] as usize;
                let end = offsets[idx + 1] as usize;
                let slice = &data[start..end];
                match kind {
                    VarKind::Text => Value::Text(String::from_utf8_lossy(slice).into_owned()),
                    VarKind::Bytes => Value::Bytes(slice.to_vec()),
                    VarKind::Jsonb => Value::Jsonb(slice.to_vec()),
                }
            }
        }
    }
}

#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct FlatTableBuffer {
    pub cols: Vec<FlatCol>,
    pub col_types: Vec<ColType>,
    pub row_count: usize,
}

impl FlatTableBuffer {
    pub fn with_schema(types: &[ColType], capacity: usize) -> Self {
        let cols = types
            .iter()
            .map(|&t| FlatCol::with_capacity(t, capacity))
            .collect();
        Self {
            cols,
            col_types: types.to_vec(),
            row_count: 0,
        }
    }

    pub fn from_rows(types: &[ColType], rows: &[Vec<Value>]) -> Self {
        let mut buf = Self::with_schema(types, rows.len());
        for row in rows {
            buf.push_row(row);
        }
        buf
    }

    pub fn from_rows_resolved(declared: &[ColType], rows: &[Vec<Value>]) -> Self {
        let types = resolve_col_types(declared, rows);
        Self::from_rows(&types, rows)
    }

    pub fn append_from_vector_batch(&mut self, batch: &VectorBatch, active_mask: Option<&[bool]>) {
        let count = if batch.has_sel {
            batch.sel.len()
        } else {
            batch.row_count
        };
        if count == 0 {
            return;
        }
        let sel = if batch.has_sel {
            Some(batch.sel.as_slice())
        } else {
            None
        };
        for (ci, dst) in self.cols.iter_mut().enumerate() {
            if active_mask.is_some_and(|m| !m.get(ci).copied().unwrap_or(false)) {
                continue;
            }
            if let Some(src) = batch.cols.get(ci) {
                if active_mask.is_none() && src.len() < batch.row_count {
                    continue;
                }
                dst.append_from_vector(src, sel, batch.row_count);
            }
        }
        self.row_count += count;
    }

    pub fn from_vector_batch_projected(
        batch: &VectorBatch,
        col_types: &[ColType],
        active_mask: Option<&[bool]>,
    ) -> Self {
        let cap = if batch.has_sel {
            batch.sel.len()
        } else {
            batch.row_count
        };
        let cols = col_types
            .iter()
            .enumerate()
            .map(|(ci, &t)| {
                let c = if active_mask.is_some_and(|m| !m.get(ci).copied().unwrap_or(false)) {
                    0
                } else {
                    cap
                };
                FlatCol::with_capacity(t, c)
            })
            .collect();
        let mut buf = Self {
            cols,
            col_types: col_types.to_vec(),
            row_count: 0,
        };
        buf.append_from_vector_batch(batch, active_mask);
        buf
    }

    pub fn clear(&mut self) {
        for col in &mut self.cols {
            col.clear();
        }
        self.row_count = 0;
    }

    pub fn push_row(&mut self, row: &[Value]) {
        for (i, col) in self.cols.iter_mut().enumerate() {
            match row.get(i) {
                Some(v) => col.push_value(v),
                None => col.push_null(),
            }
        }
        self.row_count += 1;
    }

    pub fn estimated_bytes(&self) -> usize {
        self.cols.iter().map(FlatCol::estimated_bytes).sum()
    }

    pub fn get_row(&self, idx: usize, dst: &mut Vec<Value>) {
        dst.clear();
        dst.reserve(self.cols.len());
        for col in &self.cols {
            if col.is_empty() {
                dst.push(Value::Null);
            } else {
                dst.push(col.get_value(idx));
            }
        }
    }

    pub fn gather_pairs_into(
        &mut self,
        probe: &FlatTableBuffer,
        build: &FlatTableBuffer,
        probe_idxs: &[u32],
        build_idxs: &[u32],
        emit_build_first: bool,
        semi_only: bool,
    ) {
        let n = probe_idxs.len().min(build_idxs.len());
        if semi_only {
            for c in 0..probe.cols.len() {
                let src = &probe.cols[c];
                if probe.row_count > 0 && src.is_empty() {
                    continue;
                }
                let dst = &mut self.cols[c];
                for &pi in &probe_idxs[..n] {
                    dst.copy_from(src, pi as usize);
                }
            }
            self.row_count += n;
            return;
        }

        let probe_w = probe.cols.len();
        let build_w = build.cols.len();
        if emit_build_first {
            for c in 0..build_w {
                let src = &build.cols[c];
                if build.row_count > 0 && src.is_empty() {
                    continue;
                }
                let dst = &mut self.cols[c];
                for &bi in &build_idxs[..n] {
                    dst.copy_from(src, bi as usize);
                }
            }
            for c in 0..probe_w {
                let src = &probe.cols[c];
                if probe.row_count > 0 && src.is_empty() {
                    continue;
                }
                let dst = &mut self.cols[build_w + c];
                for &pi in &probe_idxs[..n] {
                    dst.copy_from(src, pi as usize);
                }
            }
        } else {
            for c in 0..probe_w {
                let src = &probe.cols[c];
                if probe.row_count > 0 && src.is_empty() {
                    continue;
                }
                let dst = &mut self.cols[c];
                for &pi in &probe_idxs[..n] {
                    dst.copy_from(src, pi as usize);
                }
            }
            for c in 0..build_w {
                let src = &build.cols[c];
                if build.row_count > 0 && src.is_empty() {
                    continue;
                }
                let dst = &mut self.cols[probe_w + c];
                for &bi in &build_idxs[..n] {
                    dst.copy_from(src, bi as usize);
                }
            }
        }
        self.row_count += n;
    }

    pub fn drain_to_rows(&mut self, out: &mut Vec<Vec<Value>>) {
        let width = self.cols.len();
        out.reserve(self.row_count);
        for r in 0..self.row_count {
            let mut row = Vec::with_capacity(width);
            for col in &self.cols {
                row.push(col.get_value(r));
            }
            out.push(row);
        }
        self.clear();
    }
}

pub fn resolve_col_types(declared: &[ColType], rows: &[Vec<Value>]) -> Vec<ColType> {
    let mut types = declared.to_vec();
    for (ci, t) in types.iter_mut().enumerate() {
        for row in rows {
            if let Some(v) = row.get(ci) {
                match v {
                    Value::Null => continue,
                    Value::Bool(_) => *t = ColType::Bool,
                    Value::Int32(_) => *t = ColType::Int32,
                    Value::Int64(_) => *t = ColType::Int64,
                    Value::Float64(_) => *t = ColType::Float64,
                    Value::Text(_) => *t = ColType::Text,
                    Value::Bytes(_) => *t = ColType::Bytes,
                    Value::Timestamp(_) => *t = ColType::Timestamp,
                    Value::Uuid(_) => *t = ColType::Uuid,
                    Value::Jsonb(_) => *t = ColType::Jsonb,
                    Value::Ulid(_) => *t = ColType::Ulid,
                    Value::Decimal64 { scale, .. } => *t = ColType::Decimal64(*scale),
                    Value::Decimal128 { scale, .. } => *t = ColType::Decimal128(*scale),
                }
                break;
            }
        }
    }
    types
}
