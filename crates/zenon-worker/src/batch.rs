use zenon_core::{ColType, Result, VECTOR_BATCH_SIZE, Value, ZenonError};

#[derive(Debug, Clone, Default)]
pub struct NullMask {
    bits: Vec<u64>,
    len: usize,
    null_count: u32,
}

impl NullMask {
    pub fn with_capacity(rows: usize) -> Self {
        Self {
            bits: Vec::with_capacity(rows.div_ceil(64)),
            len: 0,
            null_count: 0,
        }
    }

    #[inline(always)]
    pub fn push(&mut self, is_null: bool) {
        let word_idx = self.len >> 6;
        if word_idx >= self.bits.len() {
            self.bits.push(0);
        }
        self.bits[word_idx] |= (is_null as u64) << (self.len & 63);
        self.null_count += is_null as u32;
        self.len += 1;
    }

    #[inline(always)]
    pub fn is_null(&self, idx: usize) -> bool {
        let word_idx = idx >> 6;
        if word_idx >= self.bits.len() {
            return false;
        }
        (self.bits[word_idx] & (1u64 << (idx & 63))) != 0
    }

    #[inline(always)]
    pub fn has_nulls(&self) -> bool {
        self.null_count > 0
    }

    #[inline(always)]
    pub fn null_count(&self) -> u32 {
        self.null_count
    }

    #[inline(always)]
    pub fn as_words(&self) -> &[u64] {
        &self.bits
    }

    pub fn clear(&mut self) {
        self.bits.clear();
        self.len = 0;
        self.null_count = 0;
    }
}

#[derive(Debug, Clone)]
pub enum ColumnVector {
    Bool {
        data: Vec<u8>,
        nulls: NullMask,
    },
    Int32 {
        data: Vec<i32>,
        nulls: NullMask,
    },
    Int64 {
        data: Vec<i64>,
        nulls: NullMask,
    },
    Float64 {
        data: Vec<f64>,
        nulls: NullMask,
    },
    Text {
        offsets: Vec<u32>,
        data: Vec<u8>,
        nulls: NullMask,
    },
    Bytes {
        offsets: Vec<u32>,
        data: Vec<u8>,
        nulls: NullMask,
    },
    Timestamp {
        data: Vec<i64>,
        nulls: NullMask,
    },
    Uuid {
        data: Vec<[u8; 16]>,
        nulls: NullMask,
    },
    Ulid {
        data: Vec<[u8; 16]>,
        nulls: NullMask,
    },
    Decimal64 {
        data: Vec<i64>,
        scale: u8,
        nulls: NullMask,
    },
    Decimal128 {
        data: Vec<[u8; 16]>,
        scale: u8,
        nulls: NullMask,
    },
    Jsonb {
        offsets: Vec<u32>,
        data: Vec<u8>,
        nulls: NullMask,
    },
}

impl ColumnVector {
    pub fn with_capacity(col_type: ColType, cap: usize) -> Self {
        let nulls = NullMask::with_capacity(cap);
        match col_type {
            ColType::Bool => Self::Bool {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Int32 => Self::Int32 {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Int64 => Self::Int64 {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Float64 => Self::Float64 {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Text => {
                let mut offsets = Vec::with_capacity(if cap > 0 { cap + 1 } else { 0 });
                if cap > 0 {
                    offsets.push(0);
                }
                Self::Text {
                    offsets,
                    data: Vec::new(),
                    nulls,
                }
            }
            ColType::Bytes => {
                let mut offsets = Vec::with_capacity(if cap > 0 { cap + 1 } else { 0 });
                if cap > 0 {
                    offsets.push(0);
                }
                Self::Bytes {
                    offsets,
                    data: Vec::new(),
                    nulls,
                }
            }
            ColType::Timestamp => Self::Timestamp {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Uuid => Self::Uuid {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Ulid => Self::Ulid {
                data: Vec::with_capacity(cap),
                nulls,
            },
            ColType::Decimal64(scale) => Self::Decimal64 {
                data: Vec::with_capacity(cap),
                scale,
                nulls,
            },
            ColType::Decimal128(scale) => Self::Decimal128 {
                data: Vec::with_capacity(cap),
                scale,
                nulls,
            },
            ColType::Jsonb => {
                let mut offsets = Vec::with_capacity(if cap > 0 { cap + 1 } else { 0 });
                if cap > 0 {
                    offsets.push(0);
                }
                Self::Jsonb {
                    offsets,
                    data: Vec::new(),
                    nulls,
                }
            }
        }
    }

    #[inline(always)]
    pub fn col_type(&self) -> ColType {
        match self {
            Self::Bool { .. } => ColType::Bool,
            Self::Int32 { .. } => ColType::Int32,
            Self::Int64 { .. } => ColType::Int64,
            Self::Float64 { .. } => ColType::Float64,
            Self::Text { .. } => ColType::Text,
            Self::Bytes { .. } => ColType::Bytes,
            Self::Timestamp { .. } => ColType::Timestamp,
            Self::Uuid { .. } => ColType::Uuid,
            Self::Ulid { .. } => ColType::Ulid,
            Self::Decimal64 { scale, .. } => ColType::Decimal64(*scale),
            Self::Decimal128 { scale, .. } => ColType::Decimal128(*scale),
            Self::Jsonb { .. } => ColType::Jsonb,
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        match self {
            Self::Bool { data, .. } => data.len(),
            Self::Int32 { data, .. } => data.len(),
            Self::Int64 { data, .. } => data.len(),
            Self::Float64 { data, .. } => data.len(),
            Self::Text { offsets, .. } => offsets.len().saturating_sub(1),
            Self::Bytes { offsets, .. } => offsets.len().saturating_sub(1),
            Self::Timestamp { data, .. } => data.len(),
            Self::Uuid { data, .. } => data.len(),
            Self::Ulid { data, .. } => data.len(),
            Self::Decimal64 { data, .. } => data.len(),
            Self::Decimal128 { data, .. } => data.len(),
            Self::Jsonb { offsets, .. } => offsets.len().saturating_sub(1),
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline(always)]
    pub fn nulls(&self) -> &NullMask {
        match self {
            Self::Bool { nulls, .. }
            | Self::Int32 { nulls, .. }
            | Self::Int64 { nulls, .. }
            | Self::Float64 { nulls, .. }
            | Self::Text { nulls, .. }
            | Self::Bytes { nulls, .. }
            | Self::Timestamp { nulls, .. }
            | Self::Uuid { nulls, .. }
            | Self::Ulid { nulls, .. }
            | Self::Decimal64 { nulls, .. }
            | Self::Decimal128 { nulls, .. }
            | Self::Jsonb { nulls, .. } => nulls,
        }
    }

    #[inline]
    pub fn push_null(&mut self) {
        match self {
            Self::Bool { data, nulls } => {
                data.push(0);
                nulls.push(true);
            }
            Self::Int32 { data, nulls } => {
                data.push(0);
                nulls.push(true);
            }
            Self::Int64 { data, nulls }
            | Self::Timestamp { data, nulls }
            | Self::Decimal64 { data, nulls, .. } => {
                data.push(0);
                nulls.push(true);
            }
            Self::Float64 { data, nulls } => {
                data.push(0.0);
                nulls.push(true);
            }
            Self::Text {
                offsets,
                data,
                nulls,
            }
            | Self::Bytes {
                offsets,
                data,
                nulls,
            }
            | Self::Jsonb {
                offsets,
                data,
                nulls,
            } => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                offsets.push(data.len() as u32);
                nulls.push(true);
            }
            Self::Uuid { data, nulls }
            | Self::Ulid { data, nulls }
            | Self::Decimal128 { data, nulls, .. } => {
                data.push([0u8; 16]);
                nulls.push(true);
            }
        }
    }

    pub fn push_value(&mut self, val: &Value) -> Result<()> {
        match (self, val) {
            (Self::Bool { data, nulls }, Value::Null) => {
                data.push(0);
                nulls.push(true);
            }
            (Self::Bool { data, nulls }, Value::Bool(b)) => {
                data.push(u8::from(*b));
                nulls.push(false);
            }
            (Self::Int32 { data, nulls }, Value::Null) => {
                data.push(0);
                nulls.push(true);
            }
            (Self::Int32 { data, nulls }, Value::Int32(v)) => {
                data.push(*v);
                nulls.push(false);
            }
            (Self::Int32 { data, nulls }, Value::Int64(v)) => {
                data.push(*v as i32);
                nulls.push(false);
            }
            (Self::Int64 { data, nulls }, Value::Null) => {
                data.push(0);
                nulls.push(true);
            }
            (Self::Int64 { data, nulls }, Value::Int64(v)) => {
                data.push(*v);
                nulls.push(false);
            }
            (Self::Int64 { data, nulls }, Value::Int32(v)) => {
                data.push(*v as i64);
                nulls.push(false);
            }
            (Self::Float64 { data, nulls }, Value::Null) => {
                data.push(0.0);
                nulls.push(true);
            }
            (Self::Float64 { data, nulls }, Value::Float64(v)) => {
                data.push(*v);
                nulls.push(false);
            }
            (Self::Float64 { data, nulls }, Value::Int64(v)) => {
                data.push(*v as f64);
                nulls.push(false);
            }
            (Self::Float64 { data, nulls }, Value::Int32(v)) => {
                data.push(*v as f64);
                nulls.push(false);
            }
            (
                Self::Text {
                    offsets,
                    data,
                    nulls,
                },
                Value::Null,
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                offsets.push(data.len() as u32);
                nulls.push(true);
            }
            (
                Self::Text {
                    offsets,
                    data,
                    nulls,
                },
                Value::Text(s),
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                data.extend_from_slice(s.as_bytes());
                let end = u32::try_from(data.len())
                    .map_err(|_| ZenonError::InvalidArg("text column exceeds u32::MAX".into()))?;
                offsets.push(end);
                nulls.push(false);
            }
            (
                Self::Bytes {
                    offsets,
                    data,
                    nulls,
                },
                Value::Null,
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                offsets.push(data.len() as u32);
                nulls.push(true);
            }
            (
                Self::Bytes {
                    offsets,
                    data,
                    nulls,
                },
                Value::Bytes(b),
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                data.extend_from_slice(b);
                let end = u32::try_from(data.len())
                    .map_err(|_| ZenonError::InvalidArg("bytes column exceeds u32::MAX".into()))?;
                offsets.push(end);
                nulls.push(false);
            }
            (Self::Timestamp { data, nulls }, Value::Null) => {
                data.push(0);
                nulls.push(true);
            }
            (Self::Timestamp { data, nulls }, Value::Timestamp(v) | Value::Int64(v)) => {
                data.push(*v);
                nulls.push(false);
            }
            (Self::Uuid { data, nulls }, Value::Null) => {
                data.push([0u8; 16]);
                nulls.push(true);
            }
            (Self::Uuid { data, nulls }, Value::Uuid(u)) => {
                data.push(*u);
                nulls.push(false);
            }
            (Self::Ulid { data, nulls }, Value::Null) => {
                data.push([0u8; 16]);
                nulls.push(true);
            }
            (Self::Ulid { data, nulls }, Value::Ulid(u)) => {
                data.push(*u);
                nulls.push(false);
            }
            (Self::Decimal64 { data, nulls, .. }, Value::Null) => {
                data.push(0);
                nulls.push(true);
            }
            (
                Self::Decimal64 {
                    data,
                    scale: col_s,
                    nulls,
                },
                Value::Decimal64 { val, scale },
            ) => {
                data.push(zenon_core::rescale_i64(*val, *scale, *col_s)?);
                nulls.push(false);
            }
            (Self::Decimal128 { data, nulls, .. }, Value::Null) => {
                data.push([0u8; 16]);
                nulls.push(true);
            }
            (
                Self::Decimal128 {
                    data,
                    scale: col_s,
                    nulls,
                },
                Value::Decimal128 { raw, scale },
            ) => {
                let v = zenon_core::rescale_i128(zenon_core::dec128_to_i128(*raw), *scale, *col_s)?;
                data.push(zenon_core::i128_to_dec128(v));
                nulls.push(false);
            }
            (
                Self::Jsonb {
                    offsets,
                    data,
                    nulls,
                },
                Value::Null,
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                offsets.push(data.len() as u32);
                nulls.push(true);
            }
            (
                Self::Jsonb {
                    offsets,
                    data,
                    nulls,
                },
                Value::Jsonb(b),
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                data.extend_from_slice(b);
                let end = u32::try_from(data.len())
                    .map_err(|_| ZenonError::InvalidArg("jsonb column exceeds u32::MAX".into()))?;
                offsets.push(end);
                nulls.push(false);
            }
            (
                Self::Jsonb {
                    offsets,
                    data,
                    nulls,
                },
                Value::Text(s),
            ) => {
                if offsets.is_empty() {
                    offsets.push(0);
                }
                data.extend_from_slice(s.as_bytes());
                let end = u32::try_from(data.len())
                    .map_err(|_| ZenonError::InvalidArg("jsonb column exceeds u32::MAX".into()))?;
                offsets.push(end);
                nulls.push(false);
            }
            (col, other) => {
                return Err(ZenonError::InvalidArg(format!(
                    "cannot push {:?} into {:?} column",
                    other,
                    col.col_type()
                )));
            }
        }
        Ok(())
    }

    pub fn get_value(&self, row_idx: usize) -> Value {
        if self.nulls().is_null(row_idx) {
            return Value::Null;
        }
        match self {
            Self::Bool { data, .. } => Value::Bool(data[row_idx] != 0),
            Self::Int32 { data, .. } => Value::Int32(data[row_idx]),
            Self::Int64 { data, .. } => Value::Int64(data[row_idx]),
            Self::Float64 { data, .. } => Value::Float64(data[row_idx]),
            Self::Text { offsets, data, .. } => {
                let slice = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                let text = match std::str::from_utf8(slice) {
                    Ok(valid) => valid.to_owned(),
                    Err(_) => String::from_utf8_lossy(slice).into_owned(),
                };
                Value::Text(text)
            }
            Self::Bytes { offsets, data, .. } => {
                let slice = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                Value::Bytes(slice.to_vec())
            }
            Self::Timestamp { data, .. } => Value::Timestamp(data[row_idx]),
            Self::Uuid { data, .. } => Value::Uuid(data[row_idx]),
            Self::Ulid { data, .. } => Value::Ulid(data[row_idx]),
            Self::Decimal64 { data, scale, .. } => Value::Decimal64 {
                val: data[row_idx],
                scale: *scale,
            },
            Self::Decimal128 { data, scale, .. } => Value::Decimal128 {
                raw: data[row_idx],
                scale: *scale,
            },
            Self::Jsonb { offsets, data, .. } => {
                let slice = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                Value::Jsonb(slice.to_vec())
            }
        }
    }

    pub fn clear(&mut self) {
        match self {
            Self::Bool { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Int32 { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Int64 { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Float64 { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Text {
                offsets,
                data,
                nulls,
            }
            | Self::Bytes {
                offsets,
                data,
                nulls,
            }
            | Self::Jsonb {
                offsets,
                data,
                nulls,
            } => {
                offsets.clear();
                if offsets.capacity() > 0 {
                    offsets.push(0);
                }
                data.clear();
                nulls.clear();
            }
            Self::Timestamp { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Uuid { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Ulid { data, nulls } => {
                data.clear();
                nulls.clear();
            }
            Self::Decimal64 { data, nulls, .. } => {
                data.clear();
                nulls.clear();
            }
            Self::Decimal128 { data, nulls, .. } => {
                data.clear();
                nulls.clear();
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct VectorBatch {
    pub cols: Vec<ColumnVector>,
    pub row_count: usize,
    pub sel: Vec<u16>,
    pub has_sel: bool,
}

impl VectorBatch {
    pub fn with_schema(col_types: &[ColType]) -> Self {
        Self::with_capacity(col_types, VECTOR_BATCH_SIZE)
    }

    pub fn with_capacity(col_types: &[ColType], cap: usize) -> Self {
        let cols = col_types
            .iter()
            .map(|&t| ColumnVector::with_capacity(t, cap))
            .collect();
        Self {
            cols,
            row_count: 0,
            sel: Vec::with_capacity(cap),
            has_sel: false,
        }
    }

    pub fn from_rows(col_types: &[ColType], rows: &[Vec<Value>]) -> Result<Self> {
        let mut batch = Self::with_capacity(col_types, rows.len().min(VECTOR_BATCH_SIZE));
        for row in rows {
            batch.push_row(row)?;
        }
        Ok(batch)
    }

    pub fn push_row(&mut self, row: &[Value]) -> Result<()> {
        if row.len() != self.cols.len() {
            return Err(ZenonError::InvalidArg(format!(
                "batch expects {} cols, got {}",
                self.cols.len(),
                row.len()
            )));
        }
        for (col, val) in self.cols.iter_mut().zip(row.iter()) {
            col.push_value(val)?;
        }
        self.row_count += 1;
        Ok(())
    }

    #[inline(always)]
    pub fn active_len(&self) -> usize {
        if self.has_sel {
            self.sel.len()
        } else {
            self.row_count
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.active_len() == 0
    }

    pub fn apply_selection(&mut self, new_sel: &[u16]) {
        self.sel.clear();
        self.sel.extend_from_slice(new_sel);
        self.has_sel = true;
    }

    pub fn to_rows(&self) -> Vec<Vec<Value>> {
        let count = self.active_len();
        let mut out = Vec::with_capacity(count);
        if self.has_sel {
            for &row_idx in &self.sel {
                let r = row_idx as usize;
                let mut row = Vec::with_capacity(self.cols.len());
                for col in &self.cols {
                    row.push(col.get_value(r));
                }
                out.push(row);
            }
        } else {
            for r in 0..self.row_count {
                let mut row = Vec::with_capacity(self.cols.len());
                for col in &self.cols {
                    row.push(col.get_value(r));
                }
                out.push(row);
            }
        }
        out
    }

    pub fn clear(&mut self) {
        for col in &mut self.cols {
            col.clear();
        }
        self.row_count = 0;
        self.sel.clear();
        self.has_sel = false;
    }
}
