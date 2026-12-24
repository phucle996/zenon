mod codec;
mod seal;

use serde::{Deserialize, Serialize};
use zenon_core::{
    BloomFilter64, ColType, PageId, PreAggregates, Result, TX_ID_NONE, TableSchema, TabletId, TxId,
    VECTOR_BATCH_SIZE, Value, ZenonError, ZoneMap, encode_tuple_into,
};

use crate::btree::HotBTree;
use crate::undo::RowVersionMeta;

pub(crate) use codec::{
    read_bloom, read_pre_agg, read_zone_map, write_bloom, write_pre_agg, write_zone_map,
};

pub const PAX_PAGE_ROWS: usize = VECTOR_BATCH_SIZE;
pub const LOCAL_REPACK_DEAD_THRESHOLD: f64 = 0.20;

#[inline]
pub fn hash_bytes_u64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ (h >> 33)
}

#[derive(Debug, Clone, Copy)]
pub struct HotSealRow<'a> {
    pub key: &'a [u8],
    pub meta: RowVersionMeta,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PaxColumn {
    Bool {
        values: Vec<u8>,
        nulls: Vec<u64>,
    },
    I32 {
        values: Vec<i32>,
        nulls: Vec<u64>,
    },
    I64 {
        values: Vec<i64>,
        nulls: Vec<u64>,
    },
    F64 {
        values: Vec<f64>,
        nulls: Vec<u64>,
    },
    Fixed16 {
        values: Vec<[u8; 16]>,
        nulls: Vec<u64>,
    },
    Bytes {
        offsets: Vec<u32>,
        data: Vec<u8>,
        nulls: Vec<u64>,
    },
}

impl PaxColumn {
    pub fn with_capacity(col_type: ColType, row_cap: usize) -> Self {
        let null_words = row_cap.div_ceil(64);
        match col_type {
            ColType::Bool => Self::Bool {
                values: Vec::with_capacity(row_cap),
                nulls: vec![0u64; null_words],
            },
            ColType::Int32 => Self::I32 {
                values: Vec::with_capacity(row_cap),
                nulls: vec![0u64; null_words],
            },
            ColType::Int64 | ColType::Timestamp => Self::I64 {
                values: Vec::with_capacity(row_cap),
                nulls: vec![0u64; null_words],
            },
            ColType::Float64 => Self::F64 {
                values: Vec::with_capacity(row_cap),
                nulls: vec![0u64; null_words],
            },
            ColType::Uuid | ColType::Ulid => Self::Fixed16 {
                values: Vec::with_capacity(row_cap),
                nulls: vec![0u64; null_words],
            },
            ColType::Text | ColType::Bytes | ColType::Jsonb => {
                let mut offsets = Vec::with_capacity(row_cap + 1);
                offsets.push(0);
                Self::Bytes {
                    offsets,
                    data: Vec::new(),
                    nulls: vec![0u64; null_words],
                }
            }
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        match self {
            Self::Bool { values, .. } => values.len(),
            Self::I32 { values, .. } => values.len(),
            Self::I64 { values, .. } => values.len(),
            Self::F64 { values, .. } => values.len(),
            Self::Fixed16 { values, .. } => values.len(),
            Self::Bytes { offsets, .. } => offsets.len().saturating_sub(1),
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline(always)]
    pub fn is_null(&self, row_idx: usize) -> bool {
        let nulls = match self {
            Self::Bool { nulls, .. }
            | Self::I32 { nulls, .. }
            | Self::I64 { nulls, .. }
            | Self::F64 { nulls, .. }
            | Self::Fixed16 { nulls, .. }
            | Self::Bytes { nulls, .. } => nulls,
        };
        (nulls[row_idx >> 6] & (1u64 << (row_idx & 63))) != 0
    }

    pub fn push_value(&mut self, row_idx: usize, val: &Value) -> Result<()> {
        match (self, val) {
            (Self::Bool { values, nulls }, Value::Null) => {
                set_null_bit(nulls, row_idx);
                values.push(0);
            }
            (Self::Bool { values, .. }, Value::Bool(b)) => values.push(u8::from(*b)),
            (Self::I32 { values, nulls }, Value::Null) => {
                set_null_bit(nulls, row_idx);
                values.push(0);
            }
            (Self::I32 { values, .. }, Value::Int32(n)) => values.push(*n),
            (Self::I64 { values, nulls }, Value::Null) => {
                set_null_bit(nulls, row_idx);
                values.push(0);
            }
            (Self::I64 { values, .. }, Value::Int64(n) | Value::Timestamp(n)) => values.push(*n),
            (Self::F64 { values, nulls }, Value::Null) => {
                set_null_bit(nulls, row_idx);
                values.push(0.0);
            }
            (Self::F64 { values, .. }, Value::Float64(f)) => values.push(*f),
            (Self::Fixed16 { values, nulls }, Value::Null) => {
                set_null_bit(nulls, row_idx);
                values.push([0u8; 16]);
            }
            (Self::Fixed16 { values, .. }, Value::Uuid(u) | Value::Ulid(u)) => values.push(*u),
            (
                Self::Bytes {
                    offsets,
                    data,
                    nulls,
                },
                Value::Null,
            ) => {
                set_null_bit(nulls, row_idx);
                offsets.push(data.len() as u32);
            }
            (Self::Bytes { offsets, data, .. }, Value::Text(s)) => {
                data.extend_from_slice(s.as_bytes());
                offsets.push(data.len() as u32);
            }
            (Self::Bytes { offsets, data, .. }, Value::Bytes(b) | Value::Jsonb(b)) => {
                data.extend_from_slice(b);
                offsets.push(data.len() as u32);
            }
            _ => {
                return Err(ZenonError::InvalidArg(
                    "value type mismatch for PAX column".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn get_value(&self, row_idx: usize, col_type: ColType) -> Value {
        if self.is_null(row_idx) {
            return Value::Null;
        }
        match (self, col_type) {
            (Self::Bool { values, .. }, ColType::Bool) => Value::Bool(values[row_idx] != 0),
            (Self::I32 { values, .. }, ColType::Int32) => Value::Int32(values[row_idx]),
            (Self::I64 { values, .. }, ColType::Int64) => Value::Int64(values[row_idx]),
            (Self::I64 { values, .. }, ColType::Timestamp) => Value::Timestamp(values[row_idx]),
            (Self::F64 { values, .. }, ColType::Float64) => Value::Float64(values[row_idx]),
            (Self::Fixed16 { values, .. }, ColType::Uuid) => Value::Uuid(values[row_idx]),
            (Self::Fixed16 { values, .. }, ColType::Ulid) => Value::Ulid(values[row_idx]),
            (Self::Bytes { offsets, data, .. }, ColType::Text) => {
                let s = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                let text = match std::str::from_utf8(s) {
                    Ok(valid) => valid.to_owned(),
                    Err(_) => String::from_utf8_lossy(s).into_owned(),
                };
                Value::Text(text)
            }
            (Self::Bytes { offsets, data, .. }, ColType::Bytes) => {
                let s = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                Value::Bytes(s.to_vec())
            }
            (Self::Bytes { offsets, data, .. }, ColType::Jsonb) => {
                let s = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                Value::Jsonb(s.to_vec())
            }
            _ => Value::Null,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColdPaxPage {
    pub page_id: PageId,
    pub row_count: usize,
    pub all_visible: bool,
    pub min_pk: Vec<u8>,
    pub max_pk: Vec<u8>,
    pub pk_keys: Vec<Vec<u8>>,
    pub row_tx_ids: Vec<TxId>,
    pub pk_bloom: BloomFilter64,
    pub columns: Vec<PaxColumn>,
    pub zone_maps: Vec<ZoneMap>,
    pub bloom_filters: Vec<BloomFilter64>,
    pub pre_aggregates: Vec<PreAggregates>,
}

impl ColdPaxPage {
    pub fn find_key(&self, key: &[u8]) -> Option<usize> {
        if self.row_count == 0
            || key < self.min_pk.as_slice()
            || key > self.max_pk.as_slice()
            || !self.pk_bloom.may_contain_u64(hash_bytes_u64(key))
        {
            return None;
        }
        self.pk_keys
            .binary_search_by(|k| k.as_slice().cmp(key))
            .ok()
    }

    pub fn decode_row(&self, schema: &TableSchema, row_idx: usize) -> Vec<Value> {
        let mut row = Vec::with_capacity(schema.cols.len());
        for (col_idx, col) in schema.cols.iter().enumerate() {
            row.push(self.columns[col_idx].get_value(row_idx, col.col_type));
        }
        row
    }

    pub fn encode_row_tuple(
        &self,
        schema: &TableSchema,
        row_idx: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let row = self.decode_row(schema, row_idx);
        encode_tuple_into(schema, &row, out)
    }

    #[inline(always)]
    pub fn row_tx_id(&self, row_idx: usize) -> TxId {
        if self.all_visible {
            TxId(TX_ID_NONE)
        } else {
            self.row_tx_ids[row_idx]
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColdPaxTablet {
    pub tablet_id: TabletId,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub total_rows: usize,
    pub all_visible: bool,
    pub pages: Vec<ColdPaxPage>,
    pub tablet_zone_maps: Vec<ZoneMap>,
    pub tablet_pre_aggregates: Vec<PreAggregates>,
}

impl ColdPaxTablet {
    #[inline(always)]
    pub fn morsels(&self) -> &[ColdPaxPage] {
        &self.pages
    }

    pub fn find_row_by_key(&self, key: &[u8]) -> Option<(usize, usize, usize)> {
        if self.pages.is_empty() {
            return None;
        }
        if !self.min_key.is_empty() && key < self.min_key.as_slice() {
            return None;
        }
        if !self.max_key.is_empty() && key >= self.max_key.as_slice() {
            return None;
        }
        let candidate = self
            .pages
            .partition_point(|p| p.min_pk.as_slice() <= key)
            .checked_sub(1)?;
        let page = &self.pages[candidate];
        let row_in_page = page.find_key(key)?;
        let global_row_idx = candidate * PAX_PAGE_ROWS + row_in_page;
        Some((candidate, row_in_page, global_row_idx))
    }

    #[inline]
    pub fn decode_row(
        &self,
        schema: &TableSchema,
        page_idx: usize,
        row_in_page: usize,
    ) -> Vec<Value> {
        self.pages[page_idx].decode_row(schema, row_in_page)
    }

    #[inline]
    pub fn encode_row_tuple(
        &self,
        schema: &TableSchema,
        page_idx: usize,
        row_in_page: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        self.pages[page_idx].encode_row_tuple(schema, row_in_page, out)
    }

    #[inline(always)]
    pub fn row_tx_id(&self, page_idx: usize, row_in_page: usize) -> TxId {
        self.pages[page_idx].row_tx_id(row_in_page)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ColdDeltaOverlay {
    deleted_bits: Vec<u64>,
    lock_ex_bits: Vec<u64>,
    lock_sh_bits: Vec<u64>,
    waiter_bits: Vec<u64>,
    total_cold_rows: usize,
    pub(super) dead_count: usize,
    pub overlay: HotBTree,
}

impl ColdDeltaOverlay {
    pub fn new(total_cold_rows: usize) -> Self {
        Self {
            deleted_bits: vec![0u64; total_cold_rows.div_ceil(64)],
            lock_ex_bits: Vec::new(),
            lock_sh_bits: Vec::new(),
            waiter_bits: Vec::new(),
            total_cold_rows,
            dead_count: 0,
            overlay: HotBTree::new(),
        }
    }

    #[inline(always)]
    pub fn row_flags(&self, global_row_idx: usize) -> zenon_core::RowMetaFlags {
        if global_row_idx >= self.total_cold_rows {
            return zenon_core::RowMetaFlags::DEAD;
        }
        let word = global_row_idx >> 6;
        let mask = 1u64 << (global_row_idx & 63);
        let mut flags = zenon_core::RowMetaFlags::from_live((self.deleted_bits[word] & mask) == 0);
        let ex = self
            .lock_ex_bits
            .get(word)
            .is_some_and(|w| (*w & mask) != 0);
        let sh = self
            .lock_sh_bits
            .get(word)
            .is_some_and(|w| (*w & mask) != 0);
        let wt = self.waiter_bits.get(word).is_some_and(|w| (*w & mask) != 0);
        flags.set_lock_bits(ex, sh, wt);
        flags
    }

    #[inline]
    pub fn set_lock_bits(
        &mut self,
        global_row_idx: usize,
        locked_ex: bool,
        locked_sh: bool,
        has_waiters: bool,
    ) {
        if global_row_idx >= self.total_cold_rows {
            return;
        }
        let words = self.total_cold_rows.div_ceil(64);
        let word = global_row_idx >> 6;
        let mask = 1u64 << (global_row_idx & 63);
        update_lock_bitmap(&mut self.lock_ex_bits, words, word, mask, locked_ex);
        update_lock_bitmap(&mut self.lock_sh_bits, words, word, mask, locked_sh);
        update_lock_bitmap(&mut self.waiter_bits, words, word, mask, has_waiters);
    }

    #[inline]
    pub fn mark_deleted(&mut self, global_row_idx: usize) -> bool {
        if global_row_idx >= self.total_cold_rows {
            return false;
        }
        let word = global_row_idx >> 6;
        let mask = 1u64 << (global_row_idx & 63);
        if (self.deleted_bits[word] & mask) != 0 {
            return false;
        }
        self.deleted_bits[word] |= mask;
        self.dead_count += 1;
        true
    }

    #[inline(always)]
    pub fn is_deleted(&self, global_row_idx: usize) -> bool {
        if global_row_idx >= self.total_cold_rows {
            return false;
        }
        (self.deleted_bits[global_row_idx >> 6] & (1u64 << (global_row_idx & 63))) != 0
    }

    #[inline(always)]
    pub fn dead_count(&self) -> usize {
        self.dead_count
    }

    #[inline(always)]
    pub fn total_cold_rows(&self) -> usize {
        self.total_cold_rows
    }

    #[inline(always)]
    pub fn dead_ratio(&self) -> f64 {
        if self.total_cold_rows == 0 {
            0.0
        } else {
            (self.dead_count as f64) / (self.total_cold_rows as f64)
        }
    }

    #[inline(always)]
    pub fn needs_local_repack(&self) -> bool {
        self.dead_ratio() > LOCAL_REPACK_DEAD_THRESHOLD
    }
}

#[inline(always)]
fn set_null_bit(nulls: &mut [u64], row_idx: usize) {
    nulls[row_idx >> 6] |= 1u64 << (row_idx & 63);
}

#[cold]
#[inline(never)]
fn grow_lock_bitmap(vec: &mut Vec<u64>, words: usize) {
    vec.resize(words, 0);
}

#[inline(always)]
fn update_lock_bitmap(vec: &mut Vec<u64>, words: usize, word: usize, mask: u64, val: bool) {
    if val {
        if vec.len() <= word {
            grow_lock_bitmap(vec, words);
        }
        if let Some(slot) = vec.get_mut(word) {
            *slot |= mask;
        }
    } else if let Some(slot) = vec.get_mut(word) {
        *slot &= !mask;
    }
}
