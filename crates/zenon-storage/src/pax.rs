use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zenon_core::{
    BloomFilter64, ColType, Lsn, PAGE_SIZE, PageId, PreAggregates, Result, TX_ID_NONE, TableSchema,
    TabletId, TxId, VECTOR_BATCH_SIZE, Value, ZenonError, ZoneMap, decode_tuple, encode_tuple_into,
};

use crate::btree::HotBTree;
use crate::page::{
    PAGE_FLAG_ALL_VISIBLE, PAGE_HEADER_SIZE, PAGE_PAYLOAD_MAX, PageHeader, PageKind, seal_checksum,
    verify_checksum,
};
use crate::undo::RowVersionMeta;

pub const PAX_PAGE_ROWS: usize = VECTOR_BATCH_SIZE;
pub const LOCAL_REPACK_DEAD_THRESHOLD: f64 = 0.20;

const PAX_BIN_MAGIC: u32 = 0x5A50_4158;
const PAX_BIN_VERSION: u8 = 1;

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
                Value::Text(String::from_utf8_lossy(s).into_owned())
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

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Bool { values, nulls } => {
                out.push(1);
                write_u32(out, values.len() as u32);
                out.extend_from_slice(values);
                write_u64_slice(out, nulls);
            }
            Self::I32 { values, nulls } => {
                out.push(2);
                write_u32(out, values.len() as u32);
                for &v in values {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                write_u64_slice(out, nulls);
            }
            Self::I64 { values, nulls } => {
                out.push(3);
                write_u32(out, values.len() as u32);
                for &v in values {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                write_u64_slice(out, nulls);
            }
            Self::F64 { values, nulls } => {
                out.push(4);
                write_u32(out, values.len() as u32);
                for &v in values {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                write_u64_slice(out, nulls);
            }
            Self::Bytes {
                offsets,
                data,
                nulls,
            } => {
                out.push(5);
                write_u32(out, offsets.len() as u32);
                for &o in offsets {
                    write_u32(out, o);
                }
                write_u32(out, data.len() as u32);
                out.extend_from_slice(data);
                write_u64_slice(out, nulls);
            }
            Self::Fixed16 { values, nulls } => {
                out.push(6);
                write_u32(out, values.len() as u32);
                for v in values {
                    out.extend_from_slice(v);
                }
                write_u64_slice(out, nulls);
            }
        }
    }

    pub(crate) fn decode_from(src: &[u8], pos: &mut usize) -> Result<Self> {
        let tag = read_u8(src, pos)?;
        match tag {
            1 => {
                let len = read_u32(src, pos)? as usize;
                let values = read_bytes(src, pos, len)?.to_vec();
                let nulls = read_u64_vec(src, pos)?;
                Ok(Self::Bool { values, nulls })
            }
            2 => {
                let len = read_u32(src, pos)? as usize;
                let raw = read_bytes(src, pos, len * 4)?;
                let mut values = Vec::with_capacity(len);
                for &chunk in raw.as_chunks::<4>().0 {
                    values.push(i32::from_le_bytes(chunk));
                }
                let nulls = read_u64_vec(src, pos)?;
                Ok(Self::I32 { values, nulls })
            }
            3 => {
                let len = read_u32(src, pos)? as usize;
                let raw = read_bytes(src, pos, len * 8)?;
                let mut values = Vec::with_capacity(len);
                for &chunk in raw.as_chunks::<8>().0 {
                    values.push(i64::from_le_bytes(chunk));
                }
                let nulls = read_u64_vec(src, pos)?;
                Ok(Self::I64 { values, nulls })
            }
            4 => {
                let len = read_u32(src, pos)? as usize;
                let raw = read_bytes(src, pos, len * 8)?;
                let mut values = Vec::with_capacity(len);
                for &chunk in raw.as_chunks::<8>().0 {
                    values.push(f64::from_le_bytes(chunk));
                }
                let nulls = read_u64_vec(src, pos)?;
                Ok(Self::F64 { values, nulls })
            }
            5 => {
                let off_len = read_u32(src, pos)? as usize;
                let raw_off = read_bytes(src, pos, off_len * 4)?;
                let mut offsets = Vec::with_capacity(off_len);
                for &chunk in raw_off.as_chunks::<4>().0 {
                    offsets.push(u32::from_le_bytes(chunk));
                }
                let data_len = read_u32(src, pos)? as usize;
                let data = read_bytes(src, pos, data_len)?.to_vec();
                let nulls = read_u64_vec(src, pos)?;
                Ok(Self::Bytes {
                    offsets,
                    data,
                    nulls,
                })
            }
            6 => {
                let len = read_u32(src, pos)? as usize;
                let byte_len = len
                    .checked_mul(16)
                    .ok_or_else(|| ZenonError::Corruption("pax fixed16 length overflow".into()))?;
                let raw = read_bytes(src, pos, byte_len)?;
                let mut values = Vec::with_capacity(len);
                for &chunk in raw.as_chunks::<16>().0 {
                    values.push(chunk);
                }
                let nulls = read_u64_vec(src, pos)?;
                Ok(Self::Fixed16 { values, nulls })
            }
            _ => Err(ZenonError::Corruption("invalid pax column tag".into())),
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

    pub fn encode_page(&self, tablet_id: TabletId, lsn: Lsn) -> Result<[u8; PAGE_SIZE]> {
        let payload = self.serialize_binary();
        if payload.len() > PAGE_PAYLOAD_MAX {
            return Err(ZenonError::Full(format!(
                "pax page payload {} exceeds single page max {}",
                payload.len(),
                PAGE_PAYLOAD_MAX
            )));
        }
        let mut buf = [0u8; PAGE_SIZE];
        let flags = if self.all_visible {
            PAGE_FLAG_ALL_VISIBLE
        } else {
            0
        };
        let header = PageHeader::new(
            self.page_id,
            tablet_id,
            PageKind::ColdPaxLeaf,
            lsn,
            self.row_count as u32,
            payload.len() as u32,
            flags,
        );
        header.write_to(&mut buf);
        buf[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + payload.len()].copy_from_slice(&payload);
        seal_checksum(&mut buf);
        Ok(buf)
    }

    pub fn decode_page(raw: &[u8; PAGE_SIZE]) -> Result<(PageHeader, Self)> {
        let header = verify_checksum(raw)?;
        if header.page_kind != PageKind::ColdPaxLeaf {
            return Err(ZenonError::Corruption(
                "expected ColdPaxLeaf page kind".into(),
            ));
        }
        let payload = &raw[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + header.payload_len as usize];
        let page = Self::deserialize_binary(payload)?;
        Ok((header, page))
    }

    pub fn encode_pages(
        &self,
        tablet_id: TabletId,
        start_page_id: PageId,
        lsn: Lsn,
    ) -> Result<Vec<[u8; PAGE_SIZE]>> {
        let payload = self.serialize_binary();
        let flags = if self.all_visible {
            PAGE_FLAG_ALL_VISIBLE
        } else {
            0
        };
        let chunks = payload.chunks(PAGE_PAYLOAD_MAX);
        let mut pages = Vec::with_capacity(chunks.len().max(1));
        for (idx, chunk) in chunks.enumerate() {
            let mut buf = [0u8; PAGE_SIZE];
            let header = PageHeader::new(
                PageId(start_page_id.0 + idx as u64),
                tablet_id,
                PageKind::ColdPaxLeaf,
                lsn,
                self.row_count as u32,
                chunk.len() as u32,
                flags,
            );
            header.write_to(&mut buf);
            buf[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk.len()].copy_from_slice(chunk);
            seal_checksum(&mut buf);
            pages.push(buf);
        }
        Ok(pages)
    }

    pub fn decode_pages(pages: &[[u8; PAGE_SIZE]]) -> Result<Self> {
        if pages.is_empty() {
            return Err(ZenonError::Corruption("empty pax page slice".into()));
        }
        let mut combined = Vec::with_capacity(pages.len() * PAGE_PAYLOAD_MAX);
        for raw in pages {
            let header = verify_checksum(raw)?;
            if header.page_kind != PageKind::ColdPaxLeaf {
                return Err(ZenonError::Corruption(
                    "expected ColdPaxLeaf page kind".into(),
                ));
            }
            let len = header.payload_len as usize;
            combined.extend_from_slice(&raw[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + len]);
        }
        Self::deserialize_binary(&combined)
    }

    fn serialize_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        write_u32(&mut out, PAX_BIN_MAGIC);
        out.push(PAX_BIN_VERSION);
        out.push(u8::from(self.all_visible));
        write_u16(&mut out, self.columns.len() as u16);
        write_u64(&mut out, self.page_id.0);
        write_u32(&mut out, self.row_count as u32);
        write_bloom(&mut out, &self.pk_bloom);

        for k in &self.pk_keys {
            write_u32(&mut out, k.len() as u32);
            out.extend_from_slice(k);
        }
        write_u32(&mut out, self.row_tx_ids.len() as u32);
        for tx in &self.row_tx_ids {
            write_u64(&mut out, tx.0);
        }
        for col in &self.columns {
            col.encode_into(&mut out);
        }
        for zm in &self.zone_maps {
            write_zone_map(&mut out, zm);
        }
        for bf in &self.bloom_filters {
            write_bloom(&mut out, bf);
        }
        for agg in &self.pre_aggregates {
            write_pre_agg(&mut out, agg);
        }
        out
    }

    fn deserialize_binary(src: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let magic = read_u32(src, &mut pos)?;
        if magic != PAX_BIN_MAGIC {
            return Err(ZenonError::Corruption("invalid pax binary magic".into()));
        }
        let ver = read_u8(src, &mut pos)?;
        if ver != PAX_BIN_VERSION {
            return Err(ZenonError::Corruption(
                "unsupported pax binary version".into(),
            ));
        }
        let all_visible = read_u8(src, &mut pos)? != 0;
        let col_count = read_u16(src, &mut pos)? as usize;
        let page_id = PageId(read_u64(src, &mut pos)?);
        let row_count = read_u32(src, &mut pos)? as usize;
        let pk_bloom = read_bloom(src, &mut pos)?;

        let mut pk_keys = Vec::with_capacity(row_count);
        for _ in 0..row_count {
            let klen = read_u32(src, &mut pos)? as usize;
            pk_keys.push(read_bytes(src, &mut pos, klen)?.to_vec());
        }
        let min_pk = pk_keys.first().cloned().unwrap_or_default();
        let max_pk = pk_keys.last().cloned().unwrap_or_default();

        let tx_count = read_u32(src, &mut pos)? as usize;
        let mut row_tx_ids = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            row_tx_ids.push(TxId(read_u64(src, &mut pos)?));
        }

        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(PaxColumn::decode_from(src, &mut pos)?);
        }
        let mut zone_maps = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            zone_maps.push(read_zone_map(src, &mut pos)?);
        }
        let mut bloom_filters = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            bloom_filters.push(read_bloom(src, &mut pos)?);
        }
        let mut pre_aggregates = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            pre_aggregates.push(read_pre_agg(src, &mut pos)?);
        }

        Ok(Self {
            page_id,
            row_count,
            all_visible,
            min_pk,
            max_pk,
            pk_keys,
            row_tx_ids,
            pk_bloom,
            columns,
            zone_maps,
            bloom_filters,
            pre_aggregates,
        })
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
    pub fn seal_from_hot(
        tablet_id: TabletId,
        schema: &TableSchema,
        rows: &[HotSealRow<'_>],
        min_active_tx: TxId,
        min_key: Vec<u8>,
        max_key: Vec<u8>,
    ) -> Result<Arc<Self>> {
        let mut live_indices: Vec<usize> = Vec::with_capacity(rows.len());
        for (i, r) in rows.iter().enumerate() {
            if r.meta.has_intent() {
                return Err(ZenonError::TxConflict(format!(
                    "cannot seal tablet {} with unresolved intent tx {}",
                    tablet_id.0, r.meta.intent_tx.0
                )));
            }
            if !r.meta.deleted {
                live_indices.push(i);
            }
        }
        live_indices.sort_by(|&a, &b| rows[a].key.cmp(rows[b].key));

        let col_count = schema.cols.len();
        let mut is_pk_col = vec![false; col_count];
        for &pk_c in &schema.layout.pk_cols {
            if (pk_c as usize) < col_count {
                is_pk_col[pk_c as usize] = true;
            }
        }

        let mut pages = Vec::with_capacity(live_indices.len().div_ceil(PAX_PAGE_ROWS));
        let mut tablet_zone_maps = vec![ZoneMap::default(); col_count];
        let mut tablet_pre_aggregates = vec![PreAggregates::default(); col_count];
        let mut tablet_all_visible = true;

        for (page_idx, chunk) in live_indices.chunks(PAX_PAGE_ROWS).enumerate() {
            let row_count = chunk.len();
            let mut columns: Vec<PaxColumn> = schema
                .cols
                .iter()
                .map(|c| PaxColumn::with_capacity(c.col_type, row_count))
                .collect();
            let mut zone_maps = vec![ZoneMap::default(); col_count];
            let mut bloom_filters = vec![BloomFilter64::default(); col_count];
            let mut pre_aggregates = vec![PreAggregates::default(); col_count];
            let mut pk_keys = Vec::with_capacity(row_count);
            let mut pk_bloom = BloomFilter64::default();
            let mut tx_ids = Vec::with_capacity(row_count);
            let mut page_all_visible = true;

            for (local_row, &src_idx) in chunk.iter().enumerate() {
                let row = &rows[src_idx];
                if row.meta.tx_id >= min_active_tx {
                    page_all_visible = false;
                }
                tx_ids.push(row.meta.tx_id);
                pk_keys.push(row.key.to_vec());
                pk_bloom.insert_u64(hash_bytes_u64(row.key));

                let decoded = decode_tuple(schema, row.payload)?;
                for (c_idx, val) in decoded.iter().enumerate() {
                    columns[c_idx].push_value(local_row, val)?;
                    record_column_stats(
                        val,
                        is_pk_col[c_idx],
                        &mut zone_maps[c_idx],
                        &mut bloom_filters[c_idx],
                        &mut pre_aggregates[c_idx],
                    );
                }
            }

            if !page_all_visible {
                tablet_all_visible = false;
            } else {
                tx_ids.clear();
                tx_ids.shrink_to_fit();
            }

            for c in 0..col_count {
                merge_zone_map(&mut tablet_zone_maps[c], &zone_maps[c]);
                tablet_pre_aggregates[c].merge(&pre_aggregates[c]);
            }

            let min_pk = pk_keys.first().cloned().unwrap_or_default();
            let max_pk = pk_keys.last().cloned().unwrap_or_default();

            pages.push(ColdPaxPage {
                page_id: PageId((page_idx + 1) as u64),
                row_count,
                all_visible: page_all_visible,
                min_pk,
                max_pk,
                pk_keys,
                row_tx_ids: tx_ids,
                pk_bloom,
                columns,
                zone_maps,
                bloom_filters,
                pre_aggregates,
            });
        }

        Ok(Arc::new(Self {
            tablet_id,
            min_key,
            max_key,
            total_rows: live_indices.len(),
            all_visible: tablet_all_visible,
            pages,
            tablet_zone_maps,
            tablet_pre_aggregates,
        }))
    }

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
    total_cold_rows: usize,
    dead_count: usize,
    pub overlay: HotBTree,
}

impl ColdDeltaOverlay {
    pub fn new(total_cold_rows: usize) -> Self {
        Self {
            deleted_bits: vec![0u64; total_cold_rows.div_ceil(64)],
            total_cold_rows,
            dead_count: 0,
            overlay: HotBTree::new(),
        }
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

    pub fn repack_local(
        &self,
        cold: &ColdPaxTablet,
        schema: &TableSchema,
        min_active_tx: TxId,
    ) -> Result<Arc<ColdPaxTablet>> {
        if self.overlay.has_unresolved_intents() {
            return Err(ZenonError::TxConflict(
                "cannot repack cold tablet with unresolved overlay intents".into(),
            ));
        }

        let mut owned_rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> = Vec::with_capacity(
            cold.total_rows.saturating_sub(self.dead_count) + self.overlay.len(),
        );
        let mut tuple_buf = Vec::with_capacity(128);

        for (page_idx, page) in cold.pages.iter().enumerate() {
            let base = page_idx * PAX_PAGE_ROWS;
            for local_row in 0..page.row_count {
                let global_idx = base + local_row;
                if self.is_deleted(global_idx) {
                    continue;
                }
                tuple_buf.clear();
                page.encode_row_tuple(schema, local_row, &mut tuple_buf)?;
                owned_rows.push((
                    page.pk_keys[local_row].clone(),
                    RowVersionMeta {
                        tx_id: page.row_tx_id(local_row),
                        undo_ptr: 0,
                        deleted: false,
                        intent_tx: TxId(TX_ID_NONE),
                    },
                    tuple_buf.clone(),
                ));
            }
        }

        for (key, meta, payload) in self.overlay.scan_raw() {
            if !meta.deleted {
                owned_rows.push((key.to_vec(), *meta, payload.to_vec()));
            }
        }

        let refs: Vec<HotSealRow<'_>> = owned_rows
            .iter()
            .map(|(k, m, p)| HotSealRow {
                key: k.as_slice(),
                meta: *m,
                payload: p.as_slice(),
            })
            .collect();

        ColdPaxTablet::seal_from_hot(
            cold.tablet_id,
            schema,
            &refs,
            min_active_tx,
            cold.min_key.clone(),
            cold.max_key.clone(),
        )
    }
}

#[inline(always)]
fn set_null_bit(nulls: &mut [u64], row_idx: usize) {
    nulls[row_idx >> 6] |= 1u64 << (row_idx & 63);
}

fn record_column_stats(
    val: &Value,
    is_pk: bool,
    zm: &mut ZoneMap,
    bf: &mut BloomFilter64,
    agg: &mut PreAggregates,
) {
    match val {
        Value::Null => {
            zm.record_null();
            agg.add_null();
        }
        Value::Int32(n) => {
            let v = *n as i64;
            zm.record_i64(v);
            agg.add_i64(v);
            bf.insert_u64(v as u64);
        }
        Value::Int64(n) | Value::Timestamp(n) => {
            zm.record_i64(*n);
            agg.add_i64(*n);
            bf.insert_u64(*n as u64);
        }
        Value::Float64(f) => {
            zm.record_f64(*f);
            agg.add_f64(*f);
            if is_pk {
                bf.insert_u64(f.to_bits());
            }
        }
        Value::Bool(b) => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_u64(u64::from(*b));
            }
        }
        Value::Text(s) => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_u64(hash_bytes_u64(s.as_bytes()));
            }
        }
        Value::Bytes(b) | Value::Jsonb(b) => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_u64(hash_bytes_u64(b));
            }
        }
        Value::Uuid(u) | Value::Ulid(u) => {
            zm.record_bytes16(*u);
            agg.row_count += 1;
            bf.insert_bytes16(u);
        }
    }
}

fn merge_zone_map(dst: &mut ZoneMap, src: &ZoneMap) {
    dst.row_count += src.row_count;
    dst.null_count += src.null_count;
    if src.has_i64 {
        dst.has_i64 = true;
        dst.min_i64 = dst.min_i64.min(src.min_i64);
        dst.max_i64 = dst.max_i64.max(src.max_i64);
    }
    if src.has_f64 {
        dst.has_f64 = true;
        dst.min_f64 = dst.min_f64.min(src.min_f64);
        dst.max_f64 = dst.max_f64.max(src.max_f64);
    }
    if src.has_bytes16 {
        dst.has_bytes16 = true;
        if src.min_bytes16 < dst.min_bytes16 {
            dst.min_bytes16 = src.min_bytes16;
        }
        if src.max_bytes16 > dst.max_bytes16 {
            dst.max_bytes16 = src.max_bytes16;
        }
    }
}

#[inline]
fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64_slice(out: &mut Vec<u8>, vals: &[u64]) {
    write_u32(out, vals.len() as u32);
    for &v in vals {
        write_u64(out, v);
    }
}

pub(crate) fn write_bloom(out: &mut Vec<u8>, bf: &BloomFilter64) {
    for &w in &bf.words {
        write_u64(out, w);
    }
}

pub(crate) fn write_zone_map(out: &mut Vec<u8>, zm: &ZoneMap) {
    write_u32(out, zm.row_count);
    write_u32(out, zm.null_count);
    out.extend_from_slice(&zm.min_i64.to_le_bytes());
    out.extend_from_slice(&zm.max_i64.to_le_bytes());
    out.extend_from_slice(&zm.min_f64.to_le_bytes());
    out.extend_from_slice(&zm.max_f64.to_le_bytes());
    out.push(u8::from(zm.has_i64));
    out.push(u8::from(zm.has_f64));
    out.extend_from_slice(&zm.min_bytes16);
    out.extend_from_slice(&zm.max_bytes16);
    out.push(u8::from(zm.has_bytes16));
}

pub(crate) fn write_pre_agg(out: &mut Vec<u8>, agg: &PreAggregates) {
    write_u64(out, agg.row_count);
    write_u64(out, agg.null_count);
    out.extend_from_slice(&agg.sum_i128.to_le_bytes());
    out.extend_from_slice(&agg.sum_f64.to_le_bytes());
    out.extend_from_slice(&agg.min_i64.to_le_bytes());
    out.extend_from_slice(&agg.max_i64.to_le_bytes());
    out.extend_from_slice(&agg.min_f64.to_le_bytes());
    out.extend_from_slice(&agg.max_f64.to_le_bytes());
    out.push(u8::from(agg.has_i64));
    out.push(u8::from(agg.has_f64));
}

fn read_bytes<'a>(src: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| ZenonError::Corruption("pax decode length overflow".into()))?;
    if end > src.len() {
        return Err(ZenonError::Corruption(
            "truncated pax binary payload".into(),
        ));
    }
    let slice = &src[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(read_bytes(src, pos, 1)?[0])
}

fn read_u16(src: &[u8], pos: &mut usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        read_bytes(src, pos, 2)?.try_into().unwrap(),
    ))
}

fn read_u32(src: &[u8], pos: &mut usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        read_bytes(src, pos, 4)?.try_into().unwrap(),
    ))
}

fn read_u64(src: &[u8], pos: &mut usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        read_bytes(src, pos, 8)?.try_into().unwrap(),
    ))
}

fn read_u64_vec(src: &[u8], pos: &mut usize) -> Result<Vec<u64>> {
    let len = read_u32(src, pos)? as usize;
    let raw = read_bytes(src, pos, len * 8)?;
    let mut out = Vec::with_capacity(len);
    for &chunk in raw.as_chunks::<8>().0 {
        out.push(u64::from_le_bytes(chunk));
    }
    Ok(out)
}

pub(crate) fn read_bloom(src: &[u8], pos: &mut usize) -> Result<BloomFilter64> {
    let mut words = [0u64; 8];
    for w in &mut words {
        *w = read_u64(src, pos)?;
    }
    Ok(BloomFilter64 { words })
}

pub(crate) fn read_zone_map(src: &[u8], pos: &mut usize) -> Result<ZoneMap> {
    let row_count = read_u32(src, pos)?;
    let null_count = read_u32(src, pos)?;
    let min_i64 = i64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let max_i64 = i64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let min_f64 = f64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let max_f64 = f64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let has_i64 = read_u8(src, pos)? != 0;
    let has_f64 = read_u8(src, pos)? != 0;
    let min_bytes16: [u8; 16] = read_bytes(src, pos, 16)?.try_into().unwrap();
    let max_bytes16: [u8; 16] = read_bytes(src, pos, 16)?.try_into().unwrap();
    let has_bytes16 = read_u8(src, pos)? != 0;
    Ok(ZoneMap {
        row_count,
        null_count,
        min_i64,
        max_i64,
        min_f64,
        max_f64,
        has_i64,
        has_f64,
        min_bytes16,
        max_bytes16,
        has_bytes16,
    })
}

pub(crate) fn read_pre_agg(src: &[u8], pos: &mut usize) -> Result<PreAggregates> {
    let row_count = read_u64(src, pos)?;
    let null_count = read_u64(src, pos)?;
    let sum_i128 = i128::from_le_bytes(read_bytes(src, pos, 16)?.try_into().unwrap());
    let sum_f64 = f64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let min_i64 = i64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let max_i64 = i64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let min_f64 = f64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let max_f64 = f64::from_le_bytes(read_bytes(src, pos, 8)?.try_into().unwrap());
    let has_i64 = read_u8(src, pos)? != 0;
    let has_f64 = read_u8(src, pos)? != 0;
    Ok(PreAggregates {
        row_count,
        null_count,
        sum_i128,
        sum_f64,
        min_i64,
        max_i64,
        min_f64,
        max_f64,
        has_i64,
        has_f64,
    })
}
