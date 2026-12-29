use zenon_core::{Lsn, PAGE_SIZE, PageId, Result, TabletId, TxId, ZenonError};

use super::stats::{BloomFilter64, PreAggregates, ZoneMap};
use crate::buffer::{
    PAGE_FLAG_ALL_VISIBLE, PAGE_HEADER_SIZE, PAGE_PAYLOAD_MAX, PageHeader, PageKind, seal_checksum,
    verify_checksum,
};

use super::{ColdPaxPage, PaxColumn};

const PAX_BIN_MAGIC: u32 = 0x5A50_4158;
const PAX_BIN_VERSION: u8 = 1;

impl PaxColumn {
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

impl ColdPaxPage {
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

        for k in self.iter_pk_keys() {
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

        let mut pk_offsets = Vec::with_capacity(row_count + 1);
        pk_offsets.push(0u32);
        let mut pk_data = Vec::with_capacity(row_count * 12);
        for _ in 0..row_count {
            let klen = read_u32(src, &mut pos)? as usize;
            pk_data.extend_from_slice(read_bytes(src, &mut pos, klen)?);
            pk_offsets.push(pk_data.len() as u32);
        }
        let min_pk = if row_count > 0 {
            pk_data[pk_offsets[0] as usize..pk_offsets[1] as usize].to_vec()
        } else {
            Vec::new()
        };
        let max_pk = if row_count > 0 {
            pk_data[pk_offsets[row_count - 1] as usize..pk_offsets[row_count] as usize].to_vec()
        } else {
            Vec::new()
        };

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
            pk_offsets,
            pk_data,
            row_tx_ids,
            pk_bloom,
            columns,
            zone_maps,
            bloom_filters,
            pre_aggregates,
        })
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
