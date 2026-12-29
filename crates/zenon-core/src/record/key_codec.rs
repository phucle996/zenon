use crate::datum::decimal::{dec128_to_i128, i128_to_dec128};
use crate::datum::value::Value;
use crate::error::{Result, ZenonError};
use crate::ids::BucketId;
use super::schema::{ColType, TableSchema};

#[inline]
pub fn hash_partition_bucket(key_bytes: &[u8], bucket_count: u16) -> BucketId {
    BucketId(crate::shard_for_bytes(key_bytes, bucket_count))
}

#[inline(always)]
pub const fn col_type_key_tag(col_type: ColType) -> u8 {
    match col_type {
        ColType::Bool => 0x01,
        ColType::Int32 => 0x02,
        ColType::Int64 | ColType::Timestamp => 0x03,
        ColType::Float64 => 0x04,
        ColType::Text => 0x05,
        ColType::Bytes | ColType::Jsonb => 0x06,
        ColType::Uuid => 0x07,
        ColType::Ulid => 0x08,
        ColType::Decimal64(_) => 0x09,
        ColType::Decimal128(_) => 0x0A,
    }
}

#[inline(always)]
fn push_escaped_bytes(src: &[u8], out: &mut Vec<u8>) {
    for &b in src {
        if b == 0 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
}

#[inline]
pub fn encode_single_key_into(v: &Value, desc: bool, out: &mut Vec<u8>) {
    let start = out.len();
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
            push_escaped_bytes(s.as_bytes(), out);
            out.push(0x00);
            out.push(0x00);
        }
        Value::Bytes(b) | Value::Jsonb(b) => {
            out.push(0x06);
            push_escaped_bytes(b, out);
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
        Value::Decimal64 { val, .. } => {
            out.push(0x09);
            let ordered = (*val as u64) ^ 0x8000_0000_0000_0000;
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        Value::Decimal128 { raw, .. } => {
            out.push(0x0A);
            let ordered = (dec128_to_i128(*raw) as u128) ^ (1u128 << 127);
            out.extend_from_slice(&ordered.to_be_bytes());
        }
    }
    if desc {
        for b in &mut out[start..] {
            *b = !*b;
        }
    }
}

pub fn encode_key_into(values: &[Value], out: &mut Vec<u8>) {
    for v in values {
        encode_single_key_into(v, false, out);
    }
}

pub fn encode_index_key_into(values: &[Value], col_desc: &[bool], out: &mut Vec<u8>) {
    for (i, v) in values.iter().enumerate() {
        let desc = col_desc.get(i).copied().unwrap_or(false);
        encode_single_key_into(v, desc, out);
    }
}

pub fn extract_index_key_bytes(cols: &[u16], col_desc: &[bool], row: &[Value]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(cols.len() * 10);
    let mut has_null = false;
    for (i, &c) in cols.iter().enumerate() {
        let v = &row[c as usize];
        if v.is_null() {
            has_null = true;
        }
        let desc = col_desc.get(i).copied().unwrap_or(false);
        encode_single_key_into(v, desc, &mut out);
    }
    (out, has_null)
}

pub fn next_prefix_bytes(prefix: &[u8]) -> Option<Vec<u8>> {
    let pos = prefix.iter().rposition(|&b| b < 0xFF)?;
    let mut next = Vec::with_capacity(pos + 1);
    next.extend_from_slice(&prefix[..=pos]);
    next[pos] += 1;
    Some(next)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRangeBound {
    pub value: Value,
    pub inclusive: bool,
}

pub fn encode_like_prefix_bounds(
    prefix_eq: &[u8],
    literal_prefix: &str,
    desc: bool,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut lo = Vec::with_capacity(prefix_eq.len() + 1 + literal_prefix.len());
    lo.extend_from_slice(prefix_eq);
    let start = lo.len();
    lo.push(0x05);
    push_escaped_bytes(literal_prefix.as_bytes(), &mut lo);
    if desc {
        for b in &mut lo[start..] {
            *b = !*b;
        }
    }
    let hi = next_prefix_bytes(&lo);
    (lo, hi)
}

pub fn encode_index_range_bounds(
    prefix_eq: &[Value],
    range_col_type: Option<ColType>,
    lower: Option<&IndexRangeBound>,
    upper: Option<&IndexRangeBound>,
    col_desc: &[bool],
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if prefix_eq.iter().any(Value::is_null) {
        return None;
    }
    if lower.is_some_and(|b| b.value.is_null()) || upper.is_some_and(|b| b.value.is_null()) {
        return None;
    }
    let mut base = Vec::with_capacity(prefix_eq.len() * 10 + 16);
    encode_index_key_into(prefix_eq, col_desc, &mut base);

    let Some(ty) = range_col_type else {
        if base.is_empty() {
            return Some((Vec::new(), None));
        }
        let hi = next_prefix_bytes(&base);
        return Some((base, hi));
    };

    let desc = col_desc.get(prefix_eq.len()).copied().unwrap_or(false);
    let (lo, hi) = if !desc {
        let lo = match lower {
            Some(lb) => {
                let mut v = base.clone();
                encode_single_key_into(&lb.value, false, &mut v);
                if lb.inclusive {
                    v
                } else {
                    next_prefix_bytes(&v)?
                }
            }
            None => {
                let mut v = base.clone();
                v.push(col_type_key_tag(ty));
                v
            }
        };
        let hi = match upper {
            Some(ub) => {
                encode_single_key_into(&ub.value, false, &mut base);
                if ub.inclusive {
                    next_prefix_bytes(&base)
                } else {
                    Some(base)
                }
            }
            None => {
                if base.is_empty() {
                    None
                } else {
                    next_prefix_bytes(&base)
                }
            }
        };
        (lo, hi)
    } else {
        let lo = match upper {
            Some(ub) => {
                let mut v = base.clone();
                encode_single_key_into(&ub.value, true, &mut v);
                if ub.inclusive {
                    v
                } else {
                    next_prefix_bytes(&v)?
                }
            }
            None => {
                let mut v = base.clone();
                v.push(!col_type_key_tag(ty));
                v
            }
        };
        let hi = match lower {
            Some(lb) => {
                encode_single_key_into(&lb.value, true, &mut base);
                if lb.inclusive {
                    next_prefix_bytes(&base)
                } else {
                    Some(base)
                }
            }
            None => {
                base.push(0xFF);
                Some(base)
            }
        };
        (lo, hi)
    };

    if let Some(ref h) = hi
        && lo.as_slice() >= h.as_slice()
    {
        return None;
    }
    Some((lo, hi))
}

#[inline(always)]
pub fn pack_be_u64_prefix(bytes: &[u8]) -> u64 {
    if let Some((head, _)) = bytes.split_first_chunk::<8>() {
        return u64::from_be_bytes(*head);
    }
    let mut v = 0u64;
    let mut off = 0usize;
    if let Some((c, _)) = bytes.split_first_chunk::<4>() {
        v |= (u32::from_be_bytes(*c) as u64) << 32;
        off = 4;
    }
    if let Some(rest) = bytes.get(off..)
        && let Some((c, _)) = rest.split_first_chunk::<2>()
    {
        v |= (u16::from_be_bytes(*c) as u64) << (48 - (off as u32) * 8);
        off += 2;
    }
    if let Some(&b) = bytes.get(off) {
        v |= (b as u64) << (56 - (off as u32) * 8);
    }
    v
}

pub fn derive_part_key_from_pk(
    schema: &TableSchema,
    pk_values: &[Value],
    pk_bytes: &[u8],
) -> Option<Vec<u8>> {
    if schema.pure_range {
        return Some(Vec::new());
    }
    if schema.layout.partition_cols == schema.layout.pk_cols {
        return Some(pk_bytes.to_vec());
    }
    let mut out = Vec::with_capacity(schema.layout.partition_cols.len() * 9);
    for &pcol in &schema.layout.partition_cols {
        let pos = schema.layout.pk_cols.iter().position(|&c| c == pcol)?;
        let v = pk_values.get(pos)?;
        encode_single_key_into(v, false, &mut out);
    }
    Some(out)
}

pub fn encode_row_cols_key_into(cols: &[u16], row: &[Value], out: &mut Vec<u8>) {
    out.clear();
    for &c in cols {
        match row.get(c as usize) {
            Some(v) => encode_single_key_into(v, false, out),
            None => out.push(0x00),
        }
    }
}

pub fn derive_part_bytes_from_row(schema: &TableSchema, pk_bytes: &[u8], row: &[Value]) -> Vec<u8> {
    if schema.pure_range {
        return Vec::new();
    }
    if schema.layout.partition_cols == schema.layout.pk_cols {
        return pk_bytes.to_vec();
    }
    let mut out = Vec::with_capacity(schema.layout.partition_cols.len() * 9);
    encode_row_cols_key_into(&schema.layout.partition_cols, row, &mut out);
    out
}

struct SplitKeyCursor<'a> {
    prefix: &'a [u8],
    suffix: &'a [u8],
    pos: usize,
}

impl<'a> SplitKeyCursor<'a> {
    #[inline(always)]
    fn new(prefix: &'a [u8], suffix: &'a [u8]) -> Self {
        Self {
            prefix,
            suffix,
            pos: 0,
        }
    }

    #[inline(always)]
    fn next_byte(&mut self, desc: bool) -> Result<u8> {
        let p = self.pos;
        let b = if p < self.prefix.len() {
            self.prefix[p]
        } else {
            let sp = p - self.prefix.len();
            *self
                .suffix
                .get(sp)
                .ok_or_else(|| ZenonError::Corruption("truncated encoded index key".into()))?
        };
        self.pos = p + 1;
        Ok(if desc { !b } else { b })
    }

    #[inline(always)]
    fn read_fixed<const N: usize>(&mut self, desc: bool) -> Result<[u8; N]> {
        let mut buf = [0u8; N];
        let p = self.pos;
        let plen = self.prefix.len();
        if !desc && p >= plen {
            let sp = p - plen;
            let end = sp
                .checked_add(N)
                .ok_or_else(|| ZenonError::Corruption("encoded key offset overflow".into()))?;
            let src = self
                .suffix
                .get(sp..end)
                .ok_or_else(|| ZenonError::Corruption("truncated encoded index key".into()))?;
            buf.copy_from_slice(src);
            self.pos = p + N;
            return Ok(buf);
        }
        if !desc
            && let Some(end) = p.checked_add(N)
            && let Some(src) = self.prefix.get(p..end)
        {
            buf.copy_from_slice(src);
            self.pos = end;
            return Ok(buf);
        }
        for slot in &mut buf {
            *slot = self.next_byte(desc)?;
        }
        Ok(buf)
    }

    #[inline(always)]
    fn skip(&mut self, n: usize) -> Result<()> {
        let total = self.prefix.len() + self.suffix.len();
        let next = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ZenonError::Corruption("encoded key skip overflow".into()))?;
        if next > total {
            return Err(ZenonError::Corruption("truncated encoded index key".into()));
        }
        self.pos = next;
        Ok(())
    }

    fn skip_escaped(&mut self, desc: bool) -> Result<()> {
        loop {
            let b = self.next_byte(desc)?;
            if b == 0x00 {
                let esc = self.next_byte(desc)?;
                if esc == 0x00 {
                    return Ok(());
                }
                if esc != 0xFF {
                    return Err(ZenonError::Corruption("invalid escaped key sequence".into()));
                }
            }
        }
    }

    fn read_escaped(&mut self, desc: bool) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let b = self.next_byte(desc)?;
            if b == 0x00 {
                let esc = self.next_byte(desc)?;
                if esc == 0x00 {
                    return Ok(out);
                }
                if esc != 0xFF {
                    return Err(ZenonError::Corruption("invalid escaped key sequence".into()));
                }
                out.push(0x00);
            } else {
                out.push(b);
            }
        }
    }
}

#[inline]
pub fn decode_split_key_cols_into(
    schema: &TableSchema,
    prefix: &[u8],
    suffix: &[u8],
    cols: &[u16],
    col_desc: &[bool],
    need_mask: u64,
    out: &mut [Value],
) -> Result<()> {
    let mut remaining = need_mask;
    if remaining == 0 {
        return Ok(());
    }
    let mut cur = SplitKeyCursor::new(prefix, suffix);
    for (i, &col_idx) in cols.iter().enumerate() {
        let desc = col_desc.get(i).copied().unwrap_or(false);
        let bit = if col_idx < 64 { 1u64 << col_idx } else { 0 };
        let wanted = (remaining & bit) != 0;
        let tag = cur.next_byte(desc)?;
        if !wanted {
            match tag {
                0x00 => {}
                0x01 => cur.skip(1)?,
                0x02 => cur.skip(4)?,
                0x03 | 0x04 | 0x09 => cur.skip(8)?,
                0x05 | 0x06 => cur.skip_escaped(desc)?,
                0x07 | 0x08 | 0x0A => cur.skip(16)?,
                _ => {
                    return Err(ZenonError::Corruption("unknown encoded key tag".into()));
                }
            }
            continue;
        }
        let col_type = schema
            .cols
            .get(col_idx as usize)
            .ok_or_else(|| ZenonError::Corruption("index col out of schema bounds".into()))?
            .col_type;
        let val = match tag {
            0x00 => Value::Null,
            0x01 => Value::Bool(cur.next_byte(desc)? != 0),
            0x02 => {
                let ordered = u32::from_be_bytes(cur.read_fixed::<4>(desc)?);
                Value::Int32((ordered ^ 0x8000_0000) as i32)
            }
            0x03 => {
                let ordered = u64::from_be_bytes(cur.read_fixed::<8>(desc)?);
                let n = (ordered ^ 0x8000_0000_0000_0000) as i64;
                if col_type == ColType::Timestamp {
                    Value::Timestamp(n)
                } else {
                    Value::Int64(n)
                }
            }
            0x04 => {
                let ordered = u64::from_be_bytes(cur.read_fixed::<8>(desc)?);
                let bits = if (ordered & 0x8000_0000_0000_0000) != 0 {
                    ordered ^ 0x8000_0000_0000_0000
                } else {
                    !ordered
                };
                Value::Float64(f64::from_bits(bits))
            }
            0x05 => {
                let bytes = cur.read_escaped(desc)?;
                let s = String::from_utf8(bytes)
                    .map_err(|_| ZenonError::Corruption("invalid utf8 in index key".into()))?;
                Value::Text(s)
            }
            0x06 => {
                let bytes = cur.read_escaped(desc)?;
                if col_type == ColType::Jsonb {
                    Value::Jsonb(bytes)
                } else {
                    Value::Bytes(bytes)
                }
            }
            0x07 => Value::Uuid(cur.read_fixed::<16>(desc)?),
            0x08 => Value::Ulid(cur.read_fixed::<16>(desc)?),
            0x09 => {
                let ordered = u64::from_be_bytes(cur.read_fixed::<8>(desc)?);
                let val = (ordered ^ 0x8000_0000_0000_0000) as i64;
                let scale = match col_type {
                    ColType::Decimal64(s) => s,
                    _ => {
                        return Err(ZenonError::Corruption(
                            "decimal64 tag on non-decimal64 col".into(),
                        ));
                    }
                };
                Value::Decimal64 { val, scale }
            }
            0x0A => {
                let ordered = u128::from_be_bytes(cur.read_fixed::<16>(desc)?);
                let raw = i128_to_dec128((ordered ^ (1u128 << 127)) as i128);
                let scale = match col_type {
                    ColType::Decimal128(s) => s,
                    _ => {
                        return Err(ZenonError::Corruption(
                            "decimal128 tag on non-decimal128 col".into(),
                        ));
                    }
                };
                Value::Decimal128 { raw, scale }
            }
            _ => {
                return Err(ZenonError::Corruption("unknown encoded key tag".into()));
            }
        };
        if let Some(slot) = out.get_mut(col_idx as usize) {
            *slot = val;
        }
        remaining &= !bit;
        if remaining == 0 {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{DbId, TableId, TenantId};
    use crate::record::schema::{ColDef, PartitionSpec};

    #[test]
    fn split_key_decode_roundtrip() {
        let cols = vec![
            ColDef::new("b", ColType::Bool, true),
            ColDef::new("i32", ColType::Int32, true),
            ColDef::new("i64", ColType::Int64, true),
            ColDef::new("ts", ColType::Timestamp, true),
            ColDef::new("f", ColType::Float64, true),
            ColDef::new("txt", ColType::Text, true),
            ColDef::new("bin", ColType::Bytes, true),
            ColDef::new("js", ColType::Jsonb, true),
            ColDef::new("u", ColType::Uuid, true),
            ColDef::new("l", ColType::Ulid, true),
            ColDef::new("d64", ColType::Decimal64(2), true),
            ColDef::new("d128", ColType::Decimal128(4), true),
            ColDef::new("n", ColType::Int64, true),
        ];
        let schema = TableSchema::new(
            TableId(1),
            TenantId(1),
            DbId(1),
            "t".into(),
            cols,
            vec![2],
            PartitionSpec::hash(vec![2], 16),
        );
        let row = vec![
            Value::Bool(true),
            Value::Int32(-42),
            Value::Int64(-9_000_000_000),
            Value::Timestamp(1_740_000_000_123),
            Value::Float64(-3.25),
            Value::Text("a\0b\0".into()),
            Value::Bytes(vec![0, 1, 0, 255]),
            Value::Jsonb(b"{\"k\":1}".to_vec()),
            Value::Uuid([7u8; 16]),
            Value::Ulid([9u8; 16]),
            Value::Decimal64 {
                val: -12345,
                scale: 2,
            },
            Value::Decimal128 {
                raw: i128_to_dec128(-987_654_321_000),
                scale: 4,
            },
            Value::Null,
        ];
        let idx_cols: Vec<u16> = (0..row.len() as u16).collect();
        for desc_flag in [false, true] {
            let desc: Vec<bool> = idx_cols.iter().map(|i| desc_flag ^ (i % 2 == 1)).collect();
            let (enc, _) = extract_index_key_bytes(&idx_cols, &desc, &row);
            for split in [0, 1, 7, enc.len() / 2, enc.len()] {
                let mut out = vec![Value::Null; row.len()];
                let full_mask = (1u64 << row.len()) - 1;
                decode_split_key_cols_into(
                    &schema,
                    &enc[..split],
                    &enc[split..],
                    &idx_cols,
                    &desc,
                    full_mask,
                    &mut out,
                )
                .unwrap();
                assert_eq!(out, row);
            }
            let mut partial = vec![Value::Null; row.len()];
            let mask = (1u64 << 2) | (1u64 << 5) | (1u64 << 11);
            decode_split_key_cols_into(&schema, &[], &enc, &idx_cols, &desc, mask, &mut partial)
                .unwrap();
            assert_eq!(partial[2], row[2]);
            assert_eq!(partial[5], row[5]);
            assert_eq!(partial[11], row[11]);
            assert_eq!(partial[0], Value::Null);
        }
    }
}
