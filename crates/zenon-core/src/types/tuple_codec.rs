use super::decimal::dec128_to_i128;
use super::error::{Result, ZenonError};
use super::schema::{ColType, TableSchema};
use super::value::Value;

#[inline(always)]
fn read_array<const N: usize>(raw: &[u8], pos: usize) -> Result<[u8; N]> {
    let slice = raw
        .get(pos..pos + N)
        .ok_or_else(|| ZenonError::Corruption("truncated tuple payload".into()))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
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
                (ColType::Decimal64(s), Value::Decimal64 { val, scale }) => {
                    let v = super::decimal::rescale_i64(*val, *scale, s)?;
                    out[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
                }
                (ColType::Decimal128(s), Value::Decimal128 { raw, scale }) => {
                    let v = super::decimal::rescale_i128(dec128_to_i128(*raw), *scale, s)?;
                    out[pos..pos + 16].copy_from_slice(&v.to_le_bytes());
                }
                (ColType::Decimal128(s), Value::Decimal64 { val, scale }) => {
                    let v = super::decimal::rescale_i128(*val as i128, *scale, s)?;
                    out[pos..pos + 16].copy_from_slice(&v.to_le_bytes());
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

#[inline(never)]
fn decode_var_col(
    raw: &[u8],
    fixed_len: usize,
    col: &super::schema::ColDef,
) -> Result<Value> {
    let dir_pos = fixed_len + (col.var_slot as usize) * 4;
    let rel_off = u32::from_le_bytes(read_array::<4>(raw, dir_pos)?) as usize;
    let len = u32::from_le_bytes(read_array::<4>(raw, rel_off)?) as usize;
    let payload_start = rel_off
        .checked_add(4)
        .ok_or_else(|| ZenonError::Corruption("corrupt var column offset".into()))?;
    let end = payload_start
        .checked_add(len)
        .ok_or_else(|| ZenonError::Corruption("corrupt var column length".into()))?;
    let slice = raw
        .get(payload_start..end)
        .ok_or_else(|| ZenonError::Corruption("corrupt var column length".into()))?;
    match col.col_type {
        ColType::Text => Ok(Value::Text(
            std::str::from_utf8(slice)
                .map_err(|_| ZenonError::Corruption("invalid utf8".into()))?
                .to_string(),
        )),
        ColType::Bytes => Ok(Value::Bytes(slice.to_vec())),
        ColType::Jsonb => Ok(Value::Jsonb(slice.to_vec())),
        _ => Err(ZenonError::Corruption(
            "unexpected fixed type in var slot".into(),
        )),
    }
}

#[inline(always)]
fn decode_col_value(
    raw: &[u8],
    fixed_len: usize,
    idx: usize,
    col: &super::schema::ColDef,
) -> Result<Value> {
    let null_byte = raw
        .get(idx >> 3)
        .ok_or_else(|| ZenonError::Corruption("truncated null bitmap".into()))?;
    if (*null_byte & (1u8 << (idx & 7))) != 0 {
        return Ok(Value::Null);
    }
    if col.fixed_offset != u16::MAX {
        let pos = col.fixed_offset as usize;
        let v = match col.col_type {
            ColType::Bool => Value::Bool(read_array::<1>(raw, pos)?[0] != 0),
            ColType::Int32 => Value::Int32(i32::from_le_bytes(read_array::<4>(raw, pos)?)),
            ColType::Int64 => Value::Int64(i64::from_le_bytes(read_array::<8>(raw, pos)?)),
            ColType::Float64 => Value::Float64(f64::from_le_bytes(read_array::<8>(raw, pos)?)),
            ColType::Timestamp => Value::Timestamp(i64::from_le_bytes(read_array::<8>(raw, pos)?)),
            ColType::Uuid => Value::Uuid(read_array::<16>(raw, pos)?),
            ColType::Ulid => Value::Ulid(read_array::<16>(raw, pos)?),
            ColType::Decimal64(scale) => Value::Decimal64 {
                val: i64::from_le_bytes(read_array::<8>(raw, pos)?),
                scale,
            },
            ColType::Decimal128(scale) => Value::Decimal128 {
                raw: read_array::<16>(raw, pos)?,
                scale,
            },
            _ => {
                return Err(ZenonError::Corruption(
                    "unexpected var type in fixed slot".into(),
                ));
            }
        };
        return Ok(v);
    }
    decode_var_col(raw, fixed_len, col)
}

#[cold]
#[inline(never)]
fn resize_out_nulls_cold(out: &mut Vec<Value>, col_count: usize) {
    out.clear();
    out.resize(col_count, Value::Null);
}

#[inline(never)]
fn decode_tuple_full_into(
    schema: &TableSchema,
    raw: &[u8],
    fixed_len: usize,
    out: &mut Vec<Value>,
) -> Result<()> {
    let col_count = schema.cols.len();
    if out.len() != col_count {
        out.clear();
        if out.capacity() < col_count {
            out.reserve(col_count);
        }
        for (idx, col) in schema.cols.iter().enumerate() {
            out.push(decode_col_value(raw, fixed_len, idx, col)?);
        }
        return Ok(());
    }
    for (idx, (col, slot)) in schema.cols.iter().zip(out.iter_mut()).enumerate() {
        *slot = decode_col_value(raw, fixed_len, idx, col)?;
    }
    Ok(())
}

pub fn decode_tuple_mask_into(
    schema: &TableSchema,
    raw: &[u8],
    col_mask: u64,
    out: &mut Vec<Value>,
) -> Result<()> {
    let fixed_len = schema.layout.fixed_region_bytes as usize;
    let var_dir_len = (schema.layout.var_count as usize) * 4;
    if raw.len() < fixed_len + var_dir_len {
        return Err(ZenonError::Corruption("truncated tuple payload".into()));
    }
    let col_count = schema.cols.len();
    if col_mask == u64::MAX || col_count > 64 {
        return decode_tuple_full_into(schema, raw, fixed_len, out);
    }
    if out.len() != col_count {
        resize_out_nulls_cold(out, col_count);
    }
    let valid_bits = if col_count == 64 {
        u64::MAX
    } else {
        (1u64 << col_count) - 1
    };
    let mut bits = col_mask & valid_bits;
    while bits != 0 {
        let idx = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let (Some(col), Some(slot)) = (schema.cols.get(idx), out.get_mut(idx)) else {
            break;
        };
        *slot = decode_col_value(raw, fixed_len, idx, col)?;
    }
    Ok(())
}

#[inline]
pub fn decode_tuple_projected(
    schema: &TableSchema,
    raw: &[u8],
    col_mask: u64,
) -> Result<Vec<Value>> {
    let mut vals = Vec::with_capacity(schema.cols.len());
    decode_tuple_mask_into(schema, raw, col_mask, &mut vals)?;
    Ok(vals)
}

#[inline]
pub fn decode_tuple(schema: &TableSchema, raw: &[u8]) -> Result<Vec<Value>> {
    decode_tuple_projected(schema, raw, u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::auto_id::AutoIdKind;
    use crate::types::ids::{DbId, TableId, TenantId};
    use crate::types::key_codec::{
        IndexRangeBound, encode_index_key_into, encode_index_range_bounds, encode_key_into,
        encode_like_prefix_bounds,
    };
    use crate::types::schema::{
        ColDef, IndexPredAtom, IndexPredOp, PartitionSpec, eval_index_predicate,
    };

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
            PartitionSpec::hash(vec![0], 64),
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

    #[test]
    fn ordered_index_bounds_and_desc() {
        let mut ka = Vec::new();
        let mut kb = Vec::new();
        let mut kn = Vec::new();
        encode_index_key_into(&[Value::Int64(1), Value::Int64(10)], &[false, true], &mut ka);
        encode_index_key_into(&[Value::Int64(1), Value::Int64(50)], &[false, true], &mut kb);
        encode_index_key_into(&[Value::Int64(1), Value::Null], &[false, true], &mut kn);
        assert!(kb < ka);
        assert!(ka < kn);

        let (lo, hi) = encode_index_range_bounds(
            &[Value::Int64(1)],
            Some(ColType::Int64),
            None,
            Some(&IndexRangeBound {
                value: Value::Int64(40),
                inclusive: false,
            }),
            &[false, true],
        )
        .unwrap();
        assert!(ka >= lo && hi.as_ref().is_none_or(|h| ka < *h));
        assert!(kb < lo);
        assert!(hi.as_ref().is_some_and(|h| kn >= *h));

        let mut base = Vec::new();
        encode_index_key_into(&[Value::Int64(1)], &[false], &mut base);
        let (llo, lhi) = encode_like_prefix_bounds(&base, "abc", false);
        let mut s_match = Vec::new();
        let mut s_miss = Vec::new();
        encode_index_key_into(
            &[Value::Int64(1), Value::Text("abcd".into())],
            &[false, false],
            &mut s_match,
        );
        encode_index_key_into(
            &[Value::Int64(1), Value::Text("abd".into())],
            &[false, false],
            &mut s_miss,
        );
        assert!(s_match >= llo && lhi.as_ref().is_none_or(|h| s_match < *h));
        assert!(lhi.as_ref().is_some_and(|h| s_miss >= *h));

        let pred = vec![
            IndexPredAtom {
                col: 0,
                op: IndexPredOp::Eq(Value::Bool(true)),
            },
            IndexPredAtom {
                col: 1,
                op: IndexPredOp::IsNull,
            },
        ];
        assert!(eval_index_predicate(&pred, &[Value::Bool(true), Value::Null]));
        assert!(!eval_index_predicate(&pred, &[Value::Bool(true), Value::Int64(1)]));
        assert!(!eval_index_predicate(&pred, &[Value::Bool(false), Value::Null]));
    }
}
