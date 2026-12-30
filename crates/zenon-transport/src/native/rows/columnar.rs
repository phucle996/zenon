use zenon_core::{ColType, Result, Value, ZenonError};

use super::{
    WireColDesc, WireColType, WireValue, col_type_to_wire, decode_col_descs_slice,
    decode_typed_value, encode_core_value, encode_typed_value, err_corruption, err_invalid_arg,
    parse_chunk_meta, take_slice, write_col_desc,
};

const ZERO_PAD: [u8; 17] = [0u8; 17];

fn encode_columnar_chunk_generic<C, V>(
    cols: &[C],
    col_meta: impl Fn(&C) -> (&str, WireColType),
    rows: &[Vec<V>],
    is_null: impl Fn(&V) -> bool,
    encode_val: impl Fn(WireColType, &V, &mut Vec<u8>) -> Result<()>,
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let col_count =
        u16::try_from(cols.len()).map_err(|_| err_invalid_arg("column count exceeds u16::MAX"))?;
    let row_count =
        u32::try_from(rows.len()).map_err(|_| err_invalid_arg("row count exceeds u32::MAX"))?;

    for row in rows {
        if row.len() != cols.len() {
            return Err(ZenonError::InvalidArg(format!(
                "row width {} does not match schema width {}",
                row.len(),
                cols.len()
            )));
        }
    }

    out.extend_from_slice(&col_count.to_le_bytes());
    out.extend_from_slice(&row_count.to_le_bytes());
    out.push(u8::from(include_schema));
    if include_schema {
        for col in cols {
            let (name, col_type) = col_meta(col);
            write_col_desc(name, col_type, out)?;
        }
    }

    let bitmap_len = rows.len().div_ceil(8);
    for (c, col) in cols.iter().enumerate() {
        out.reserve(bitmap_len);
        for chunk in rows.chunks(8) {
            let mut mask = 0u8;
            for (bit, row) in chunk.iter().enumerate() {
                if let Some(cell) = row.get(c)
                    && is_null(cell)
                {
                    mask |= 1u8 << bit;
                }
            }
            out.push(mask);
        }

        let (_, wire_ty) = col_meta(col);
        match wire_ty {
            WireColType::Null => {
                for row in rows {
                    if let Some(cell) = row.get(c)
                        && !is_null(cell)
                    {
                        return Err(err_invalid_arg("non-null value in WireColType::Null column"));
                    }
                }
            }
            WireColType::Text | WireColType::Bytes => {
                for row in rows {
                    if let Some(cell) = row.get(c)
                        && !is_null(cell)
                    {
                        encode_val(wire_ty, cell, out)?;
                    }
                }
            }
            _ => {
                let fixed = wire_ty.fixed_wire_size();
                let pad = ZERO_PAD.get(..fixed).unwrap_or(&ZERO_PAD);
                out.reserve(rows.len().saturating_mul(fixed));
                for row in rows {
                    let Some(cell) = row.get(c) else {
                        return Err(err_invalid_arg("row width does not match schema width"));
                    };
                    if is_null(cell) {
                        out.extend_from_slice(pad);
                    } else {
                        encode_val(wire_ty, cell, out)?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn encode_columnar_chunk(
    cols: &[WireColDesc],
    rows: &[Vec<WireValue>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    encode_columnar_chunk_generic(
        cols,
        |c| (c.name.as_str(), c.col_type),
        rows,
        |v| matches!(v, WireValue::Null),
        encode_typed_value,
        include_schema,
        out,
    )
}

pub fn encode_columnar_chunk_values<C>(
    cols: &[C],
    col_meta: impl Fn(&C) -> (&str, ColType),
    rows: &[Vec<Value>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    encode_columnar_chunk_generic(
        cols,
        |c| {
            let (name, ty) = col_meta(c);
            (name, col_type_to_wire(ty))
        },
        rows,
        |v| matches!(v, Value::Null),
        encode_core_value,
        include_schema,
        out,
    )
}

#[inline]
fn decode_fixed_column<const N: usize>(
    rest: &mut &[u8],
    bitmap: &[u8],
    rows: &mut [Vec<WireValue>],
    overflow_msg: &'static str,
    trunc_msg: &'static str,
    decode_elem: impl Fn([u8; N]) -> WireValue,
) -> Result<()> {
    let byte_len = rows
        .len()
        .checked_mul(N)
        .ok_or_else(|| err_corruption(overflow_msg))?;
    let data = take_slice(rest, byte_len, trunc_msg)?;
    let (elems, _) = data.as_chunks::<N>();
    for ((&mask, row_chunk), elem_chunk) in bitmap
        .iter()
        .zip(rows.chunks_mut(8))
        .zip(elems.chunks(8))
    {
        for ((bit, row), &elem) in row_chunk.iter_mut().enumerate().zip(elem_chunk.iter()) {
            if (mask & (1u8 << bit)) != 0 {
                row.push(WireValue::Null);
            } else {
                row.push(decode_elem(elem));
            }
        }
    }
    Ok(())
}

pub fn decode_columnar_chunk(
    payload: &[u8],
    schema_hint: Option<&[WireColDesc]>,
) -> Result<(Vec<WireColDesc>, Vec<Vec<WireValue>>)> {
    let (col_count, row_count, include_schema) = parse_chunk_meta(payload)
        .ok_or_else(|| err_corruption("truncated or invalid znw1 chunk header"))?;
    let Some((_, mut rest)) = payload.split_at_checked(7) else {
        return Err(err_corruption("truncated or invalid znw1 chunk header"));
    };
    let col_count = col_count as usize;
    let row_count = row_count as usize;

    let cols = if include_schema {
        decode_col_descs_slice(&mut rest, col_count)?
    } else if col_count == 0 {
        Vec::new()
    } else {
        let hint = schema_hint
            .ok_or_else(|| err_invalid_arg("schema_hint required for schemaless chunk"))?;
        if hint.len() != col_count {
            return Err(ZenonError::InvalidArg(format!(
                "schema_hint width {} does not match chunk width {col_count}",
                hint.len()
            )));
        }
        hint.to_vec()
    };

    const MAX_COLUMNAR_CELLS: usize = 262_144;

    let bitmap_len = row_count.div_ceil(8);
    if col_count == 0 && row_count > 0 {
        return Err(err_corruption("non-zero rows with zero columns"));
    }
    let total_cells = row_count
        .checked_mul(col_count)
        .ok_or_else(|| err_corruption("columnar chunk cell count overflow"))?;
    if total_cells > MAX_COLUMNAR_CELLS {
        return Err(err_corruption("columnar chunk exceeds max cell count"));
    }
    let mut min_bytes = 0usize;
    for col in &cols {
        let fixed = col.col_type.fixed_wire_size();
        let col_min = row_count
            .checked_mul(fixed)
            .and_then(|v| v.checked_add(bitmap_len))
            .ok_or_else(|| err_corruption("columnar chunk size overflow"))?;
        min_bytes = min_bytes
            .checked_add(col_min)
            .ok_or_else(|| err_corruption("columnar chunk size overflow"))?;
    }
    if rest.len() < min_bytes {
        return Err(err_corruption("truncated columnar chunk data"));
    }

    let mut rows: Vec<Vec<WireValue>> = (0..row_count)
        .map(|_| Vec::with_capacity(col_count))
        .collect();

    for col in &cols {
        let bitmap = take_slice(&mut rest, bitmap_len, "truncated columnar null bitmap")?;

        match col.col_type {
            WireColType::Null => {
                for row in &mut rows {
                    row.push(WireValue::Null);
                }
            }
            WireColType::Bool => {
                let data = take_slice(&mut rest, row_count, "truncated columnar bool values")?;
                for ((&mask, row_chunk), data_chunk) in bitmap
                    .iter()
                    .zip(rows.chunks_mut(8))
                    .zip(data.chunks(8))
                {
                    for ((bit, row), &b) in row_chunk.iter_mut().enumerate().zip(data_chunk.iter())
                    {
                        if (mask & (1u8 << bit)) != 0 {
                            row.push(WireValue::Null);
                        } else {
                            match b {
                                0 => row.push(WireValue::Bool(false)),
                                1 => row.push(WireValue::Bool(true)),
                                _ => {
                                    return Err(ZenonError::Corruption(format!(
                                        "invalid columnar bool byte: {b}"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            WireColType::Int64 => decode_fixed_column::<8>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar i64 length overflow",
                "truncated columnar i64 values",
                |b| WireValue::Int64(i64::from_le_bytes(b)),
            )?,
            WireColType::Float64 => decode_fixed_column::<8>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar f64 length overflow",
                "truncated columnar f64 values",
                |b| WireValue::Float64(f64::from_bits(u64::from_le_bytes(b))),
            )?,
            WireColType::Timestamp => decode_fixed_column::<8>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar ts length overflow",
                "truncated columnar timestamp values",
                |b| WireValue::Timestamp(i64::from_le_bytes(b)),
            )?,
            WireColType::Uuid => decode_fixed_column::<16>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar uuid length overflow",
                "truncated columnar uuid values",
                WireValue::Uuid,
            )?,
            WireColType::Ulid => decode_fixed_column::<16>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar ulid length overflow",
                "truncated columnar ulid values",
                WireValue::Ulid,
            )?,
            WireColType::Decimal64 => decode_fixed_column::<9>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar decimal64 length overflow",
                "truncated columnar decimal64 values",
                |b| {
                    let val = i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    WireValue::Decimal64 { val, scale: b[8] }
                },
            )?,
            WireColType::Decimal128 => decode_fixed_column::<17>(
                &mut rest,
                bitmap,
                &mut rows,
                "columnar decimal128 length overflow",
                "truncated columnar decimal128 values",
                |b| {
                    let raw = [
                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
                        b[12], b[13], b[14], b[15],
                    ];
                    WireValue::Decimal128 { raw, scale: b[16] }
                },
            )?,
            WireColType::Text | WireColType::Bytes => {
                for (&mask, row_chunk) in bitmap.iter().zip(rows.chunks_mut(8)) {
                    for (bit, row) in row_chunk.iter_mut().enumerate() {
                        if (mask & (1u8 << bit)) != 0 {
                            row.push(WireValue::Null);
                        } else {
                            row.push(decode_typed_value(col.col_type, &mut rest)?);
                        }
                    }
                }
            }
        }
    }

    if !rest.is_empty() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in columnar chunk: {} unread",
            rest.len()
        )));
    }
    Ok((cols, rows))
}

pub fn encode_columnar_i64_slice(
    col_name: &str,
    values: &[i64],
    null_bitmap: Option<&[u8]>,
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let row_count = u32::try_from(values.len())
        .map_err(|_| ZenonError::InvalidArg("row count exceeds u32::MAX".into()))?;
    let bitmap_len = values.len().div_ceil(8);
    if let Some(bm) = null_bitmap
        && bm.len() != bitmap_len
    {
        return Err(ZenonError::InvalidArg(format!(
            "null bitmap length {} does not match expected {bitmap_len}",
            bm.len()
        )));
    }

    let extra =
        7 + if include_schema {
            2 + col_name.len() + 1
        } else {
            0
        } + bitmap_len
            + values.len() * 8;
    out.reserve(extra);

    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&row_count.to_le_bytes());
    out.push(u8::from(include_schema));
    if include_schema {
        let name_len = u16::try_from(col_name.len())
            .map_err(|_| ZenonError::InvalidArg("column name exceeds u16::MAX".into()))?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(col_name.as_bytes());
        out.push(WireColType::Int64 as u8);
    }

    match null_bitmap {
        Some(bm) => out.extend_from_slice(bm),
        None => out.resize(out.len() + bitmap_len, 0),
    }

    #[cfg(target_endian = "little")]
    {
        // SAFETY: `values` is a valid aligned slice of `i64` (no padding bytes, initialized) and little-endian byte representation matches wire order directly.
        let raw_bytes = unsafe {
            std::slice::from_raw_parts(values.as_ptr().cast::<u8>(), std::mem::size_of_val(values))
        };
        out.extend_from_slice(raw_bytes);
    }
    #[cfg(not(target_endian = "little"))]
    {
        for &v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn sum_i64_le_avx2(data: &[u8]) -> i64 {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_setzero_si256, _mm256_storeu_si256,
    };

    let ptr = data.as_ptr();
    let len = data.len();
    let mut off = 0usize;
    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    while off + 64 <= len {
        // SAFETY: off + 64 <= len guarantees 64 readable bytes from ptr.
        unsafe {
            let v0 = _mm256_loadu_si256(ptr.add(off).cast::<__m256i>());
            let v1 = _mm256_loadu_si256(ptr.add(off + 32).cast::<__m256i>());
            acc0 = _mm256_add_epi64(acc0, v0);
            acc1 = _mm256_add_epi64(acc1, v1);
        }
        off += 64;
    }
    acc0 = _mm256_add_epi64(acc0, acc1);
    let mut lanes = [0i64; 4];
    // SAFETY: lanes has 32 writable bytes for _mm256_storeu_si256.
    unsafe {
        _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc0);
    }
    let mut total = lanes[0]
        .wrapping_add(lanes[1])
        .wrapping_add(lanes[2])
        .wrapping_add(lanes[3]);
    while off + 8 <= len {
        // SAFETY: off + 8 <= len guarantees 8 readable bytes from ptr.
        let v = unsafe { std::ptr::read_unaligned(ptr.add(off).cast::<i64>()) };
        total = total.wrapping_add(i64::from_le(v));
        off += 8;
    }
    total
}

#[inline(never)]
pub fn decode_znw1_i64_col_sum_asm(chunk: &[u8]) -> Option<i64> {
    let (col_count, row_count, include_schema) = parse_chunk_meta(chunk)?;
    if col_count == 0 {
        return None;
    }
    let mut cursor = 7usize;
    if include_schema {
        for idx in 0..col_count {
            let len_bytes = chunk.get(cursor..cursor + 2)?;
            let name_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
            cursor = cursor.checked_add(2)?.checked_add(name_len)?;
            let ty = *chunk.get(cursor)?;
            cursor = cursor.checked_add(1)?;
            if idx == 0 && ty != WireColType::Int64 as u8 {
                return None;
            }
        }
    }

    let rows = row_count as usize;
    let bitmap_len = rows.div_ceil(8);
    let data_bytes = rows.checked_mul(8)?;
    let data_start = cursor.checked_add(bitmap_len)?;
    let data_end = data_start.checked_add(data_bytes)?;
    let bitmap = chunk.get(cursor..data_start)?;
    let data = chunk.get(data_start..data_end)?;

    if bitmap.iter().all(|&b| b == 0) {
        #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
        {
            // SAFETY: AVX2 is enabled at compile time.
            return Some(unsafe { sum_i64_le_avx2(data) });
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
        {
            let (lanes, _) = data.as_chunks::<8>();
            let mut acc = 0i64;
            for &lane in lanes {
                acc = acc.wrapping_add(i64::from_le_bytes(lane));
            }
            return Some(acc);
        }
    }

    let (lanes, _) = data.as_chunks::<8>();
    let mut acc = 0i64;
    for (&mask_byte, chunk8) in bitmap.iter().zip(lanes.chunks(8)) {
        for (b, &lane) in chunk8.iter().enumerate() {
            let v = std::hint::select_unpredictable(
                (mask_byte & (1u8 << b)) == 0,
                i64::from_le_bytes(lane),
                0,
            );
            acc = acc.wrapping_add(v);
        }
    }
    Some(acc)
}
