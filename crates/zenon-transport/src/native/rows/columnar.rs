use zenon_core::{Result, ZenonError};

use super::{
    WireColDesc, WireColType, WireValue, decode_col_descs, decode_typed_value,
    decode_znw1_chunk_meta_asm, encode_col_descs, parse_chunk_meta,
};

pub fn encode_columnar_chunk(
    cols: &[WireColDesc],
    rows: &[Vec<WireValue>],
    include_schema: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let col_count = u16::try_from(cols.len())
        .map_err(|_| ZenonError::InvalidArg("column count exceeds u16::MAX".into()))?;
    let row_count = u32::try_from(rows.len())
        .map_err(|_| ZenonError::InvalidArg("row count exceeds u32::MAX".into()))?;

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
        encode_col_descs(cols, out)?;
    }

    let bitmap_len = rows.len().div_ceil(8);
    for (c, col) in cols.iter().enumerate() {
        let bm_start = out.len();
        out.resize(bm_start + bitmap_len, 0);
        for (r, row) in rows.iter().enumerate() {
            if matches!(row[c], WireValue::Null) {
                out[bm_start + (r >> 3)] |= 1u8 << (r & 7);
            }
        }

        match col.col_type {
            WireColType::Null => {
                for row in rows {
                    if !matches!(row[c], WireValue::Null) {
                        return Err(ZenonError::InvalidArg(
                            "non-null value in WireColType::Null column".into(),
                        ));
                    }
                }
            }
            WireColType::Bool => {
                out.reserve(rows.len());
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.push(0),
                        WireValue::Bool(v) => out.push(u8::from(v)),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Bool column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Int64 => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&0i64.to_le_bytes()),
                        WireValue::Int64(v) => out.extend_from_slice(&v.to_le_bytes()),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Int64 column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Float64 => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&0u64.to_le_bytes()),
                        WireValue::Float64(v) => out.extend_from_slice(&v.to_bits().to_le_bytes()),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Float64 column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Timestamp => {
                out.reserve(rows.len() * 8);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&0i64.to_le_bytes()),
                        WireValue::Timestamp(v) => out.extend_from_slice(&v.to_le_bytes()),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Timestamp column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Uuid => {
                out.reserve(rows.len() * 16);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&[0u8; 16]),
                        WireValue::Uuid(u) => out.extend_from_slice(&u),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Uuid column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Ulid => {
                out.reserve(rows.len() * 16);
                for row in rows {
                    match row[c] {
                        WireValue::Null => out.extend_from_slice(&[0u8; 16]),
                        WireValue::Ulid(u) => out.extend_from_slice(&u),
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Ulid column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Text => {
                for row in rows {
                    match &row[c] {
                        WireValue::Null => {}
                        WireValue::Text(s) => {
                            let len = u32::try_from(s.len()).map_err(|_| {
                                ZenonError::InvalidArg("text value exceeds u32::MAX".into())
                            })?;
                            out.extend_from_slice(&len.to_le_bytes());
                            out.extend_from_slice(s.as_bytes());
                        }
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Text column".into(),
                            ));
                        }
                    }
                }
            }
            WireColType::Bytes => {
                for row in rows {
                    match &row[c] {
                        WireValue::Null => {}
                        WireValue::Bytes(b) => {
                            let len = u32::try_from(b.len()).map_err(|_| {
                                ZenonError::InvalidArg("bytes value exceeds u32::MAX".into())
                            })?;
                            out.extend_from_slice(&len.to_le_bytes());
                            out.extend_from_slice(b);
                        }
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "wire value mismatch for Bytes column".into(),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn decode_columnar_chunk(
    payload: &[u8],
    schema_hint: Option<&[WireColDesc]>,
) -> Result<(Vec<WireColDesc>, Vec<Vec<WireValue>>)> {
    let (col_count, row_count, include_schema) = decode_znw1_chunk_meta_asm(payload)
        .ok_or_else(|| ZenonError::Corruption("truncated or invalid znw1 chunk header".into()))?;
    let col_count = col_count as usize;
    let row_count = row_count as usize;
    let mut cursor = 7usize;

    let cols = if include_schema {
        decode_col_descs(payload, &mut cursor, col_count)?
    } else if col_count == 0 {
        Vec::new()
    } else {
        let hint = schema_hint.ok_or_else(|| {
            ZenonError::InvalidArg("schema_hint required for schemaless chunk".into())
        })?;
        if hint.len() != col_count {
            return Err(ZenonError::InvalidArg(format!(
                "schema_hint width {} does not match chunk width {col_count}",
                hint.len()
            )));
        }
        hint.to_vec()
    };

    let bitmap_len = row_count.div_ceil(8);
    let min_bytes = col_count
        .checked_mul(bitmap_len)
        .ok_or_else(|| ZenonError::Corruption("columnar chunk size overflow".into()))?;
    if payload.len() - cursor < min_bytes {
        return Err(ZenonError::Corruption(
            "truncated columnar chunk data".into(),
        ));
    }
    if col_count == 0 && row_count > 0 {
        return Err(ZenonError::Corruption(
            "non-zero rows with zero columns".into(),
        ));
    }

    let mut rows: Vec<Vec<WireValue>> = (0..row_count)
        .map(|_| Vec::with_capacity(col_count))
        .collect();

    for col in &cols {
        if cursor + bitmap_len > payload.len() {
            return Err(ZenonError::Corruption(
                "truncated columnar null bitmap".into(),
            ));
        }
        let bitmap = &payload[cursor..cursor + bitmap_len];
        cursor += bitmap_len;

        match col.col_type {
            WireColType::Null => {
                for row in &mut rows {
                    row.push(WireValue::Null);
                }
            }
            WireColType::Bool => {
                if cursor + row_count > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar bool values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + row_count];
                cursor += row_count;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        match data[r] {
                            0 => row.push(WireValue::Bool(false)),
                            1 => row.push(WireValue::Bool(true)),
                            b => {
                                return Err(ZenonError::Corruption(format!(
                                    "invalid columnar bool byte: {b}"
                                )));
                            }
                        }
                    }
                }
            }
            WireColType::Int64 => {
                let byte_len = row_count
                    .checked_mul(8)
                    .ok_or_else(|| ZenonError::Corruption("columnar i64 length overflow".into()))?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar i64 values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 8;
                        let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                        row.push(WireValue::Int64(v));
                    }
                }
            }
            WireColType::Float64 => {
                let byte_len = row_count
                    .checked_mul(8)
                    .ok_or_else(|| ZenonError::Corruption("columnar f64 length overflow".into()))?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar f64 values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 8;
                        let bits = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                        row.push(WireValue::Float64(f64::from_bits(bits)));
                    }
                }
            }
            WireColType::Timestamp => {
                let byte_len = row_count
                    .checked_mul(8)
                    .ok_or_else(|| ZenonError::Corruption("columnar ts length overflow".into()))?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar timestamp values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 8;
                        let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                        row.push(WireValue::Timestamp(v));
                    }
                }
            }
            WireColType::Uuid => {
                let byte_len = row_count.checked_mul(16).ok_or_else(|| {
                    ZenonError::Corruption("columnar uuid length overflow".into())
                })?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar uuid values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 16;
                        let u: [u8; 16] = data[off..off + 16].try_into().unwrap();
                        row.push(WireValue::Uuid(u));
                    }
                }
            }
            WireColType::Ulid => {
                let byte_len = row_count.checked_mul(16).ok_or_else(|| {
                    ZenonError::Corruption("columnar ulid length overflow".into())
                })?;
                if cursor + byte_len > payload.len() {
                    return Err(ZenonError::Corruption(
                        "truncated columnar ulid values".into(),
                    ));
                }
                let data = &payload[cursor..cursor + byte_len];
                cursor += byte_len;
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        let off = r * 16;
                        let u: [u8; 16] = data[off..off + 16].try_into().unwrap();
                        row.push(WireValue::Ulid(u));
                    }
                }
            }
            WireColType::Text => {
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        row.push(decode_typed_value(WireColType::Text, payload, &mut cursor)?);
                    }
                }
            }
            WireColType::Bytes => {
                for (r, row) in rows.iter_mut().enumerate() {
                    if (bitmap[r >> 3] & (1u8 << (r & 7))) != 0 {
                        row.push(WireValue::Null);
                    } else {
                        row.push(decode_typed_value(
                            WireColType::Bytes,
                            payload,
                            &mut cursor,
                        )?);
                    }
                }
            }
        }
    }

    if cursor != payload.len() {
        return Err(ZenonError::Corruption(format!(
            "trailing bytes in columnar chunk: {} unread",
            payload.len() - cursor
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
