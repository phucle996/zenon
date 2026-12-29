use std::ffi::c_char;
use std::ptr;

use zenon_client::{QueryResult, WireColType, WireValue};
use zenon_core::{format_ulid_string, format_uuid_string};

use crate::{
    ZenonResult, ZenonStatus, clear_last_error, fail, guard_status, map_error, sanitize_cstring,
};

impl ZenonResult {
    pub(crate) fn from_query_result(inner: QueryResult) -> Self {
        let col_names = inner
            .columns
            .iter()
            .map(|c| sanitize_cstring(&c.name))
            .collect();
        let mut id_col_slots = vec![None; inner.columns.len()];
        let mut id_col_count = 0usize;
        for (ci, col) in inner.columns.iter().enumerate() {
            if matches!(
                col.col_type,
                WireColType::Uuid
                    | WireColType::Ulid
                    | WireColType::Decimal64
                    | WireColType::Decimal128
            ) {
                id_col_slots[ci] = Some(id_col_count);
                id_col_count += 1;
            }
        }
        let mut formatted_ids = Vec::new();
        if id_col_count > 0 && !inner.rows.is_empty() {
            formatted_ids.reserve(inner.rows.len() * id_col_count);
            for row in &inner.rows {
                for (ci, slot) in id_col_slots.iter().enumerate() {
                    if slot.is_some() {
                        let s = match row.get(ci) {
                            Some(WireValue::Uuid(b)) => format_uuid_string(b),
                            Some(WireValue::Ulid(b)) => format_ulid_string(b),
                            Some(WireValue::Decimal64 { val, scale }) => {
                                zenon_core::format_decimal64(*val, *scale)
                            }
                            Some(WireValue::Decimal128 { raw, scale }) => {
                                zenon_core::format_decimal128(
                                    zenon_core::dec128_to_i128(*raw),
                                    *scale,
                                )
                            }
                            _ => String::new(),
                        };
                        formatted_ids.push(s);
                    }
                }
            }
        }
        Self {
            inner,
            col_names,
            id_col_slots,
            id_col_count,
            formatted_ids,
        }
    }
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_chunk_count(res: *const ZenonResult) -> usize {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.raw_chunks.len() }
}

/// # Safety
/// `res` must be null or live; non-null output pointers must be valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_chunk_raw(
    res: *const ZenonResult,
    chunk_idx: usize,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
    out_is_columnar: *mut u8,
) -> ZenonStatus {
    guard_status(|| {
        if out_ptr.is_null() || out_len.is_null() {
            return fail(
                ZenonStatus::InvalidArg,
                "out_ptr and out_len must not be null",
            );
        }
        // SAFETY: `out_ptr` and `out_len` were verified non-null above.
        unsafe {
            *out_ptr = ptr::null();
            *out_len = 0;
            if !out_is_columnar.is_null() {
                *out_is_columnar = 0;
            }
        }
        if res.is_null() {
            return fail(ZenonStatus::InvalidArg, "res must not be null");
        }
        // SAFETY: `res` was verified non-null above.
        let r = unsafe { &*res };
        let Some(chunk) = r.inner.raw_chunks.get(chunk_idx) else {
            return fail(ZenonStatus::NotFound, "chunk_idx out of bounds");
        };
        // SAFETY: `out_ptr`, `out_len`, and optional `out_is_columnar` are valid write targets.
        unsafe {
            *out_ptr = chunk.bytes.as_ptr();
            *out_len = chunk.bytes.len();
            if !out_is_columnar.is_null() {
                *out_is_columnar = u8::from(chunk.is_columnar);
            }
        }
        clear_last_error();
        ZenonStatus::Ok
    })
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_rows_affected(res: *const ZenonResult) -> u64 {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.rows_affected }
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_row_count(res: *const ZenonResult) -> usize {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.rows.len() }
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_col_count(res: *const ZenonResult) -> usize {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.columns.len() }
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_col_name(
    res: *const ZenonResult,
    col_idx: usize,
) -> *const c_char {
    if res.is_null() {
        return ptr::null();
    }
    // SAFETY: `res` was verified non-null above.
    let r = unsafe { &*res };
    match r.col_names.get(col_idx) {
        Some(cs) => cs.as_ptr(),
        None => ptr::null(),
    }
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_col_type(res: *const ZenonResult, col_idx: usize) -> u8 {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    let r = unsafe { &*res };
    match r.inner.columns.get(col_idx) {
        Some(col) => col.col_type as u8,
        None => 0,
    }
}

/// # Safety
/// `res` must be null or a live `ZenonResult` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_is_null(
    res: *const ZenonResult,
    row_idx: usize,
    col_idx: usize,
) -> i32 {
    if res.is_null() {
        return -1;
    }
    // SAFETY: `res` was verified non-null above.
    let r = unsafe { &*res };
    match r.inner.is_null(row_idx, col_idx) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// # Safety
/// `res` must be null or live; `out_val` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_get_i64(
    res: *const ZenonResult,
    row_idx: usize,
    col_idx: usize,
    out_val: *mut i64,
) -> ZenonStatus {
    guard_status(|| {
        if out_val.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_val must not be null");
        }
        // SAFETY: `out_val` was verified non-null above.
        unsafe {
            *out_val = 0;
        }
        if res.is_null() {
            return fail(ZenonStatus::InvalidArg, "res must not be null");
        }
        // SAFETY: `res` was verified non-null above.
        let r = unsafe { &*res };
        match r.inner.get_i64(row_idx, col_idx) {
            Ok(Some(v)) => {
                // SAFETY: `out_val` was verified non-null above.
                unsafe {
                    *out_val = v;
                }
                clear_last_error();
                ZenonStatus::Ok
            }
            Ok(None) => fail(ZenonStatus::InvalidArg, "cell is NULL"),
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `res` must be null or live; `out_val` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_get_f64(
    res: *const ZenonResult,
    row_idx: usize,
    col_idx: usize,
    out_val: *mut f64,
) -> ZenonStatus {
    guard_status(|| {
        if out_val.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_val must not be null");
        }
        // SAFETY: `out_val` was verified non-null above.
        unsafe {
            *out_val = 0.0;
        }
        if res.is_null() {
            return fail(ZenonStatus::InvalidArg, "res must not be null");
        }
        // SAFETY: `res` was verified non-null above.
        let r = unsafe { &*res };
        match r.inner.get_f64(row_idx, col_idx) {
            Ok(Some(v)) => {
                // SAFETY: `out_val` was verified non-null above.
                unsafe {
                    *out_val = v;
                }
                clear_last_error();
                ZenonStatus::Ok
            }
            Ok(None) => fail(ZenonStatus::InvalidArg, "cell is NULL"),
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `res` must be null or live; `out_val` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_get_bool(
    res: *const ZenonResult,
    row_idx: usize,
    col_idx: usize,
    out_val: *mut u8,
) -> ZenonStatus {
    guard_status(|| {
        if out_val.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_val must not be null");
        }
        // SAFETY: `out_val` was verified non-null above.
        unsafe {
            *out_val = 0;
        }
        if res.is_null() {
            return fail(ZenonStatus::InvalidArg, "res must not be null");
        }
        // SAFETY: `res` was verified non-null above.
        let r = unsafe { &*res };
        match r.inner.get_bool(row_idx, col_idx) {
            Ok(Some(v)) => {
                // SAFETY: `out_val` was verified non-null above.
                unsafe {
                    *out_val = u8::from(v);
                }
                clear_last_error();
                ZenonStatus::Ok
            }
            Ok(None) => fail(ZenonStatus::InvalidArg, "cell is NULL"),
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `res` must be null or live; `out_ptr` and `out_len` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_get_bytes(
    res: *const ZenonResult,
    row_idx: usize,
    col_idx: usize,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> ZenonStatus {
    guard_status(|| {
        if out_ptr.is_null() || out_len.is_null() {
            return fail(
                ZenonStatus::InvalidArg,
                "out_ptr and out_len must not be null",
            );
        }
        // SAFETY: `out_ptr` and `out_len` were verified non-null above.
        unsafe {
            *out_ptr = ptr::null();
            *out_len = 0;
        }
        if res.is_null() {
            return fail(ZenonStatus::InvalidArg, "res must not be null");
        }
        // SAFETY: `res` was verified non-null above.
        let r = unsafe { &*res };
        if let Some(cell) = r.inner.rows.get(row_idx).and_then(|row| row.get(col_idx))
            && matches!(
                cell,
                WireValue::Uuid(_)
                    | WireValue::Ulid(_)
                    | WireValue::Decimal64 { .. }
                    | WireValue::Decimal128 { .. }
            )
            && let Some(Some(slot)) = r.id_col_slots.get(col_idx)
        {
            let formatted = &r.formatted_ids[row_idx * r.id_col_count + slot];
            // SAFETY: `out_ptr` and `out_len` were verified non-null above.
            unsafe {
                *out_ptr = formatted.as_ptr();
                *out_len = formatted.len();
            }
            clear_last_error();
            return ZenonStatus::Ok;
        }
        match r.inner.get_bytes(row_idx, col_idx) {
            Ok(Some(slice)) => {
                // SAFETY: `out_ptr` and `out_len` were verified non-null above.
                unsafe {
                    *out_ptr = slice.as_ptr();
                    *out_len = slice.len();
                }
                clear_last_error();
                ZenonStatus::Ok
            }
            Ok(None) => fail(ZenonStatus::InvalidArg, "cell is NULL"),
            Err(e) => map_error(&e),
        }
    })
}
