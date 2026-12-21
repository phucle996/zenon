use std::ffi::c_char;
use std::ptr;

use zenon_client::WireValue;
use zenon_core::{parse_ulid_str, parse_uuid_str};

use crate::{
    ZenonParam, ZenonPool, ZenonResult, ZenonStatus, ZenonStmt, ZenonTx, clear_last_error, fail,
    guard_status, map_error, read_req_cstr,
};

pub(crate) fn decode_ffi_params(
    params: *const ZenonParam,
    param_count: usize,
) -> Result<Vec<WireValue>, ZenonStatus> {
    if param_count == 0 {
        return Ok(Vec::new());
    }
    if params.is_null() {
        return Err(fail(
            ZenonStatus::InvalidArg,
            "params pointer is null with non-zero param_count",
        ));
    }
    // SAFETY: Caller guarantees `params` points to `param_count` valid `ZenonParam` elements.
    let slice = unsafe { std::slice::from_raw_parts(params, param_count) };
    let mut out = Vec::with_capacity(param_count);
    for (idx, p) in slice.iter().enumerate() {
        match p.tag {
            0 => out.push(WireValue::Null),
            1 => out.push(WireValue::Bool(p.i64_val != 0)),
            2 => out.push(WireValue::Int64(p.i64_val)),
            3 => out.push(WireValue::Float64(p.f64_val)),
            4 => {
                let bytes = if p.bytes_len == 0 {
                    &[][..]
                } else {
                    if p.bytes_ptr.is_null() {
                        return Err(fail(
                            ZenonStatus::InvalidArg,
                            &format!("param[{idx}] text bytes_ptr is null"),
                        ));
                    }
                    // SAFETY: Caller guarantees `bytes_ptr` is valid for `bytes_len` bytes.
                    unsafe { std::slice::from_raw_parts(p.bytes_ptr, p.bytes_len) }
                };
                let text = std::str::from_utf8(bytes).map_err(|_| {
                    fail(
                        ZenonStatus::InvalidArg,
                        &format!("param[{idx}] text is not valid UTF-8"),
                    )
                })?;
                out.push(WireValue::Text(text.to_owned()));
            }
            5 => {
                let bytes = if p.bytes_len == 0 {
                    Vec::new()
                } else {
                    if p.bytes_ptr.is_null() {
                        return Err(fail(
                            ZenonStatus::InvalidArg,
                            &format!("param[{idx}] bytes_ptr is null"),
                        ));
                    }
                    // SAFETY: Caller guarantees `bytes_ptr` is valid for `bytes_len` bytes.
                    unsafe { std::slice::from_raw_parts(p.bytes_ptr, p.bytes_len) }.to_vec()
                };
                out.push(WireValue::Bytes(bytes));
            }
            6 => out.push(WireValue::Timestamp(p.i64_val)),
            7 => {
                if p.bytes_len == 0 || p.bytes_ptr.is_null() {
                    return Err(fail(
                        ZenonStatus::InvalidArg,
                        &format!("param[{idx}] uuid bytes_ptr is null or empty"),
                    ));
                }
                // SAFETY: Caller guarantees `bytes_ptr` is valid for `bytes_len` bytes.
                let bytes = unsafe { std::slice::from_raw_parts(p.bytes_ptr, p.bytes_len) };
                let arr: [u8; 16] = if bytes.len() == 16 {
                    bytes.try_into().unwrap()
                } else {
                    let s = std::str::from_utf8(bytes).map_err(|_| {
                        fail(
                            ZenonStatus::InvalidArg,
                            &format!("param[{idx}] uuid text is not valid UTF-8"),
                        )
                    })?;
                    parse_uuid_str(s).ok_or_else(|| {
                        fail(
                            ZenonStatus::InvalidArg,
                            &format!("param[{idx}] invalid UUID literal '{s}'"),
                        )
                    })?
                };
                out.push(WireValue::Uuid(arr));
            }
            8 => {
                if p.bytes_len == 0 || p.bytes_ptr.is_null() {
                    return Err(fail(
                        ZenonStatus::InvalidArg,
                        &format!("param[{idx}] ulid bytes_ptr is null or empty"),
                    ));
                }
                // SAFETY: Caller guarantees `bytes_ptr` is valid for `bytes_len` bytes.
                let bytes = unsafe { std::slice::from_raw_parts(p.bytes_ptr, p.bytes_len) };
                let arr: [u8; 16] = if bytes.len() == 16 {
                    bytes.try_into().unwrap()
                } else {
                    let s = std::str::from_utf8(bytes).map_err(|_| {
                        fail(
                            ZenonStatus::InvalidArg,
                            &format!("param[{idx}] ulid text is not valid UTF-8"),
                        )
                    })?;
                    parse_ulid_str(s).ok_or_else(|| {
                        fail(
                            ZenonStatus::InvalidArg,
                            &format!("param[{idx}] invalid ULID literal '{s}'"),
                        )
                    })?
                };
                out.push(WireValue::Ulid(arr));
            }
            other => {
                return Err(fail(
                    ZenonStatus::InvalidArg,
                    &format!("param[{idx}] invalid tag {other}"),
                ));
            }
        }
    }
    Ok(out)
}

/// # Safety
/// `pool` must be live, `sql` NUL-terminated, and `out_res` writable (or null to error).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_query(
    pool: *mut ZenonPool,
    sql: *const c_char,
    out_res: *mut *mut ZenonResult,
) -> ZenonStatus {
    guard_status(|| {
        if out_res.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_res must not be null");
        }
        // SAFETY: `out_res` was verified non-null above.
        unsafe {
            *out_res = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        let sql_str = match read_req_cstr(sql, "sql") {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        match p.inner.query(&sql_str) {
            Ok(res) => {
                clear_last_error();
                let handle = Box::new(ZenonResult::from_query_result(res));
                // SAFETY: `out_res` was verified non-null above.
                unsafe {
                    *out_res = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `pool` must be live, `sql` NUL-terminated, and `out_stmt` writable (or null to error).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_prepare(
    pool: *mut ZenonPool,
    sql: *const c_char,
    out_stmt: *mut *mut ZenonStmt,
) -> ZenonStatus {
    guard_status(|| {
        if out_stmt.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_stmt must not be null");
        }
        // SAFETY: `out_stmt` was verified non-null above.
        unsafe {
            *out_stmt = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        let sql_str = match read_req_cstr(sql, "sql") {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        match p.inner.prepare(&sql_str) {
            Ok(stmt) => {
                clear_last_error();
                let handle = Box::new(ZenonStmt { inner: stmt });
                // SAFETY: `out_stmt` was verified non-null above.
                unsafe {
                    *out_stmt = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `pool`/`stmt` must be live, `params` valid for `param_count` items, and `out_res` writable (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_exec_prepared(
    pool: *mut ZenonPool,
    stmt: *const ZenonStmt,
    params: *const ZenonParam,
    param_count: usize,
    out_res: *mut *mut ZenonResult,
) -> ZenonStatus {
    guard_status(|| {
        if out_res.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_res must not be null");
        }
        // SAFETY: `out_res` was verified non-null above.
        unsafe {
            *out_res = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        if stmt.is_null() {
            return fail(ZenonStatus::InvalidArg, "stmt must not be null");
        }
        let wire_params = match decode_ffi_params(params, param_count) {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `pool` and `stmt` were verified non-null above.
        let p = unsafe { &*pool };
        let s = unsafe { &*stmt };
        match p.inner.exec_prepared(&s.inner, &wire_params) {
            Ok(res) => {
                clear_last_error();
                let handle = Box::new(ZenonResult::from_query_result(res));
                // SAFETY: `out_res` was verified non-null above.
                unsafe {
                    *out_res = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `tx` must be exclusively borrowed, `sql` NUL-terminated, and `out_res` writable (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_query(
    tx: *mut ZenonTx,
    sql: *const c_char,
    out_res: *mut *mut ZenonResult,
) -> ZenonStatus {
    guard_status(|| {
        if out_res.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_res must not be null");
        }
        // SAFETY: `out_res` was verified non-null above.
        unsafe {
            *out_res = ptr::null_mut();
        }
        if tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "tx must not be null");
        }
        let sql_str = match read_req_cstr(sql, "sql") {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `tx` was verified non-null above and caller provides exclusive access.
        let t = unsafe { &mut *tx };
        let Some(conn) = t.conn.as_mut() else {
            return fail(ZenonStatus::InvalidArg, "transaction already closed");
        };
        match conn.query_tx(t.tx_id, &sql_str) {
            Ok(res) => {
                clear_last_error();
                let handle = Box::new(ZenonResult::from_query_result(res));
                // SAFETY: `out_res` was verified non-null above.
                unsafe {
                    *out_res = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `tx` must be exclusively borrowed, `stmt` live, `params` valid for `param_count`, and `out_res` writable (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_exec_prepared(
    tx: *mut ZenonTx,
    stmt: *const ZenonStmt,
    params: *const ZenonParam,
    param_count: usize,
    out_res: *mut *mut ZenonResult,
) -> ZenonStatus {
    guard_status(|| {
        if out_res.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_res must not be null");
        }
        // SAFETY: `out_res` was verified non-null above.
        unsafe {
            *out_res = ptr::null_mut();
        }
        if tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "tx must not be null");
        }
        if stmt.is_null() {
            return fail(ZenonStatus::InvalidArg, "stmt must not be null");
        }
        let wire_params = match decode_ffi_params(params, param_count) {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `tx` and `stmt` were verified non-null above.
        let t = unsafe { &mut *tx };
        let s = unsafe { &*stmt };
        let Some(conn) = t.conn.as_mut() else {
            return fail(ZenonStatus::InvalidArg, "transaction already closed");
        };
        let stmt_id = match t.pool.resolve_stmt_id(conn, &s.inner) {
            Ok(id) => id,
            Err(e) => return map_error(&e),
        };
        match conn.exec_prepared_tx(t.tx_id, stmt_id, &wire_params) {
            Ok(res) => {
                clear_last_error();
                let handle = Box::new(ZenonResult::from_query_result(res));
                // SAFETY: `out_res` was verified non-null above.
                unsafe {
                    *out_res = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `pool` must be live, `sql` NUL-terminated, `params` valid for `param_count`, and `out_res` writable (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_query_params(
    pool: *mut ZenonPool,
    sql: *const c_char,
    params: *const ZenonParam,
    param_count: usize,
    out_res: *mut *mut ZenonResult,
) -> ZenonStatus {
    guard_status(|| {
        if out_res.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_res must not be null");
        }
        // SAFETY: `out_res` was verified non-null above.
        unsafe {
            *out_res = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        let sql_str = match read_req_cstr(sql, "sql") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let wire_params = match decode_ffi_params(params, param_count) {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        match p.inner.query_params(&sql_str, &wire_params) {
            Ok(res) => {
                clear_last_error();
                let handle = Box::new(ZenonResult::from_query_result(res));
                // SAFETY: `out_res` was verified non-null above.
                unsafe {
                    *out_res = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `tx` must be exclusively borrowed, `sql` NUL-terminated, `params` valid for `param_count`, and `out_res` writable (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_query_params(
    tx: *mut ZenonTx,
    sql: *const c_char,
    params: *const ZenonParam,
    param_count: usize,
    out_res: *mut *mut ZenonResult,
) -> ZenonStatus {
    guard_status(|| {
        if out_res.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_res must not be null");
        }
        // SAFETY: `out_res` was verified non-null above.
        unsafe {
            *out_res = ptr::null_mut();
        }
        if tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "tx must not be null");
        }
        let sql_str = match read_req_cstr(sql, "sql") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let wire_params = match decode_ffi_params(params, param_count) {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: `tx` was verified non-null above and caller provides exclusive access.
        let t = unsafe { &mut *tx };
        let Some(conn) = t.conn.as_mut() else {
            return fail(ZenonStatus::InvalidArg, "transaction already closed");
        };
        let stmt_id = match conn.prepare(&sql_str) {
            Ok(info) => info.stmt_id,
            Err(e) => return map_error(&e),
        };
        let res = match conn.exec_prepared_tx(t.tx_id, stmt_id, &wire_params) {
            Err(e) => {
                let stale = matches!(
                    &e,
                    zenon_client::ZenonError::NotFound(msg)
                    | zenon_client::ZenonError::WireProtocol(msg)
                    if {
                        let lower = msg.to_ascii_lowercase();
                        lower.contains("statement") || lower.contains("stmt")
                    }
                );
                if stale {
                    conn.stmt_cache.remove(&sql_str);
                    match conn.prepare(&sql_str) {
                        Ok(info) => conn.exec_prepared_tx(t.tx_id, info.stmt_id, &wire_params),
                        Err(prep_err) => Err(prep_err),
                    }
                } else {
                    Err(e)
                }
            }
            ok => ok,
        };
        match res {
            Ok(qr) => {
                clear_last_error();
                let handle = Box::new(ZenonResult::from_query_result(qr));
                // SAFETY: `out_res` was verified non-null above.
                unsafe {
                    *out_res = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}
