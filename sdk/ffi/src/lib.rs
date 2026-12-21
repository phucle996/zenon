#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;

use zenon_client::{
    ClientConfig, PreparedStmt, QueryResult, WireColType, WireValue, ZenonConn, ZenonError,
};
use zenon_core::{format_ulid_string, format_uuid_string, parse_ulid_str, parse_uuid_str};

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZenonStatus {
    Ok = 0,
    InvalidArg = 1,
    Io = 2,
    AuthFailed = 3,
    PermissionDenied = 4,
    NotFound = 5,
    Corruption = 6,
    Internal = 7,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ZenonConfig {
    pub addr: *const c_char,
    pub ns_name: *const c_char,
    pub user: *const c_char,
    pub password: *const c_char,
    pub tls_ca_pem: *const c_char,
    pub tls_cert_pem: *const c_char,
    pub tls_key_pem: *const c_char,
    pub server_name: *const c_char,
    pub max_conns: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ZenonParam {
    pub tag: u8,
    pub _pad: [u8; 7],
    pub i64_val: i64,
    pub f64_val: f64,
    pub bytes_ptr: *const u8,
    pub bytes_len: usize,
}

const _: () = assert!(std::mem::size_of::<ZenonParam>() == 40);

pub struct ZenonPool {
    inner: Arc<zenon_client::ZenonPool>,
}

pub struct ZenonStmt {
    inner: PreparedStmt,
}

pub struct ZenonTx {
    pool: Arc<zenon_client::ZenonPool>,
    conn: Option<ZenonConn>,
    tx_id: u64,
    finished: bool,
}

impl Drop for ZenonTx {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            if !self.finished {
                let _ = conn.rollback_tx(self.tx_id);
            }
            self.pool.release(conn);
        }
    }
}

pub struct ZenonResult {
    inner: QueryResult,
    col_names: Vec<CString>,
    id_col_slots: Vec<Option<usize>>,
    id_col_count: usize,
    formatted_ids: Vec<String>,
}

impl ZenonResult {
    fn from_query_result(inner: QueryResult) -> Self {
        let col_names = inner
            .columns
            .iter()
            .map(|c| sanitize_cstring(&c.name))
            .collect();
        let mut id_col_slots = vec![None; inner.columns.len()];
        let mut id_col_count = 0usize;
        for (ci, col) in inner.columns.iter().enumerate() {
            if matches!(col.col_type, WireColType::Uuid | WireColType::Ulid) {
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

fn sanitize_cstring(s: &str) -> CString {
    match CString::new(s) {
        Ok(cs) => cs,
        Err(_) => {
            let cleaned: Vec<u8> = s
                .as_bytes()
                .iter()
                .map(|&b| if b == 0 { b' ' } else { b })
                .collect();
            CString::new(cleaned).unwrap_or_default()
        }
    }
}

fn set_last_error(msg: &str) {
    let cs = sanitize_cstring(msg);
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = cs;
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::default();
    });
}

fn fail(status: ZenonStatus, msg: &str) -> ZenonStatus {
    set_last_error(msg);
    status
}

fn map_error(err: &ZenonError) -> ZenonStatus {
    set_last_error(&err.to_string());
    match err {
        ZenonError::InvalidArg(_) | ZenonError::InvalidSql(_) => ZenonStatus::InvalidArg,
        ZenonError::Io(_) | ZenonError::Timeout(_) => ZenonStatus::Io,
        ZenonError::AuthFailed(msg) => {
            if msg.contains("42501") || msg.to_ascii_lowercase().contains("permission") {
                ZenonStatus::PermissionDenied
            } else {
                ZenonStatus::AuthFailed
            }
        }
        ZenonError::NotFound(_) => ZenonStatus::NotFound,
        ZenonError::Corruption(_) | ZenonError::WireProtocol(_) => ZenonStatus::Corruption,
        ZenonError::KernelUnsupported(_)
        | ZenonError::TxConflict(_)
        | ZenonError::TxAborted(_)
        | ZenonError::DuplicateKey(_)
        | ZenonError::QuotaExceeded(_)
        | ZenonError::Full(_) => ZenonStatus::Internal,
    }
}

fn guard_status<F: FnOnce() -> ZenonStatus>(f: F) -> ZenonStatus {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status,
        Err(_) => fail(ZenonStatus::Internal, "panic caught at FFI boundary"),
    }
}

fn read_opt_cstr(ptr: *const c_char, field: &str) -> Result<Option<String>, ZenonStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller guarantees `ptr` is null or a valid NUL-terminated C string for this call.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let s = cstr.to_str().map_err(|_| {
        fail(
            ZenonStatus::InvalidArg,
            &format!("{field} is not valid UTF-8"),
        )
    })?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s.to_owned()))
    }
}

fn read_req_cstr(ptr: *const c_char, field: &str) -> Result<String, ZenonStatus> {
    if ptr.is_null() {
        return Err(fail(
            ZenonStatus::InvalidArg,
            &format!("{field} must not be null"),
        ));
    }
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string for this call.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let s = cstr.to_str().map_err(|_| {
        fail(
            ZenonStatus::InvalidArg,
            &format!("{field} is not valid UTF-8"),
        )
    })?;
    Ok(s.to_owned())
}

fn decode_ffi_params(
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

#[unsafe(no_mangle)]
pub extern "C" fn zenon_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_pool_connect(
    cfg: *const ZenonConfig,
    out_pool: *mut *mut ZenonPool,
) -> ZenonStatus {
    guard_status(|| {
        if out_pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_pool must not be null");
        }
        // SAFETY: `out_pool` was verified non-null above.
        unsafe {
            *out_pool = ptr::null_mut();
        }
        if cfg.is_null() {
            return fail(ZenonStatus::InvalidArg, "cfg must not be null");
        }
        // SAFETY: `cfg` was verified non-null above.
        let raw = unsafe { &*cfg };

        let addr = match read_req_cstr(raw.addr, "addr") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let ns_name = match read_req_cstr(raw.ns_name, "ns_name") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let user = match read_req_cstr(raw.user, "user") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let password = match read_opt_cstr(raw.password, "password") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let tls_ca_pem = match read_opt_cstr(raw.tls_ca_pem, "tls_ca_pem") {
            Ok(v) => v.map(PathBuf::from),
            Err(st) => return st,
        };
        let tls_cert_pem = match read_opt_cstr(raw.tls_cert_pem, "tls_cert_pem") {
            Ok(v) => v.map(PathBuf::from),
            Err(st) => return st,
        };
        let tls_key_pem = match read_opt_cstr(raw.tls_key_pem, "tls_key_pem") {
            Ok(v) => v.map(PathBuf::from),
            Err(st) => return st,
        };
        let server_name = match read_opt_cstr(raw.server_name, "server_name") {
            Ok(v) => v,
            Err(st) => return st,
        };

        let client_cfg = ClientConfig {
            addr,
            ns_name,
            user,
            password,
            tls_ca_pem,
            tls_cert_pem,
            tls_key_pem,
            server_name,
            max_conns: if raw.max_conns == 0 {
                8
            } else {
                raw.max_conns as usize
            },
            use_crc_over_tls: false,
        };

        match zenon_client::ZenonPool::connect(client_cfg) {
            Ok(pool) => {
                clear_last_error();
                let handle = Box::new(ZenonPool {
                    inner: Arc::new(pool),
                });
                // SAFETY: `out_pool` was verified non-null above.
                unsafe {
                    *out_pool = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_pool_close(pool: *mut ZenonPool) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if pool.is_null() {
            return;
        }
        // SAFETY: `pool` was allocated by `Box::into_raw` in `zenon_pool_connect`.
        let boxed = unsafe { Box::from_raw(pool) };
        boxed.inner.close();
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_pool_ping(pool: *mut ZenonPool) -> ZenonStatus {
    guard_status(|| {
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        match p.inner.ping() {
            Ok(()) => {
                clear_last_error();
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_stmt_close(stmt: *mut ZenonStmt) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if stmt.is_null() {
            return;
        }
        // SAFETY: `stmt` was allocated by `Box::into_raw` in `zenon_prepare`.
        let _ = unsafe { Box::from_raw(stmt) };
    }));
}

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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_begin(
    pool: *mut ZenonPool,
    out_tx: *mut *mut ZenonTx,
) -> ZenonStatus {
    guard_status(|| {
        if out_tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_tx must not be null");
        }
        // SAFETY: `out_tx` was verified non-null above.
        unsafe {
            *out_tx = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        let mut conn = match p.inner.acquire() {
            Ok(c) => c,
            Err(e) => return map_error(&e),
        };
        let tx_id = match conn.begin_tx() {
            Ok(id) => id,
            Err(e) => {
                p.inner.release(conn);
                return map_error(&e);
            }
        };
        clear_last_error();
        let handle = Box::new(ZenonTx {
            pool: Arc::clone(&p.inner),
            conn: Some(conn),
            tx_id,
            finished: false,
        });
        // SAFETY: `out_tx` was verified non-null above.
        unsafe {
            *out_tx = Box::into_raw(handle);
        }
        ZenonStatus::Ok
    })
}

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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_commit(tx: *mut ZenonTx) -> ZenonStatus {
    guard_status(|| {
        if tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "tx must not be null");
        }
        // SAFETY: `tx` was allocated by `Box::into_raw` in `zenon_tx_begin` and is consumed here.
        let mut t = unsafe { Box::from_raw(tx) };
        t.finished = true;
        let Some(mut conn) = t.conn.take() else {
            return fail(ZenonStatus::InvalidArg, "transaction already closed");
        };
        let res = conn.commit_tx(t.tx_id);
        t.pool.release(conn);
        match res {
            Ok(()) => {
                clear_last_error();
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_rollback(tx: *mut ZenonTx) -> ZenonStatus {
    guard_status(|| {
        if tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "tx must not be null");
        }
        // SAFETY: `tx` was allocated by `Box::into_raw` in `zenon_tx_begin` and is consumed here.
        let mut t = unsafe { Box::from_raw(tx) };
        t.finished = true;
        let Some(mut conn) = t.conn.take() else {
            return fail(ZenonStatus::InvalidArg, "transaction already closed");
        };
        let res = conn.rollback_tx(t.tx_id);
        t.pool.release(conn);
        match res {
            Ok(()) => {
                clear_last_error();
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_chunk_count(res: *const ZenonResult) -> usize {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.raw_chunks.len() }
}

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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_rows_affected(res: *const ZenonResult) -> u64 {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.rows_affected }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_row_count(res: *const ZenonResult) -> usize {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.rows.len() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_col_count(res: *const ZenonResult) -> usize {
    if res.is_null() {
        return 0;
    }
    // SAFETY: `res` was verified non-null above.
    unsafe { (*res).inner.columns.len() }
}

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
            && matches!(cell, WireValue::Uuid(_) | WireValue::Ulid(_))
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_result_free(res: *mut ZenonResult) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if res.is_null() {
            return;
        }
        // SAFETY: `res` was allocated by `Box::into_raw`.
        let _ = unsafe { Box::from_raw(res) };
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_null_safety_and_last_error() {
        let mut pool: *mut ZenonPool = ptr::null_mut();
        // SAFETY: Testing explicit null-pointer validation paths across all FFI entrypoints.
        unsafe {
            assert_eq!(
                zenon_pool_connect(ptr::null(), &mut pool),
                ZenonStatus::InvalidArg
            );
            let err = CStr::from_ptr(zenon_last_error()).to_str().unwrap();
            assert!(err.contains("cfg"));

            assert_eq!(zenon_pool_ping(ptr::null_mut()), ZenonStatus::InvalidArg);
            assert_eq!(
                zenon_query(ptr::null_mut(), ptr::null(), ptr::null_mut()),
                ZenonStatus::InvalidArg
            );
            assert_eq!(zenon_result_chunk_count(ptr::null()), 0);
            assert_eq!(zenon_result_row_count(ptr::null()), 0);
            assert_eq!(zenon_result_col_count(ptr::null()), 0);
            assert_eq!(zenon_result_rows_affected(ptr::null()), 0);
            assert!(zenon_result_col_name(ptr::null(), 0).is_null());
            assert_eq!(zenon_result_col_type(ptr::null(), 0), 0);
            assert_eq!(zenon_result_is_null(ptr::null(), 0, 0), -1);

            let mut ptr_out: *const u8 = ptr::null();
            let mut len_out: usize = 0;
            let mut col_flag: u8 = 0;
            assert_eq!(
                zenon_result_chunk_raw(ptr::null(), 0, &mut ptr_out, &mut len_out, &mut col_flag),
                ZenonStatus::InvalidArg
            );

            zenon_pool_close(ptr::null_mut());
            zenon_stmt_close(ptr::null_mut());
            zenon_result_free(ptr::null_mut());
        }
    }

    #[test]
    fn ffi_uuid_ulid_format_and_params() {
        let u = zenon_core::Uuid7Gen::next_id();
        let l = zenon_core::UlidGen::next_id();
        let u_str = format_uuid_string(&u);
        let l_str = format_ulid_string(&l);
        let qr = QueryResult {
            columns: vec![
                zenon_client::WireColDesc {
                    name: "u".into(),
                    col_type: WireColType::Uuid,
                },
                zenon_client::WireColDesc {
                    name: "l".into(),
                    col_type: WireColType::Ulid,
                },
            ],
            rows: vec![vec![WireValue::Uuid(u), WireValue::Ulid(l)]],
            rows_affected: 1,
            tag: "SELECT 1".into(),
            raw_chunks: Vec::new(),
        };
        let res = Box::into_raw(Box::new(ZenonResult::from_query_result(qr)));
        // SAFETY: `res` is a valid non-null pointer created above and freed below.
        unsafe {
            assert_eq!(zenon_result_col_type(res, 0), 7);
            assert_eq!(zenon_result_col_type(res, 1), 8);
            let mut ptr_out: *const u8 = ptr::null();
            let mut len_out: usize = 0;
            assert_eq!(
                zenon_result_get_bytes(res, 0, 0, &mut ptr_out, &mut len_out),
                ZenonStatus::Ok
            );
            assert_eq!(
                std::slice::from_raw_parts(ptr_out, len_out),
                u_str.as_bytes()
            );
            assert_eq!(
                zenon_result_get_bytes(res, 0, 1, &mut ptr_out, &mut len_out),
                ZenonStatus::Ok
            );
            assert_eq!(
                std::slice::from_raw_parts(ptr_out, len_out),
                l_str.as_bytes()
            );
            zenon_result_free(res);
        }

        let params = [
            ZenonParam {
                tag: 7,
                _pad: [0; 7],
                i64_val: 0,
                f64_val: 0.0,
                bytes_ptr: u.as_ptr(),
                bytes_len: u.len(),
            },
            ZenonParam {
                tag: 8,
                _pad: [0; 7],
                i64_val: 0,
                f64_val: 0.0,
                bytes_ptr: l_str.as_ptr(),
                bytes_len: l_str.len(),
            },
        ];
        let decoded = decode_ffi_params(params.as_ptr(), params.len()).unwrap();
        assert_eq!(decoded, vec![WireValue::Uuid(u), WireValue::Ulid(l)]);
    }
}
