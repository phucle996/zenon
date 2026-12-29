mod conn;
mod query;
mod result;
mod stream;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use zenon_client::{PreparedStmt, QueryResult, ZenonConn, ZenonError};

pub use conn::{
    zenon_pool_connect, zenon_pool_connect_with_producer, zenon_pool_ping, zenon_pool_producer_id,
    zenon_tx_begin, zenon_tx_commit, zenon_tx_rollback,
};
pub use query::{
    zenon_exec_prepared, zenon_prepare, zenon_query, zenon_query_params, zenon_tx_exec_prepared,
    zenon_tx_query, zenon_tx_query_params,
};
pub use result::{
    zenon_result_chunk_count, zenon_result_chunk_raw, zenon_result_col_count,
    zenon_result_col_name, zenon_result_col_type, zenon_result_get_bool, zenon_result_get_bytes,
    zenon_result_get_f64, zenon_result_get_i64, zenon_result_is_null, zenon_result_row_count,
    zenon_result_rows_affected,
};
pub use stream::{
    ZenonListen, ZenonNotifyEvent, ZenonWatch, ZenonWatchEvent, zenon_listen_close,
    zenon_listen_next, zenon_listen_open, zenon_notify, zenon_tx_notify, zenon_watch_ack,
    zenon_watch_close, zenon_watch_next, zenon_watch_open,
};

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
    pub producer_id: *const c_char,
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
    pub(crate) inner: Arc<zenon_client::ZenonPool>,
    pub(crate) producer_cstr: CString,
}

pub struct ZenonStmt {
    pub(crate) inner: PreparedStmt,
}

pub struct ZenonTx {
    pub(crate) pool: Arc<zenon_client::ZenonPool>,
    pub(crate) conn: Option<ZenonConn>,
    pub(crate) tx_id: u64,
    pub(crate) finished: bool,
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
    pub(crate) inner: QueryResult,
    pub(crate) col_names: Vec<CString>,
    pub(crate) id_col_slots: Vec<Option<usize>>,
    pub(crate) id_col_count: usize,
    pub(crate) formatted_ids: Vec<String>,
}

pub(crate) fn sanitize_cstring(s: &str) -> CString {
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

pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::default();
    });
}

pub(crate) fn fail(status: ZenonStatus, msg: &str) -> ZenonStatus {
    set_last_error(msg);
    status
}

pub(crate) fn map_error(err: &ZenonError) -> ZenonStatus {
    set_last_error(&err.to_string());
    match err {
        ZenonError::InvalidArg(_)
        | ZenonError::InvalidSql(_)
        | ZenonError::NumericOverflow(_)
        | ZenonError::DivisionByZero(_)
        | ZenonError::CheckViolation(_) => ZenonStatus::InvalidArg,
        ZenonError::Io(_) | ZenonError::Timeout(_) | ZenonError::QueryCanceled(_) => {
            ZenonStatus::Io
        }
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
        | ZenonError::LockNotAvailable(_)
        | ZenonError::DeadlockDetected(_)
        | ZenonError::QuotaExceeded(_)
        | ZenonError::OutOfMemory(_)
        | ZenonError::Full(_) => ZenonStatus::Internal,
    }
}

pub(crate) fn guard_status<F: FnOnce() -> ZenonStatus>(f: F) -> ZenonStatus {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status,
        Err(_) => fail(ZenonStatus::Internal, "panic caught at FFI boundary"),
    }
}

pub(crate) fn read_opt_cstr(
    ptr: *const c_char,
    field: &str,
) -> Result<Option<String>, ZenonStatus> {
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

pub(crate) fn read_req_cstr(ptr: *const c_char, field: &str) -> Result<String, ZenonStatus> {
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

const SDK_VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

#[unsafe(no_mangle)]
pub extern "C" fn zenon_sdk_version() -> *const c_char {
    SDK_VERSION_CSTR.as_ptr().cast::<c_char>()
}

#[unsafe(no_mangle)]
pub extern "C" fn zenon_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// # Safety
/// `pool` must be null or a unique pointer returned by `zenon_pool_connect`.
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

/// # Safety
/// `stmt` must be null or a unique pointer returned by `zenon_prepare`.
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

/// # Safety
/// `res` must be null or a unique pointer returned by a query function.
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
