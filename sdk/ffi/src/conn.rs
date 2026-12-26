use std::ffi::c_char;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;

use zenon_client::ClientConfig;

use crate::{
    ZenonConfig, ZenonPool, ZenonStatus, ZenonTx, clear_last_error, fail, guard_status, map_error,
    read_opt_cstr, read_req_cstr, sanitize_cstring,
};

fn pool_connect_inner(
    cfg: *const ZenonConfig,
    producer_override: *const c_char,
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
        let producer_ptr = if !producer_override.is_null() {
            producer_override
        } else {
            raw.producer_id
        };
        let producer_id = match read_req_cstr(producer_ptr, "producer_id") {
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
            producer_id,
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
                let producer_cstr = sanitize_cstring(pool.producer_id());
                let handle = Box::new(ZenonPool {
                    inner: Arc::new(pool),
                    producer_cstr,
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

/// # Safety
/// `cfg` (with valid NUL-terminated string fields) and `out_pool` must be null or valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_pool_connect(
    cfg: *const ZenonConfig,
    out_pool: *mut *mut ZenonPool,
) -> ZenonStatus {
    pool_connect_inner(cfg, ptr::null(), out_pool)
}

/// # Safety
/// `cfg`, `producer_id`, and `out_pool` must be null or valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_pool_connect_with_producer(
    cfg: *const ZenonConfig,
    producer_id: *const c_char,
    out_pool: *mut *mut ZenonPool,
) -> ZenonStatus {
    pool_connect_inner(cfg, producer_id, out_pool)
}

/// # Safety
/// `pool` must be null or a live `ZenonPool` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_pool_producer_id(pool: *const ZenonPool) -> *const c_char {
    if pool.is_null() {
        return ptr::null();
    }
    // SAFETY: `pool` was verified non-null above; returned pointer lives for pool lifetime.
    unsafe { (*pool).producer_cstr.as_ptr() }
}

/// # Safety
/// `pool` must be null or a live pointer returned by `zenon_pool_connect`.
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

/// # Safety
/// `pool` must be null or a live `ZenonPool` pointer; `out_tx` must be null or writable.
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

/// # Safety
/// `tx` must be null or a unique pointer returned by `zenon_tx_begin` (consumed on call).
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

/// # Safety
/// `tx` must be null or a unique pointer returned by `zenon_tx_begin` (consumed on call).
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
