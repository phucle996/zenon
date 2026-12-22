use std::ffi::c_char;
use std::ptr;
use std::slice;
use std::time::Duration;

use zenon_client::{ListenStream, NotifyFrame, WatchFrame, WatchOpenOptions, WatchStream};

use crate::{
    ZenonPool, ZenonStatus, ZenonTx, clear_last_error, fail, guard_status, map_error,
    read_opt_cstr, read_req_cstr,
};

pub const ZENON_WATCH_KIND_EVENT: u8 = 0;
pub const ZENON_WATCH_KIND_GAP: u8 = 1;
pub const ZENON_WATCH_KIND_REVOKED: u8 = 2;
pub const ZENON_WATCH_KIND_CLOSED: u8 = 3;

pub const ZENON_NOTIFY_KIND_PUSH: u8 = 0;
pub const ZENON_NOTIFY_KIND_REVOKED: u8 = 1;
pub const ZENON_NOTIFY_KIND_CLOSED: u8 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ZenonWatchEvent {
    pub table_id: u32,
    pub bucket_id: u16,
    pub op: u8,
    pub kind: u8,
    pub lsn: u64,
    pub hlc_ts: u64,
    pub coalesced_count: u32,
    pub _pad: u32,
    pub missed_from_lsn: u64,
    pub resume_lsn: u64,
    pub producer: [c_char; 33],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ZenonNotifyEvent {
    pub channel_hash: u64,
    pub lsn: u64,
    pub hlc_ts: u64,
    pub kind: u8,
    pub _pad: [u8; 7],
    pub producer: [c_char; 33],
}

pub struct ZenonWatch {
    inner: WatchStream,
}

pub struct ZenonListen {
    inner: ListenStream,
    last_payload: Vec<u8>,
}

fn write_producer_buf(dst: &mut [c_char; 33], src: &str) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let n = bytes.len().min(32);
    for (d, &b) in dst.iter_mut().zip(bytes[..n].iter()) {
        *d = b as c_char;
    }
}

/// # Safety
/// `pool`, `table_name`, and `out_watch` must be null or valid pointers; `group` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_watch_open(
    pool: *mut ZenonPool,
    table_name: *const c_char,
    group: *const c_char,
    coalesced: u8,
    has_resume_lsn: u8,
    resume_lsn: u64,
    out_watch: *mut *mut ZenonWatch,
) -> ZenonStatus {
    guard_status(|| {
        if out_watch.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_watch must not be null");
        }
        // SAFETY: `out_watch` was verified non-null above.
        unsafe {
            *out_watch = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        let table = match read_req_cstr(table_name, "table_name") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let group = match read_opt_cstr(group, "group") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let opts = WatchOpenOptions {
            table,
            group,
            coalesced: coalesced != 0,
            resume_from_lsn: (has_resume_lsn != 0).then_some(resume_lsn),
        };
        match p.inner.open_watch(opts) {
            Ok(stream) => {
                clear_last_error();
                let handle = Box::new(ZenonWatch { inner: stream });
                // SAFETY: `out_watch` was verified non-null above.
                unsafe {
                    *out_watch = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `watch` and `out_event` must be null or valid writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_watch_next(
    watch: *mut ZenonWatch,
    timeout_ms: u32,
    out_event: *mut ZenonWatchEvent,
) -> ZenonStatus {
    guard_status(|| {
        if watch.is_null() {
            return fail(ZenonStatus::InvalidArg, "watch must not be null");
        }
        if out_event.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_event must not be null");
        }
        // SAFETY: `watch` was verified non-null above and has exclusive FFI call access.
        let w = unsafe { &mut *watch };
        let timeout = if timeout_ms == 0 {
            None
        } else {
            Some(Duration::from_millis(timeout_ms as u64))
        };
        match w.inner.next_event(timeout) {
            Ok(None) => ZenonStatus::NotFound,
            Ok(Some(frame)) => {
                let mut ev = ZenonWatchEvent {
                    table_id: 0,
                    bucket_id: 0,
                    op: 0,
                    kind: ZENON_WATCH_KIND_CLOSED,
                    lsn: 0,
                    hlc_ts: 0,
                    coalesced_count: 0,
                    _pad: 0,
                    missed_from_lsn: 0,
                    resume_lsn: 0,
                    producer: [0; 33],
                };
                match frame {
                    WatchFrame::Event(e) => {
                        ev.kind = ZENON_WATCH_KIND_EVENT;
                        ev.table_id = e.table_id.0;
                        ev.bucket_id = e.bucket_id.0;
                        ev.op = e.op as u8;
                        ev.lsn = e.lsn.0;
                        ev.hlc_ts = e.hlc_ts;
                        ev.coalesced_count = e.coalesced_count;
                        write_producer_buf(&mut ev.producer, e.producer.as_str());
                    }
                    WatchFrame::Gap(g) => {
                        ev.kind = ZENON_WATCH_KIND_GAP;
                        ev.table_id = g.table_id.0;
                        ev.missed_from_lsn = g.missed_from_lsn;
                        ev.resume_lsn = g.resume_lsn;
                    }
                    WatchFrame::Revoked => {
                        ev.kind = ZENON_WATCH_KIND_REVOKED;
                    }
                    WatchFrame::Closed => {
                        ev.kind = ZENON_WATCH_KIND_CLOSED;
                    }
                }
                clear_last_error();
                // SAFETY: `out_event` was verified non-null above.
                unsafe {
                    *out_event = ev;
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `watch` must be null or a live `ZenonWatch` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_watch_ack(watch: *mut ZenonWatch, lsn: u64) -> ZenonStatus {
    guard_status(|| {
        if watch.is_null() {
            return fail(ZenonStatus::InvalidArg, "watch must not be null");
        }
        // SAFETY: `watch` was verified non-null above.
        let w = unsafe { &mut *watch };
        match w.inner.ack(lsn) {
            Ok(()) => {
                clear_last_error();
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `watch` must be null or a unique pointer returned by `zenon_watch_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_watch_close(watch: *mut ZenonWatch) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if watch.is_null() {
            return;
        }
        // SAFETY: `watch` was allocated by `Box::into_raw` in `zenon_watch_open`.
        let boxed = unsafe { Box::from_raw(watch) };
        boxed.inner.close();
    }));
}

/// # Safety
/// `pool` and `out_listen` must be null or valid pointers; `channel` and `group` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_listen_open(
    pool: *mut ZenonPool,
    channel: *const c_char,
    group: *const c_char,
    out_listen: *mut *mut ZenonListen,
) -> ZenonStatus {
    guard_status(|| {
        if out_listen.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_listen must not be null");
        }
        // SAFETY: `out_listen` was verified non-null above.
        unsafe {
            *out_listen = ptr::null_mut();
        }
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        let ch = match read_req_cstr(channel, "channel") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let grp = match read_opt_cstr(group, "group") {
            Ok(v) => v,
            Err(st) => return st,
        };
        match p.inner.open_listen(&ch, grp.as_deref()) {
            Ok(stream) => {
                clear_last_error();
                let handle = Box::new(ZenonListen {
                    inner: stream,
                    last_payload: Vec::new(),
                });
                // SAFETY: `out_listen` was verified non-null above.
                unsafe {
                    *out_listen = Box::into_raw(handle);
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `listen` and `out_event` must be null or valid pointers; `out_payload_ptr`/`out_payload_len` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_listen_next(
    listen: *mut ZenonListen,
    timeout_ms: u32,
    out_event: *mut ZenonNotifyEvent,
    out_payload_ptr: *mut *const u8,
    out_payload_len: *mut usize,
) -> ZenonStatus {
    guard_status(|| {
        if listen.is_null() {
            return fail(ZenonStatus::InvalidArg, "listen must not be null");
        }
        if out_event.is_null() {
            return fail(ZenonStatus::InvalidArg, "out_event must not be null");
        }
        // SAFETY: `listen` was verified non-null above.
        let l = unsafe { &mut *listen };
        let timeout = if timeout_ms == 0 {
            None
        } else {
            Some(Duration::from_millis(timeout_ms as u64))
        };
        match l.inner.next_notify(timeout) {
            Ok(None) => ZenonStatus::NotFound,
            Ok(Some(frame)) => {
                let mut ev = ZenonNotifyEvent {
                    channel_hash: 0,
                    lsn: 0,
                    hlc_ts: 0,
                    kind: ZENON_NOTIFY_KIND_CLOSED,
                    _pad: [0; 7],
                    producer: [0; 33],
                };
                l.last_payload.clear();
                match frame {
                    NotifyFrame::Push(p) => {
                        ev.kind = ZENON_NOTIFY_KIND_PUSH;
                        ev.channel_hash = p.channel_hash;
                        ev.lsn = p.lsn.0;
                        ev.hlc_ts = p.hlc_ts;
                        write_producer_buf(&mut ev.producer, p.producer.as_str());
                        l.last_payload = p.payload;
                    }
                    NotifyFrame::Revoked => ev.kind = ZENON_NOTIFY_KIND_REVOKED,
                    NotifyFrame::Closed => ev.kind = ZENON_NOTIFY_KIND_CLOSED,
                }
                clear_last_error();
                // SAFETY: `out_event` and optional payload out pointers are checked non-null before write.
                unsafe {
                    *out_event = ev;
                    if !out_payload_ptr.is_null() {
                        *out_payload_ptr = if l.last_payload.is_empty() {
                            ptr::null()
                        } else {
                            l.last_payload.as_ptr()
                        };
                    }
                    if !out_payload_len.is_null() {
                        *out_payload_len = l.last_payload.len();
                    }
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `listen` must be null or a unique pointer returned by `zenon_listen_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_listen_close(listen: *mut ZenonListen) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if listen.is_null() {
            return;
        }
        // SAFETY: `listen` was allocated by `Box::into_raw` in `zenon_listen_open`.
        let boxed = unsafe { Box::from_raw(listen) };
        boxed.inner.close();
    }));
}

/// # Safety
/// `pool` and `channel` must be valid pointers; `payload` must point to `payload_len` readable bytes if `payload_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_notify(
    pool: *mut ZenonPool,
    channel: *const c_char,
    payload: *const u8,
    payload_len: usize,
    out_delivered: *mut u64,
) -> ZenonStatus {
    guard_status(|| {
        if pool.is_null() {
            return fail(ZenonStatus::InvalidArg, "pool must not be null");
        }
        if payload_len > 0 && payload.is_null() {
            return fail(ZenonStatus::InvalidArg, "payload must not be null");
        }
        // SAFETY: `pool` was verified non-null above.
        let p = unsafe { &*pool };
        let ch = match read_req_cstr(channel, "channel") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let bytes = if payload_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `payload` points to `payload_len` valid bytes.
            unsafe { slice::from_raw_parts(payload, payload_len) }
        };
        match p.inner.notify(&ch, bytes) {
            Ok(n) => {
                clear_last_error();
                if !out_delivered.is_null() {
                    // SAFETY: `out_delivered` was checked non-null.
                    unsafe {
                        *out_delivered = n;
                    }
                }
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}

/// # Safety
/// `tx` and `channel` must be valid pointers; `payload` must point to `payload_len` readable bytes if `payload_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zenon_tx_notify(
    tx: *mut ZenonTx,
    channel: *const c_char,
    payload: *const u8,
    payload_len: usize,
) -> ZenonStatus {
    guard_status(|| {
        if tx.is_null() {
            return fail(ZenonStatus::InvalidArg, "tx must not be null");
        }
        if payload_len > 0 && payload.is_null() {
            return fail(ZenonStatus::InvalidArg, "payload must not be null");
        }
        // SAFETY: `tx` was verified non-null above.
        let t = unsafe { &mut *tx };
        let ch = match read_req_cstr(channel, "channel") {
            Ok(v) => v,
            Err(st) => return st,
        };
        let bytes = if payload_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `payload` points to `payload_len` valid bytes.
            unsafe { slice::from_raw_parts(payload, payload_len) }
        };
        let Some(conn) = t.conn.as_mut() else {
            return fail(ZenonStatus::InvalidArg, "transaction already closed");
        };
        match conn.notify_tx(t.tx_id, &ch, bytes) {
            Ok(()) => {
                clear_last_error();
                ZenonStatus::Ok
            }
            Err(e) => map_error(&e),
        }
    })
}
