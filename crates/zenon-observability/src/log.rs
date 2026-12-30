use std::cell::{Cell, UnsafeCell};
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use zenon_core::CoreClock;

pub const LOG_RING_CAPACITY: usize = 512;
const LOG_RING_MASK: usize = LOG_RING_CAPACITY - 1;
pub const LOG_MSG_CAP: usize = 224;

const _: () = assert!(LOG_RING_CAPACITY.is_power_of_two());

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl LogLevel {
    pub fn from_str_name(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("debug") {
            Some(Self::Debug)
        } else if trimmed.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if trimmed.eq_ignore_ascii_case("warn") || trimmed.eq_ignore_ascii_case("warning") {
            Some(Self::Warn)
        } else if trimmed.eq_ignore_ascii_case("error") {
            Some(Self::Error)
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    #[inline(always)]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Debug,
            1 => Self::Info,
            2 => Self::Warn,
            _ => Self::Error,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    pub fn from_str_name(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("text") {
            Some(Self::Text)
        } else if trimmed.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else {
            None
        }
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct LogRecord {
    pub ts_ns: u64,
    pub core_id: u16,
    pub level: u8,
    pub len: u8,
    pub ns_id: u32,
    pub event: u16,
    pub _pad: [u8; 6],
    pub msg: [u8; LOG_MSG_CAP],
}

const _: () = assert!(std::mem::size_of::<LogRecord>() == 256);
const _: () = assert!(std::mem::align_of::<LogRecord>() == 64);

impl LogRecord {
    const fn empty() -> Self {
        Self {
            ts_ns: 0,
            core_id: 0,
            level: LogLevel::Info as u8,
            len: 0,
            ns_id: 0,
            event: 0,
            _pad: [0; 6],
            msg: [0; LOG_MSG_CAP],
        }
    }

    #[inline]
    pub fn msg_str(&self) -> &str {
        let n = (self.len as usize).min(LOG_MSG_CAP);
        std::str::from_utf8(&self.msg[..n]).unwrap_or("")
    }
}

#[repr(align(64))]
struct AlignedIndex(AtomicUsize);

#[repr(align(64))]
struct AlignedCounter(AtomicU64);

#[repr(align(64))]
struct RingSlots(Box<[UnsafeCell<LogRecord>]>);

#[repr(C)]
struct CoreLogRing {
    slots: RingSlots,
    head: AlignedIndex,
    tail: AlignedIndex,
    dropped: AlignedCounter,
}

const _: () = assert!(std::mem::offset_of!(CoreLogRing, head) == 64);
const _: () = assert!(std::mem::offset_of!(CoreLogRing, tail) == 128);
const _: () = assert!(std::mem::offset_of!(CoreLogRing, dropped) == 192);

// SAFETY: `LogProducer` is `!Sync` and `LogConsumer` requires `&mut self`, so at most one
// producer thread writes `slots[tail & mask]` before Release store on `tail` and at most one
// consumer thread reads `slots[head & mask]` after Acquire load on `tail`.
unsafe impl Sync for CoreLogRing {}
// SAFETY: Ring ownership is shared via `Arc` between the unique producer and unique consumer.
unsafe impl Send for CoreLogRing {}

impl CoreLogRing {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(LOG_RING_CAPACITY);
        for _ in 0..LOG_RING_CAPACITY {
            slots.push(UnsafeCell::new(LogRecord::empty()));
        }
        Self {
            slots: RingSlots(slots.into_boxed_slice()),
            head: AlignedIndex(AtomicUsize::new(0)),
            tail: AlignedIndex(AtomicUsize::new(0)),
            dropped: AlignedCounter(AtomicU64::new(0)),
        }
    }

    #[inline]
    fn push(&self, rec: LogRecord, cached_head: &Cell<usize>) -> bool {
        let tail = self.tail.0.load(Ordering::Relaxed);
        let mut head = cached_head.get();
        if tail.wrapping_sub(head) >= LOG_RING_CAPACITY {
            head = self.head.0.load(Ordering::Acquire);
            cached_head.set(head);
            if tail.wrapping_sub(head) >= LOG_RING_CAPACITY {
                self.dropped.0.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let idx = tail & LOG_RING_MASK;
        // SAFETY: `slots.len() == LOG_RING_CAPACITY` (power of 2) so `idx < LOG_RING_CAPACITY`,
        // and the single `!Sync` producer exclusively owns slot `idx` while `tail - head < cap`.
        unsafe {
            self.slots.0.get_unchecked(idx).get().write(rec);
        }
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    #[inline]
    fn pop(&self, cached_tail: &mut usize) -> Option<LogRecord> {
        let head = self.head.0.load(Ordering::Relaxed);
        if head == *cached_tail {
            *cached_tail = self.tail.0.load(Ordering::Acquire);
            if head == *cached_tail {
                return None;
            }
        }
        let idx = head & LOG_RING_MASK;
        // SAFETY: `idx < LOG_RING_CAPACITY`, and `head != tail` after Acquire load guarantees the
        // producer published `slots[idx]` with a matching Release store.
        let rec = unsafe { self.slots.0.get_unchecked(idx).get().read() };
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(rec)
    }

    #[inline(always)]
    fn dropped(&self) -> u64 {
        self.dropped.0.load(Ordering::Relaxed)
    }
}

pub struct LogProducer {
    core_id: u16,
    min_level: LogLevel,
    cached_head: Cell<usize>,
    ring: Arc<CoreLogRing>,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<LogProducer>();
    assert_send::<LogConsumer>();
};

#[inline(always)]
fn truncate_utf8_len(msg: &[u8], cap: usize) -> usize {
    if msg.len() <= cap {
        return msg.len();
    }
    let mut end = cap;
    let floor = cap.saturating_sub(3);
    while end > floor && (msg[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    end
}

impl LogProducer {
    #[inline]
    pub fn emit(&self, level: LogLevel, ns_id: u32, event: u16, msg: &[u8]) -> bool {
        if level < self.min_level {
            return true;
        }
        self.emit_slow(level, ns_id, event, msg)
    }

    #[cold]
    #[inline(never)]
    fn emit_slow(&self, level: LogLevel, ns_id: u32, event: u16, msg: &[u8]) -> bool {
        let mut rec = LogRecord::empty();
        rec.ts_ns = CoreClock::coarse_ns();
        rec.core_id = self.core_id;
        rec.level = level as u8;
        rec.ns_id = ns_id;
        rec.event = event;
        let copy_len = truncate_utf8_len(msg, LOG_MSG_CAP);
        rec.len = copy_len as u8;
        rec.msg[..copy_len].copy_from_slice(&msg[..copy_len]);
        self.ring.push(rec, &self.cached_head)
    }

    #[inline(always)]
    pub fn dropped(&self) -> u64 {
        self.ring.dropped()
    }
}

pub struct LogConsumer {
    format: LogFormat,
    cached_tail: usize,
    ring: Arc<CoreLogRing>,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
}

impl LogConsumer {
    fn drain_into_buffers(&mut self, max_batch: usize) -> usize {
        self.stdout_buf.clear();
        self.stderr_buf.clear();
        let mut count = 0usize;
        while count < max_batch {
            let Some(rec) = self.ring.pop(&mut self.cached_tail) else {
                break;
            };
            let lvl = LogLevel::from_u8(rec.level);
            let dst = if lvl >= LogLevel::Warn {
                &mut self.stderr_buf
            } else {
                &mut self.stdout_buf
            };
            format_log_record(&rec, self.format, dst);
            count += 1;
        }
        count
    }

    pub fn drain_to_writers<W1: Write, W2: Write>(
        &mut self,
        max_batch: usize,
        out: &mut W1,
        err: &mut W2,
    ) -> usize {
        let count = self.drain_into_buffers(max_batch);
        if !self.stdout_buf.is_empty() {
            let _ = out.write_all(&self.stdout_buf);
        }
        if !self.stderr_buf.is_empty() {
            let _ = err.write_all(&self.stderr_buf);
        }
        count
    }

    pub fn drain_to_stdio(&mut self, max_batch: usize) -> usize {
        let count = self.drain_into_buffers(max_batch);
        if !self.stdout_buf.is_empty() {
            let mut out = io::stdout().lock();
            let _ = out.write_all(&self.stdout_buf);
        }
        if !self.stderr_buf.is_empty() {
            let mut err = io::stderr().lock();
            let _ = err.write_all(&self.stderr_buf);
        }
        count
    }

    #[inline(always)]
    pub fn dropped(&self) -> u64 {
        self.ring.dropped()
    }
}

pub fn create_core_log_channel(
    core_id: u16,
    min_level: LogLevel,
    format: LogFormat,
) -> (LogProducer, LogConsumer) {
    let ring = Arc::new(CoreLogRing::new());
    (
        LogProducer {
            core_id,
            min_level,
            cached_head: Cell::new(0),
            ring: Arc::clone(&ring),
        },
        LogConsumer {
            format,
            cached_tail: 0,
            ring,
            stdout_buf: Vec::with_capacity(4096),
            stderr_buf: Vec::with_capacity(1024),
        },
    )
}

fn format_log_record(rec: &LogRecord, fmt: LogFormat, dst: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let lvl = LogLevel::from_u8(rec.level).as_str();
    let msg = rec.msg_str();
    match fmt {
        LogFormat::Text => {
            let _ = write!(
                dst,
                "ts={} lvl={} core={} ns={} ev={} msg=",
                rec.ts_ns, lvl, rec.core_id, rec.ns_id, rec.event
            );
            for b in msg.bytes() {
                match b {
                    b'\n' => dst.extend_from_slice(b"\\n"),
                    b'\r' => dst.extend_from_slice(b"\\r"),
                    c if c < 0x20 => dst.push(b' '),
                    c => dst.push(c),
                }
            }
            dst.push(b'\n');
        }
        LogFormat::Json => {
            let _ = write!(
                dst,
                "{{\"ts_ns\":{},\"level\":\"{}\",\"core\":{},\"ns\":{},\"event\":{},\"msg\":\"",
                rec.ts_ns, lvl, rec.core_id, rec.ns_id, rec.event
            );
            for b in msg.bytes() {
                match b {
                    b'"' => dst.extend_from_slice(b"\\\""),
                    b'\\' => dst.extend_from_slice(b"\\\\"),
                    b'\n' => dst.extend_from_slice(b"\\n"),
                    b'\r' => dst.extend_from_slice(b"\\r"),
                    b'\t' => dst.extend_from_slice(b"\\t"),
                    c if c < 0x20 => {
                        dst.extend_from_slice(&[
                            b'\\',
                            b'u',
                            b'0',
                            b'0',
                            HEX[(c >> 4) as usize],
                            HEX[(c & 0x0f) as usize],
                        ]);
                    }
                    c => dst.push(c),
                }
            }
            dst.extend_from_slice(b"\"}\n");
        }
    }
}
