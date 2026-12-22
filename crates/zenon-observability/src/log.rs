use std::cell::UnsafeCell;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use zenon_core::CoreClock;

pub const LOG_RING_CAPACITY: usize = 512;
const LOG_RING_MASK: usize = LOG_RING_CAPACITY - 1;
pub const LOG_MSG_CAP: usize = 224;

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
        match s.trim().to_ascii_lowercase().as_str() {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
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
        match s.trim().to_ascii_lowercase().as_str() {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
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

struct CoreLogRing {
    head: AlignedIndex,
    tail: AlignedIndex,
    dropped: AtomicU64,
    slots: Box<[UnsafeCell<LogRecord>]>,
}

// SAFETY: Single-producer (pinned Frontline thread) writes slots[tail] before Release store on tail;
// single-consumer (LogisticsLane thread) reads slots[head] after Acquire load on tail.
unsafe impl Sync for CoreLogRing {}
// SAFETY: Ring ownership is shared via Arc between exactly one producer and one consumer.
unsafe impl Send for CoreLogRing {}

impl CoreLogRing {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(LOG_RING_CAPACITY);
        for _ in 0..LOG_RING_CAPACITY {
            slots.push(UnsafeCell::new(LogRecord::empty()));
        }
        Self {
            head: AlignedIndex(AtomicUsize::new(0)),
            tail: AlignedIndex(AtomicUsize::new(0)),
            dropped: AtomicU64::new(0),
            slots: slots.into_boxed_slice(),
        }
    }

    #[inline]
    fn push(&self, rec: LogRecord) -> bool {
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= LOG_RING_CAPACITY {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let slot = &self.slots[tail & LOG_RING_MASK];
        // SAFETY: Single producer owns slot at `tail & mask` while `tail - head < cap`.
        unsafe {
            slot.get().write(rec);
        }
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    #[inline]
    fn pop(&self) -> Option<LogRecord> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let slot = &self.slots[head & LOG_RING_MASK];
        // SAFETY: Single consumer reads slot published by Release store on `tail`.
        let rec = unsafe { slot.get().read() };
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(rec)
    }

    #[inline]
    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

pub struct LogProducer {
    core_id: u16,
    min_level: LogLevel,
    ring: Arc<CoreLogRing>,
}

impl LogProducer {
    #[inline]
    pub fn emit(&self, level: LogLevel, ns_id: u32, event: u16, msg: &[u8]) -> bool {
        if level < self.min_level {
            return true;
        }
        let mut rec = LogRecord::empty();
        rec.ts_ns = CoreClock::coarse_ns();
        rec.core_id = self.core_id;
        rec.level = level as u8;
        rec.ns_id = ns_id;
        rec.event = event;
        let copy_len = msg.len().min(LOG_MSG_CAP);
        rec.len = copy_len as u8;
        rec.msg[..copy_len].copy_from_slice(&msg[..copy_len]);
        self.ring.push(rec)
    }

    #[inline]
    pub fn dropped(&self) -> u64 {
        self.ring.dropped()
    }
}

pub struct LogConsumer {
    format: LogFormat,
    ring: Arc<CoreLogRing>,
    stdout_buf: Vec<u8>,
    stderr_buf: Vec<u8>,
}

impl LogConsumer {
    pub fn drain_to_writers<W1: Write, W2: Write>(
        &mut self,
        max_batch: usize,
        out: &mut W1,
        err: &mut W2,
    ) -> usize {
        self.stdout_buf.clear();
        self.stderr_buf.clear();
        let mut count = 0usize;
        while count < max_batch {
            let Some(rec) = self.ring.pop() else {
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
        if !self.stdout_buf.is_empty() {
            let _ = out.write_all(&self.stdout_buf);
        }
        if !self.stderr_buf.is_empty() {
            let _ = err.write_all(&self.stderr_buf);
        }
        count
    }

    pub fn drain_to_stdio(&mut self, max_batch: usize) -> usize {
        let mut out = io::stdout().lock();
        let mut err = io::stderr().lock();
        self.drain_to_writers(max_batch, &mut out, &mut err)
    }

    #[inline]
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
            ring: Arc::clone(&ring),
        },
        LogConsumer {
            format,
            ring,
            stdout_buf: Vec::with_capacity(4096),
            stderr_buf: Vec::with_capacity(1024),
        },
    )
}

fn format_log_record(rec: &LogRecord, fmt: LogFormat, dst: &mut Vec<u8>) {
    let lvl = LogLevel::from_u8(rec.level).as_str();
    let msg = rec.msg_str();
    match fmt {
        LogFormat::Text => {
            let _ = writeln!(
                dst,
                "ts={} lvl={} core={} ns={} ev={} msg={}",
                rec.ts_ns, lvl, rec.core_id, rec.ns_id, rec.event, msg
            );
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
                    c if c < 0x20 => {}
                    c => dst.push(c),
                }
            }
            dst.extend_from_slice(b"\"}\n");
        }
    }
}
