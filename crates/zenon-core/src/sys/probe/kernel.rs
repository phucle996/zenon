use std::ffi::CStr;
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{AlignedBuf, Result, SECTOR_SIZE, ZenonError};

const IORING_SETUP_SQPOLL: u32 = 1 << 1;
const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

const IORING_UNREGISTER_FILES: libc::c_uint = 3;
const IORING_REGISTER_PROBE: libc::c_uint = 8;
const IORING_REGISTER_FILES2: libc::c_uint = 13;
const IORING_REGISTER_PBUF_RING: libc::c_uint = 22;
const IORING_UNREGISTER_PBUF_RING: libc::c_uint = 23;

const IORING_RSRC_REGISTER_SPARSE: u32 = 1 << 0;
const IO_URING_OP_SUPPORTED: u16 = 1 << 0;

const IORING_OP_FSYNC: u8 = 3;
const IORING_OP_READ_FIXED: u8 = 4;
const IORING_OP_WRITE_FIXED: u8 = 5;
const IORING_OP_ACCEPT: u8 = 13;
const IORING_OP_RECV: u8 = 27;
const IORING_OP_SEND_ZC: u8 = 47;

const PROBE_MAX_OPS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct IoSqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IoCqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IoUringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: IoSqringOffsets,
    cq_off: IoCqringOffsets,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IoUringProbeOp {
    op: u8,
    resv: u8,
    flags: u16,
    resv2: u32,
}

#[repr(C)]
struct IoUringProbeBuf {
    last_op: u8,
    ops_len: u8,
    resv: u16,
    resv2: [u32; 3],
    ops: [IoUringProbeOp; PROBE_MAX_OPS],
}

#[repr(C)]
struct IoUringRsrcRegister {
    nr: u32,
    flags: u32,
    resv2: u64,
    data: u64,
    tags: u64,
}

#[repr(C)]
struct IoUringBufReg {
    ring_addr: u64,
    ring_entries: u32,
    bgid: u16,
    flags: u16,
    min_left: u32,
    resv: [u32; 5],
}

const _: () = assert!(std::mem::size_of::<IoUringParams>() == 120);
const _: () = assert!(std::mem::size_of::<IoUringRsrcRegister>() == 32);
const _: () = assert!(std::mem::size_of::<IoUringBufReg>() == 40);
const _: () = assert!(std::mem::size_of::<IoUringProbeOp>() == 8);

impl IoUringProbeBuf {
    #[inline]
    fn is_supported(&self, op: u8) -> bool {
        let idx = op as usize;
        op <= self.last_op
            && idx < (self.ops_len as usize).min(PROBE_MAX_OPS)
            && (self.ops[idx].flags & IO_URING_OP_SUPPORTED) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KernelGeneration {
    Legacy,
    V6_1,
    V6_6,
    V6_8,
    V6_11,
    V6_12,
    V6_15,
    V7_0Plus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCapabilities {
    pub version: KernelVersion,
    pub generation: KernelGeneration,
    pub single_issuer: bool,
    pub defer_taskrun: bool,
    pub coop_taskrun: bool,
    pub fixed_files: bool,
    pub read_write_fixed: bool,
    pub pbuf_ring: bool,
    pub send_zc: bool,
    pub accept_multi: bool,
    pub recv_multi: bool,
    pub sqpoll: bool,
    pub rwf_atomic: bool,
    pub zcrx_ready: bool,
    pub bbr_available: bool,
    pub ktls_available: bool,
}

fn parse_kernel_version() -> Result<KernelVersion> {
    // SAFETY: utsname is a plain POD C struct zero-initialized before libc::uname populates it.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: uts points to valid writable storage for libc::uname.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: kernel guarantees NUL-terminated ASCII release string in uts.release.
    let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
        .to_str()
        .map_err(|e| ZenonError::KernelUnsupported(format!("invalid uname release: {e}")))?;

    let mut parts = release.split('.').map(|seg| {
        let digits: &str = seg
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap_or("0");
        digits.parse::<u16>().unwrap_or(0)
    });
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    Ok(KernelVersion {
        major,
        minor,
        patch,
    })
}

fn classify_generation(v: KernelVersion) -> KernelGeneration {
    match (v.major, v.minor) {
        (7.., _) => KernelGeneration::V7_0Plus,
        (6, 15..) => KernelGeneration::V6_15,
        (6, 12..=14) => KernelGeneration::V6_12,
        (6, 11) => KernelGeneration::V6_11,
        (6, 8..=10) => KernelGeneration::V6_8,
        (6, 6..=7) => KernelGeneration::V6_6,
        (6, 1..=5) => KernelGeneration::V6_1,
        _ => KernelGeneration::Legacy,
    }
}

pub fn probe_kernel_capabilities() -> Result<KernelCapabilities> {
    probe_kernel()
}

pub fn probe_kernel() -> Result<KernelCapabilities> {
    let version = parse_kernel_version()?;
    let generation = classify_generation(version);

    let mut single_issuer = false;
    let mut defer_taskrun = false;
    let mut coop_taskrun = false;
    let mut fixed_files = false;
    let mut read_write_fixed = false;
    let mut pbuf_ring = false;
    let mut send_zc = false;
    let mut accept_multi = false;
    let mut recv_multi = false;

    // SAFETY: `IoUringParams` is a zero-initialized C ABI POD struct matching `struct io_uring_params`.
    let mut params: IoUringParams = unsafe { std::mem::zeroed() };
    params.flags =
        IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_COOP_TASKRUN;

    // SAFETY: `SYS_io_uring_setup` takes `(entries: u32, params: *mut IoUringParams)` and returns a ring fd or -1.
    let ring_fd = unsafe {
        libc::syscall(
            libc::SYS_io_uring_setup,
            32u32 as libc::c_uint,
            &raw mut params,
        )
    };
    if ring_fd >= 0 {
        let fd = ring_fd as libc::c_int;
        single_issuer = true;
        defer_taskrun = true;
        coop_taskrun = true;

        // SAFETY: `IoUringProbeBuf` is a zero-initialized C ABI struct with space for `PROBE_MAX_OPS` entries.
        let mut probe: IoUringProbeBuf = unsafe { std::mem::zeroed() };
        // SAFETY: valid ring fd and writable `IoUringProbeBuf` of `PROBE_MAX_OPS` slots.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                fd,
                IORING_REGISTER_PROBE,
                (&raw mut probe).cast::<libc::c_void>(),
                PROBE_MAX_OPS as libc::c_uint,
            )
        };
        if rc == 0 {
            read_write_fixed = probe.is_supported(IORING_OP_READ_FIXED)
                && probe.is_supported(IORING_OP_WRITE_FIXED)
                && probe.is_supported(IORING_OP_FSYNC);
            send_zc = probe.is_supported(IORING_OP_SEND_ZC);
            accept_multi = probe.is_supported(IORING_OP_ACCEPT);
            recv_multi = probe.is_supported(IORING_OP_RECV);
        }

        let rsrc_reg = IoUringRsrcRegister {
            nr: 8,
            flags: IORING_RSRC_REGISTER_SPARSE,
            resv2: 0,
            data: 0,
            tags: 0,
        };
        // SAFETY: valid ring fd and `IoUringRsrcRegister` matching kernel `IORING_REGISTER_FILES2` ABI.
        fixed_files = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                fd,
                IORING_REGISTER_FILES2,
                (&raw const rsrc_reg).cast::<libc::c_void>(),
                std::mem::size_of::<IoUringRsrcRegister>() as libc::c_uint,
            )
        } == 0;
        if fixed_files {
            // SAFETY: unregisters sparse fixed file table before closing ring fd.
            unsafe {
                libc::syscall(
                    libc::SYS_io_uring_register,
                    fd,
                    IORING_UNREGISTER_FILES,
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_uint,
                );
            }
        }

        let pbuf_mem = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
        let buf_reg = IoUringBufReg {
            ring_addr: pbuf_mem.as_ptr() as u64,
            ring_entries: 16,
            bgid: 0,
            flags: 0,
            min_left: 0,
            resv: [0; 5],
        };
        // SAFETY: `pbuf_mem` is page-aligned and remains alive until unregister completes below.
        pbuf_ring = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                fd,
                IORING_REGISTER_PBUF_RING,
                (&raw const buf_reg).cast::<libc::c_void>(),
                1 as libc::c_uint,
            )
        } == 0;
        if pbuf_ring {
            let unreg = IoUringBufReg {
                ring_addr: 0,
                ring_entries: 0,
                bgid: 0,
                flags: 0,
                min_left: 0,
                resv: [0; 5],
            };
            // SAFETY: unregisters pbuf ring before `pbuf_mem` is dropped.
            unsafe {
                libc::syscall(
                    libc::SYS_io_uring_register,
                    fd,
                    IORING_UNREGISTER_PBUF_RING,
                    (&raw const unreg).cast::<libc::c_void>(),
                    1 as libc::c_uint,
                );
            }
        }

        // SAFETY: `fd` is uniquely owned by this probe call.
        unsafe {
            libc::close(fd);
        }
    }

    // SAFETY: zero-initialized C ABI struct for SQPOLL probe.
    let mut sqpoll_params: IoUringParams = unsafe { std::mem::zeroed() };
    sqpoll_params.flags = IORING_SETUP_SQPOLL;
    sqpoll_params.sq_thread_idle = 50;
    // SAFETY: `SYS_io_uring_setup` probes SQPOLL privilege availability.
    let sqpoll_fd = unsafe {
        libc::syscall(
            libc::SYS_io_uring_setup,
            8u32 as libc::c_uint,
            &raw mut sqpoll_params,
        )
    };
    let sqpoll = if sqpoll_fd >= 0 {
        // SAFETY: `sqpoll_fd` is uniquely owned by this probe call.
        unsafe {
            libc::close(sqpoll_fd as libc::c_int);
        }
        true
    } else {
        false
    };

    let rwf_atomic = (version.major, version.minor) >= (6, 11);
    let zcrx_ready = (version.major, version.minor) >= (6, 15);

    let bbr_available = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .map(|s| s.split_whitespace().any(|tok| tok == "bbr"))
        .unwrap_or(false);
    let ktls_available =
        Path::new("/proc/net/tls_stat").exists() || Path::new("/sys/module/tls").exists();

    Ok(KernelCapabilities {
        version,
        generation,
        single_issuer,
        defer_taskrun,
        coop_taskrun,
        fixed_files,
        read_write_fixed,
        pbuf_ring,
        send_zc,
        accept_multi,
        recv_multi,
        sqpoll,
        rwf_atomic,
        zcrx_ready,
        bbr_available,
        ktls_available,
    })
}
