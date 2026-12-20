use std::ffi::CStr;
use std::fmt;
use std::fs;
use std::path::Path;

use io_uring::{IoUring, Probe, opcode};
use serde::{Deserialize, Serialize};

use crate::{AlignedBuf, Result, SECTOR_SIZE, ZenonError};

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

pub fn probe_kernel() -> Result<KernelCapabilities> {
    let version = parse_kernel_version()?;
    let generation = classify_generation(version);

    let ring: IoUring = IoUring::builder()
        .setup_single_issuer()
        .setup_defer_taskrun()
        .setup_coop_taskrun()
        .build(32)
        .map_err(|e| {
            ZenonError::KernelUnsupported(format!(
                "io_uring SINGLE_ISSUER|DEFER_TASKRUN|COOP_TASKRUN required (Linux 6.1+, found {version}): {e}"
            ))
        })?;

    let mut probe = Probe::new();
    ring.submitter()
        .register_probe(&mut probe)
        .map_err(|e| ZenonError::KernelUnsupported(format!("io_uring register_probe: {e}")))?;

    let read_write_fixed = probe.is_supported(opcode::ReadFixed::CODE)
        && probe.is_supported(opcode::WriteFixed::CODE)
        && probe.is_supported(opcode::Fsync::CODE);
    let send_zc = probe.is_supported(opcode::SendZc::CODE);
    let accept_multi = probe.is_supported(opcode::AcceptMulti::CODE);
    let recv_multi = probe.is_supported(opcode::RecvMulti::CODE);

    if !read_write_fixed || !send_zc || !accept_multi || !recv_multi {
        return Err(ZenonError::KernelUnsupported(format!(
            "missing required io_uring opcodes on Linux {version} (fixed={read_write_fixed}, send_zc={send_zc}, accept_multi={accept_multi}, recv_multi={recv_multi})"
        )));
    }

    let fixed_files = ring.submitter().register_files_sparse(8).is_ok();
    if fixed_files {
        let _ = ring.submitter().unregister_files();
    }

    let pbuf_mem = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
    // SAFETY: pbuf_mem is page-aligned and remains alive until unregister_buf_ring completes.
    let pbuf_ring = unsafe {
        ring.submitter()
            .register_buf_ring_with_flags(pbuf_mem.as_ptr() as u64, 16, 0, 0)
            .is_ok()
    };
    if pbuf_ring {
        let _ = ring.submitter().unregister_buf_ring(0);
    }

    let sqpoll = IoUring::<io_uring::squeue::Entry>::builder()
        .setup_sqpoll(50)
        .build(8)
        .is_ok();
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
        single_issuer: true,
        defer_taskrun: true,
        coop_taskrun: true,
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
