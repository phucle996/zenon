use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};

use crate::{AlignedBuf, Result, SECTOR_SIZE, ZenonError};

const PREZERO_CHUNK_BYTES: usize = 512 * 1024;

pub fn open_and_prealloc_fd(
    path: &Path,
    prealloc_bytes: u64,
    scratch_io: &mut AlignedBuf,
    allow_buffered_fallback: bool,
) -> Result<(RawFd, u64)> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in path".into()))?;
    // SAFETY: c_path is NUL-terminated; O_DIRECT enforces zero OS page-cache bypass.
    let mut fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_DIRECT | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(0);
        if allow_buffered_fallback && (errno == libc::EINVAL || errno == libc::EOPNOTSUPP) {
            // SAFETY: c_path is NUL-terminated; buffered fallback when filesystem rejects O_DIRECT.
            fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }
        } else {
            return Err(ZenonError::Io(err));
        }
    }

    let cur_size = match file_len_fd(fd) {
        Ok(sz) => sz,
        Err(err) => {
            // SAFETY: fd was opened above and is closed on error path.
            unsafe { libc::close(fd) };
            return Err(err);
        }
    };

    if prealloc_bytes > 0 && cur_size < prealloc_bytes {
        let sector_mask = (SECTOR_SIZE as u64) - 1;
        let target_size = (prealloc_bytes + sector_mask) & !sector_mask;
        let start_off = (cur_size + sector_mask) & !sector_mask;
        // QUIRK: fallocate(mode=0) + O_DIRECT zero-fill + fdatasync converts all ext4/xfs unwritten extents to written extents once at creation so subsequent WriteFixed(RWF_DSYNC) overwrites incur zero jbd2 metadata journal syncs.
        // SAFETY: valid fd, mode 0 allocates extents and sets real i_size = target_size.
        let rc = unsafe { libc::fallocate(fd, 0, 0, target_size as libc::off_t) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(0);
            if errno == libc::EOPNOTSUPP || errno == libc::EINVAL {
                // SAFETY: fallback to ftruncate when filesystem rejects fallocate.
                if unsafe { libc::ftruncate(fd, target_size as libc::off_t) } != 0 {
                    let terr = std::io::Error::last_os_error();
                    // SAFETY: fd was opened above and is closed on error path.
                    unsafe { libc::close(fd) };
                    return Err(ZenonError::Io(terr));
                }
            } else {
                // SAFETY: fd was opened above and is closed on error path.
                unsafe { libc::close(fd) };
                return Err(ZenonError::Io(err));
            }
        }
        let zero_cap = ((target_size - start_off) as usize)
            .min(PREZERO_CHUNK_BYTES)
            .min(scratch_io.len());
        if zero_cap > 0 {
            scratch_io[..zero_cap].fill(0);
            let mut off = start_off;
            while off < target_size {
                let chunk = ((target_size - off) as usize).min(zero_cap);
                if let Err(err) = pwrite_all_fd(fd, &scratch_io[..chunk], off) {
                    // SAFETY: fd was opened above and is closed on error path.
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
                off += chunk as u64;
            }
        }
        if let Err(err) = fdatasync_fd(fd) {
            // SAFETY: fd was opened above and is closed on error path.
            unsafe { libc::close(fd) };
            return Err(err);
        }
    }
    Ok((fd, cur_size))
}

pub fn pread_all_fd(fd: RawFd, buf: &mut [u8], offset: u64) -> Result<usize> {
    let mut total = 0usize;
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    while total < len {
        // SAFETY: `fd` is valid and `ptr + total` points to `len - total` writable bytes within `buf`.
        let n = unsafe {
            libc::pread(
                fd,
                ptr.add(total).cast::<libc::c_void>(),
                len - total,
                (offset + total as u64) as libc::off_t,
            )
        };
        if n > 0 {
            total += n as usize;
            continue;
        }
        if n == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(ZenonError::Io(err));
    }
    Ok(total)
}

pub fn pwrite_all_fd(fd: RawFd, buf: &[u8], offset: u64) -> Result<()> {
    let mut written = 0usize;
    let len = buf.len();
    let ptr = buf.as_ptr();
    while written < len {
        // SAFETY: `fd` is valid and `ptr + written` points to `len - written` readable bytes within `buf`.
        let n = unsafe {
            libc::pwrite(
                fd,
                ptr.add(written).cast::<libc::c_void>(),
                len - written,
                (offset + written as u64) as libc::off_t,
            )
        };
        if n > 0 {
            written += n as usize;
            continue;
        }
        if n == 0 {
            return Err(ZenonError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short pwrite",
            )));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(ZenonError::Io(err));
    }
    Ok(())
}

pub fn fdatasync_fd(fd: RawFd) -> Result<()> {
    loop {
        // SAFETY: `fd` is a valid open file descriptor.
        if unsafe { libc::fdatasync(fd) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(ZenonError::Io(err));
    }
}

pub fn file_len_fd(fd: RawFd) -> Result<u64> {
    // SAFETY: libc::stat is a plain POD C struct zero-initialized before fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    Ok(st.st_size.max(0) as u64)
}

pub fn fsync_dir(dir: &Path) -> Result<()> {
    let c_path = CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in dir path".into()))?;
    // SAFETY: c_path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    let res = loop {
        // SAFETY: valid directory fd.
        if unsafe { libc::fsync(fd) } == 0 {
            break Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break Err(ZenonError::Io(err));
    };
    // SAFETY: fd was opened above and is uniquely owned here.
    unsafe { libc::close(fd) };
    res
}

pub const NAMESPACES_DIR_NAME: &str = "namespaces";

#[inline(always)]
pub const fn namespace_fanout_bucket_asm(ns_id: u32) -> (u8, u8) {
    (((ns_id >> 8) & 0xff) as u8, (ns_id & 0xff) as u8)
}

#[inline]
pub fn namespace_dir(base_dir: &Path, ns_id: u32) -> PathBuf {
    let (hi, lo) = namespace_fanout_bucket_asm(ns_id);
    base_dir.join(format!(
        "{NAMESPACES_DIR_NAME}/{hi:02x}/{lo:02x}/ns_{ns_id:08x}"
    ))
}
