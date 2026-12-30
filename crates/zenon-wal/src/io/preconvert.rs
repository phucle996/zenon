use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use zenon_core::{AlignedBuf, Result, SECTOR_SIZE, ZenonError, align_up, fsync_dir};

const PRECONVERT_CHUNK_BYTES: usize = 256 * 1024;

pub fn preconvert_wal_slot(
    path: &Path,
    target_bytes: u64,
    prezero_buf: &mut AlignedBuf,
) -> Result<bool> {
    if target_bytes == 0 {
        return Ok(false);
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.len() >= target_bytes
    {
        return Ok(false);
    }

    let tmp_path = path.with_extension("seg.prealloc");
    let c_tmp = CString::new(tmp_path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal prealloc path".into()))?;
    let c_dst = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal segment path".into()))?;

    // SAFETY: c_tmp is NUL-terminated; O_DIRECT avoids polluting OS page cache with pre-zeroed WAL extents.
    let mut fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_DIRECT | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        // QUIRK: tmpfs/overlayfs reject O_DIRECT with EINVAL/EOPNOTSUPP; fall back to buffered pre-zero + fdatasync.
        if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
            // SAFETY: c_tmp is NUL-terminated.
            fd = unsafe {
                libc::open(
                    c_tmp.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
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
    // SAFETY: fd is a freshly opened uniquely owned file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let target_size = align_up(target_bytes as usize, SECTOR_SIZE) as u64;
    // SAFETY: owned holds a valid open fd; mode 0 allocates physical extents and sets i_size.
    let rc = unsafe { libc::fallocate(owned.as_raw_fd(), 0, 0, target_size as libc::off_t) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) {
            // SAFETY: fallback to ftruncate when filesystem rejects fallocate.
            if unsafe { libc::ftruncate(owned.as_raw_fd(), target_size as libc::off_t) } != 0 {
                let terr = std::io::Error::last_os_error();
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ZenonError::Io(terr));
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
    }

    let chunk_cap = prezero_buf.len().min(PRECONVERT_CHUNK_BYTES);
    let mut off = 0u64;
    while off < target_size {
        let chunk = ((target_size - off) as usize).min(chunk_cap);
        // SAFETY: owned is open and prezero_buf is 4 KiB-aligned with chunk <= prezero_buf.len().
        let n = unsafe {
            libc::pwrite(
                owned.as_raw_fd(),
                prezero_buf.as_ptr().cast::<libc::c_void>(),
                chunk,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
        if n == 0 {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(std::io::Error::new(
                ErrorKind::WriteZero,
                "short preconvert wal write",
            )));
        }
        off += n as u64;
    }

    loop {
        // SAFETY: owned is a valid open fd.
        if unsafe { libc::fdatasync(owned.as_raw_fd()) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
    }
    drop(owned);

    // QUIRK: link(2) fails atomically with EEXIST if CoreWal already opened & populated `path`, preventing rename from clobbering a live WAL segment.
    // SAFETY: c_tmp and c_dst are valid NUL-terminated paths.
    let link_rc = unsafe { libc::link(c_tmp.as_ptr(), c_dst.as_ptr()) };
    let link_err = if link_rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    let _ = std::fs::remove_file(&tmp_path);

    if let Some(err) = link_err {
        if err.kind() == ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(ZenonError::Io(err));
    }

    if let Some(parent) = path.parent() {
        fsync_dir(parent)?;
    }
    Ok(true)
}
