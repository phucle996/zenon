mod posix;
mod uring;

#[cfg(test)]
mod tests;

use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::Path;

use zenon_core::{
    AlignedBuf, BlockFileId, BlockIo, Clock, CoreClock, Result, Rng, SECTOR_SIZE,
    SelectedBlockIoPath, ZenonError, bootstrap_probe,
};

pub use posix::LinuxPosixEnv;
pub use uring::{LinuxCoreRing, LinuxIoUringEnv};

pub(super) const MAX_FIXED_FILES: usize = 256;
pub(super) const SCRATCH_IO_FALLBACK_BYTES: usize = 512 * 1024;
const PREZERO_CHUNK_BYTES: usize = 512 * 1024;

pub type BlockIoPath = SelectedBlockIoPath;

pub(super) fn open_and_prealloc_fd(
    path: &Path,
    prealloc_bytes: u64,
    scratch_io: &mut AlignedBuf,
    allow_buffered_fallback: bool,
) -> Result<RawFd> {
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

    // SAFETY: libc::stat is a plain POD C struct zero-initialized before fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: fd was opened above and is closed on error path.
        unsafe { libc::close(fd) };
        return Err(ZenonError::Io(err));
    }

    let cur_size = st.st_size.max(0) as u64;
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
                if let Err(err) = pwrite_all_fd(fd, scratch_io.as_ptr(), chunk, off) {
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
    Ok(fd)
}

pub(super) fn pread_all_fd(fd: RawFd, ptr: *mut u8, len: usize, offset: u64) -> Result<usize> {
    let mut total = 0usize;
    while total < len {
        // SAFETY: `fd` is valid and `ptr + total` points to `len - total` writable bytes.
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

pub(super) fn pwrite_all_fd(fd: RawFd, ptr: *const u8, len: usize, offset: u64) -> Result<()> {
    let mut written = 0usize;
    while written < len {
        // SAFETY: `fd` is valid and `ptr + written` points to `len - written` readable bytes.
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

pub(super) fn fdatasync_fd(fd: RawFd) -> Result<()> {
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

pub(super) fn file_len_fd(fd: RawFd) -> Result<u64> {
    // SAFETY: libc::stat is a plain POD C struct zero-initialized before fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    Ok(st.st_size as u64)
}

pub(super) fn list_dir_entries(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    if !dir.exists() {
        return Ok(names);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(s) = entry.file_name().to_str() {
            names.push(s.to_string());
        }
    }
    names.sort();
    Ok(names)
}

#[inline(always)]
pub(super) fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

pub enum LinuxKernelEnv {
    IoUring(Box<LinuxIoUringEnv>),
    Posix(LinuxPosixEnv),
}

impl LinuxKernelEnv {
    pub fn new(seed: u64) -> Result<Self> {
        let path = bootstrap_probe()
            .map(|p| p.block_io_path)
            .unwrap_or(BlockIoPath::PosixFallback);
        match path {
            BlockIoPath::IoUringDirect => match LinuxIoUringEnv::new(seed) {
                Ok(env) => Ok(Self::IoUring(Box::new(env))),
                Err(_) => Ok(Self::Posix(LinuxPosixEnv::new(seed)?)),
            },
            BlockIoPath::PosixFallback => Ok(Self::Posix(LinuxPosixEnv::new(seed)?)),
        }
    }

    pub fn new_posix_fallback(seed: u64) -> Result<Self> {
        Ok(Self::Posix(LinuxPosixEnv::new(seed)?))
    }

    #[inline(always)]
    pub fn io_path(&self) -> BlockIoPath {
        match self {
            Self::IoUring(_) => BlockIoPath::IoUringDirect,
            Self::Posix(_) => BlockIoPath::PosixFallback,
        }
    }
}

impl BlockIo for LinuxKernelEnv {
    fn open_direct(&mut self, path: &Path, prealloc_bytes: u64) -> Result<BlockFileId> {
        match self {
            Self::IoUring(e) => e.open_direct(path, prealloc_bytes),
            Self::Posix(e) => e.open_direct(path, prealloc_bytes),
        }
    }

    fn close(&mut self, file: BlockFileId) -> Result<()> {
        match self {
            Self::IoUring(e) => e.close(file),
            Self::Posix(e) => e.close(file),
        }
    }

    fn preallocate(&mut self, file: BlockFileId, offset: u64, len: u64) -> Result<()> {
        match self {
            Self::IoUring(e) => e.preallocate(file, offset, len),
            Self::Posix(e) => e.preallocate(file, offset, len),
        }
    }

    fn read_at(&mut self, file: BlockFileId, offset: u64, buf: &mut AlignedBuf) -> Result<usize> {
        match self {
            Self::IoUring(e) => e.read_at(file, offset, buf),
            Self::Posix(e) => e.read_at(file, offset, buf),
        }
    }

    fn write_at(
        &mut self,
        file: BlockFileId,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<usize> {
        match self {
            Self::IoUring(e) => e.write_at(file, offset, buf, len),
            Self::Posix(e) => e.write_at(file, offset, buf, len),
        }
    }

    fn write_batch_and_sync(&mut self, file: BlockFileId, writes: &[(u64, &[u8])]) -> Result<()> {
        match self {
            Self::IoUring(e) => e.write_batch_and_sync(file, writes),
            Self::Posix(e) => e.write_batch_and_sync(file, writes),
        }
    }

    fn fdatasync(&mut self, file: BlockFileId) -> Result<()> {
        match self {
            Self::IoUring(e) => e.fdatasync(file),
            Self::Posix(e) => e.fdatasync(file),
        }
    }

    fn file_len(&mut self, file: BlockFileId) -> Result<u64> {
        match self {
            Self::IoUring(e) => e.file_len(file),
            Self::Posix(e) => e.file_len(file),
        }
    }

    fn unlink(&mut self, path: &Path) -> Result<()> {
        match self {
            Self::IoUring(e) => e.unlink(path),
            Self::Posix(e) => e.unlink(path),
        }
    }

    fn list_dir(&self, dir: &Path) -> Result<Vec<String>> {
        match self {
            Self::IoUring(e) => e.list_dir(dir),
            Self::Posix(e) => e.list_dir(dir),
        }
    }

    fn create_dir_all(&mut self, dir: &Path) -> Result<()> {
        match self {
            Self::IoUring(e) => e.create_dir_all(dir),
            Self::Posix(e) => e.create_dir_all(dir),
        }
    }
}

impl Clock for LinuxKernelEnv {
    #[inline]
    fn now_ns(&self) -> u64 {
        CoreClock::now_ns()
    }

    #[inline]
    fn wall_unix_us(&self) -> u64 {
        CoreClock::wall_us()
    }
}

impl Rng for LinuxKernelEnv {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        match self {
            Self::IoUring(e) => e.next_u64(),
            Self::Posix(e) => e.next_u64(),
        }
    }
}
