mod posix;
mod uring;

#[cfg(test)]
mod tests;

use std::path::Path;

use zenon_core::{
    AlignedBuf, BlockFileId, BlockIo, Clock, CoreClock, Result, Rng, SelectedBlockIoPath,
    bootstrap_probe, fdatasync_fd, file_len_fd, open_and_prealloc_fd, pread_all_fd, pwrite_all_fd,
};

pub use posix::LinuxPosixEnv;
pub(crate) use uring::submit_and_wait_eintr;
pub use uring::{LinuxCoreRing, LinuxIoUringEnv};

pub(super) const MAX_FIXED_FILES: usize = 256;
pub(super) const SCRATCH_IO_FALLBACK_BYTES: usize = 512 * 1024;

pub type BlockIoPath = SelectedBlockIoPath;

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
