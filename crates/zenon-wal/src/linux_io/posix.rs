use std::os::fd::RawFd;
use std::path::Path;

use zenon_core::{
    AlignedBuf, BlockFileId, BlockIo, Clock, CoreClock, Result, Rng, SECTOR_SIZE, ZenonError,
    align_up,
};

use super::{
    BlockIoPath, MAX_FIXED_FILES, SCRATCH_IO_FALLBACK_BYTES, fdatasync_fd, file_len_fd,
    list_dir_entries, open_and_prealloc_fd, pread_all_fd, pwrite_all_fd, xorshift64,
};

pub struct LinuxPosixEnv {
    fds: Vec<Option<RawFd>>,
    scratch_io: AlignedBuf,
    rng_state: u64,
}

impl LinuxPosixEnv {
    pub fn new(seed: u64) -> Result<Self> {
        Ok(Self {
            fds: vec![None; MAX_FIXED_FILES],
            scratch_io: AlignedBuf::new_zeroed(SCRATCH_IO_FALLBACK_BYTES, SECTOR_SIZE),
            rng_state: seed.max(1),
        })
    }

    #[inline(always)]
    pub const fn io_path(&self) -> BlockIoPath {
        BlockIoPath::PosixFallback
    }

    fn alloc_slot(&mut self, fd: RawFd) -> Result<BlockFileId> {
        let Some(slot) = self.fds.iter().position(Option::is_none) else {
            return Err(ZenonError::Full("block file table exhausted".into()));
        };
        self.fds[slot] = Some(fd);
        Ok(BlockFileId(slot as u32))
    }

    fn raw_fd(&self, file: BlockFileId) -> Result<RawFd> {
        self.fds
            .get(file.0 as usize)
            .and_then(|s| *s)
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid block file {:?}", file)))
    }
}

impl Drop for LinuxPosixEnv {
    fn drop(&mut self) {
        for fd in self.fds.iter_mut().flatten() {
            // SAFETY: each fd in fds is uniquely owned by LinuxPosixEnv.
            unsafe { libc::close(*fd) };
        }
    }
}

impl BlockIo for LinuxPosixEnv {
    fn open_direct(&mut self, path: &Path, prealloc_bytes: u64) -> Result<BlockFileId> {
        let fd = open_and_prealloc_fd(path, prealloc_bytes, &mut self.scratch_io, true)?;
        match self.alloc_slot(fd) {
            Ok(id) => Ok(id),
            Err(e) => {
                // SAFETY: fd was opened above and failed slot registration.
                unsafe { libc::close(fd) };
                Err(e)
            }
        }
    }

    fn close(&mut self, file: BlockFileId) -> Result<()> {
        let fd = self.raw_fd(file)?;
        self.fds[file.0 as usize] = None;
        // SAFETY: fd was uniquely owned by this slot.
        if unsafe { libc::close(fd) } != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn preallocate(&mut self, file: BlockFileId, offset: u64, len: u64) -> Result<()> {
        let fd = self.raw_fd(file)?;
        // SAFETY: valid fd with FALLOC_FL_KEEP_SIZE.
        let rc = unsafe {
            libc::fallocate(
                fd,
                libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                len as libc::off_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(0);
            if errno == libc::EOPNOTSUPP || errno == libc::ENOSYS {
                return Ok(());
            }
            return Err(ZenonError::Io(err));
        }
        Ok(())
    }

    fn read_at(&mut self, file: BlockFileId, offset: u64, buf: &mut AlignedBuf) -> Result<usize> {
        let fd = self.raw_fd(file)?;
        if !(offset as usize).is_multiple_of(SECTOR_SIZE) {
            return Err(ZenonError::InvalidArg("O_DIRECT offset unaligned".into()));
        }
        pread_all_fd(fd, buf.as_mut_ptr(), buf.len(), offset)
    }

    fn write_at(
        &mut self,
        file: BlockFileId,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<usize> {
        let fd = self.raw_fd(file)?;
        let aligned_len = align_up(len, SECTOR_SIZE);
        if !(offset as usize).is_multiple_of(SECTOR_SIZE) || aligned_len > buf.len() {
            return Err(ZenonError::InvalidArg(
                "O_DIRECT write alignment invalid".into(),
            ));
        }
        pwrite_all_fd(fd, buf.as_ptr(), aligned_len, offset)?;
        Ok(aligned_len)
    }

    fn write_batch_and_sync(&mut self, file: BlockFileId, writes: &[(u64, &[u8])]) -> Result<()> {
        let fd = self.raw_fd(file)?;
        for &(offset, data) in writes {
            if !(offset as usize).is_multiple_of(SECTOR_SIZE) {
                return Err(ZenonError::InvalidArg("O_DIRECT offset unaligned".into()));
            }
            let aligned_len = align_up(data.len(), SECTOR_SIZE);
            if aligned_len == 0 {
                continue;
            }
            if aligned_len <= self.scratch_io.len() {
                self.scratch_io[..data.len()].copy_from_slice(data);
                if aligned_len > data.len() {
                    self.scratch_io[data.len()..aligned_len].fill(0);
                }
                pwrite_all_fd(fd, self.scratch_io.as_ptr(), aligned_len, offset)?;
            } else {
                let mut tmp = AlignedBuf::new_zeroed(aligned_len, SECTOR_SIZE);
                tmp[..data.len()].copy_from_slice(data);
                pwrite_all_fd(fd, tmp.as_ptr(), aligned_len, offset)?;
            }
        }
        fdatasync_fd(fd)
    }

    fn fdatasync(&mut self, file: BlockFileId) -> Result<()> {
        fdatasync_fd(self.raw_fd(file)?)
    }

    fn file_len(&mut self, file: BlockFileId) -> Result<u64> {
        file_len_fd(self.raw_fd(file)?)
    }

    fn unlink(&mut self, path: &Path) -> Result<()> {
        std::fs::remove_file(path)?;
        Ok(())
    }

    fn list_dir(&self, dir: &Path) -> Result<Vec<String>> {
        list_dir_entries(dir)
    }

    fn create_dir_all(&mut self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }
}

impl Clock for LinuxPosixEnv {
    #[inline]
    fn now_ns(&self) -> u64 {
        CoreClock::now_ns()
    }

    #[inline]
    fn wall_unix_us(&self) -> u64 {
        CoreClock::wall_us()
    }
}

impl Rng for LinuxPosixEnv {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        xorshift64(&mut self.rng_state)
    }
}
