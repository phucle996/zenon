use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::Path;

use io_uring::{IoUring, opcode, squeue, types};
use zenon_core::{
    AlignedBuf, BlockFileId, BlockIo, Clock, CoreClock, Result, Rng, SECTOR_SIZE,
    SelectedBlockIoPath, ZenonError, align_up, bootstrap_probe,
};

const MAX_FIXED_FILES: usize = 256;
const RING_ENTRIES: u32 = 256;
const SCRATCH_IO_BYTES: usize = 4 * 1024 * 1024;
const SCRATCH_IO_FALLBACK_BYTES: usize = 512 * 1024;
const MIN_MEMLOCK_FOR_4M_ARENA: u64 = 64 * 1024 * 1024;
const PREZERO_CHUNK_BYTES: usize = 512 * 1024;

pub type BlockIoPath = SelectedBlockIoPath;

fn open_and_prealloc_fd(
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

fn pread_all_fd(fd: RawFd, ptr: *mut u8, len: usize, offset: u64) -> Result<usize> {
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

fn pwrite_all_fd(fd: RawFd, ptr: *const u8, len: usize, offset: u64) -> Result<()> {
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

fn fdatasync_fd(fd: RawFd) -> Result<()> {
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

fn file_len_fd(fd: RawFd) -> Result<u64> {
    // SAFETY: libc::stat is a plain POD C struct zero-initialized before fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    Ok(st.st_size as u64)
}

fn list_dir_entries(dir: &Path) -> Result<Vec<String>> {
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
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

pub struct LinuxIoUringEnv {
    ring: IoUring,
    fixed_fds: Vec<Option<RawFd>>,
    scratch_io: AlignedBuf,
    fixed_bufs: bool,
    rwf_dsync_supported: bool,
    rng_state: u64,
}

pub type LinuxCoreRing = LinuxIoUringEnv;

impl LinuxIoUringEnv {
    pub fn new(seed: u64) -> Result<Self> {
        let ring: IoUring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_coop_taskrun()
            .build(RING_ENTRIES)
            .map_err(|e| {
                ZenonError::KernelUnsupported(format!("io_uring core ring init failed: {e}"))
            })?;

        ring.submitter()
            .register_files_sparse(MAX_FIXED_FILES as u32)
            .map_err(|e| ZenonError::KernelUnsupported(format!("register_files_sparse: {e}")))?;

        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // QUIRK: unprivileged Linux hosts cap RLIMIT_MEMLOCK to 8 MiB; pinning 4 MiB starves sibling io_uring rings and SEND_ZC pages, so select 4 MiB only when memlock >= 64 MiB (or unlimited) and still fall back on ENOMEM.
        // SAFETY: rlim is a valid writable libc::rlimit struct.
        let initial_scratch_bytes = if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) }
            == 0
            && (rlim.rlim_cur == libc::RLIM_INFINITY || rlim.rlim_cur >= MIN_MEMLOCK_FOR_4M_ARENA)
        {
            SCRATCH_IO_BYTES
        } else {
            SCRATCH_IO_FALLBACK_BYTES
        };

        let mut scratch_io = AlignedBuf::new_zeroed(initial_scratch_bytes, SECTOR_SIZE);
        let iov = libc::iovec {
            iov_base: scratch_io.as_ptr() as *mut libc::c_void,
            iov_len: scratch_io.len(),
        };
        // SAFETY: scratch_io outlives the IoUring (unregistered in Drop when fixed_bufs is true).
        let fixed_bufs = match unsafe { ring.submitter().register_buffers(&[iov]) } {
            Ok(()) => true,
            Err(e)
                if e.raw_os_error() == Some(libc::ENOMEM)
                    && scratch_io.len() > SCRATCH_IO_FALLBACK_BYTES =>
            {
                scratch_io = AlignedBuf::new_zeroed(SCRATCH_IO_FALLBACK_BYTES, SECTOR_SIZE);
                let fallback_iov = libc::iovec {
                    iov_base: scratch_io.as_ptr() as *mut libc::c_void,
                    iov_len: scratch_io.len(),
                };
                // SAFETY: scratch_io outlives the IoUring (unregistered in Drop when fixed_bufs is true).
                match unsafe { ring.submitter().register_buffers(&[fallback_iov]) } {
                    Ok(()) => true,
                    Err(e2) if e2.raw_os_error() == Some(libc::ENOMEM) => false,
                    Err(e2) => {
                        return Err(ZenonError::KernelUnsupported(format!(
                            "register_buffers: {e2}"
                        )));
                    }
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => false,
            Err(e) => {
                return Err(ZenonError::KernelUnsupported(format!(
                    "register_buffers: {e}"
                )));
            }
        };

        Ok(Self {
            ring,
            fixed_fds: vec![None; MAX_FIXED_FILES],
            scratch_io,
            fixed_bufs,
            rwf_dsync_supported: true,
            rng_state: seed.max(1),
        })
    }

    #[inline(always)]
    pub const fn io_path(&self) -> BlockIoPath {
        BlockIoPath::IoUringDirect
    }

    fn alloc_fixed_slot(&mut self, fd: RawFd) -> Result<BlockFileId> {
        let Some(slot) = self.fixed_fds.iter().position(Option::is_none) else {
            return Err(ZenonError::Full("fixed file table exhausted".into()));
        };
        self.ring
            .submitter()
            .register_files_update(slot as u32, &[fd])?;
        self.fixed_fds[slot] = Some(fd);
        Ok(BlockFileId(slot as u32))
    }

    fn raw_fd(&self, file: BlockFileId) -> Result<RawFd> {
        self.fixed_fds
            .get(file.0 as usize)
            .and_then(|s| *s)
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid block file {:?}", file)))
    }

    fn submit_one_and_wait_raw(&mut self, entry: squeue::Entry) -> Result<i32> {
        // SAFETY: Caller guarantees buffers referenced by `entry` outlive completion reaping.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
        }
        self.ring.submit_and_wait(1)?;
        let cqe = self
            .ring
            .completion()
            .next()
            .ok_or_else(|| ZenonError::Io(std::io::Error::other("missing cqe")))?;
        Ok(cqe.result())
    }

    fn submit_one_and_wait(&mut self, entry: squeue::Entry) -> Result<i32> {
        let res = self.submit_one_and_wait_raw(entry)?;
        if res < 0 {
            return Err(ZenonError::Io(std::io::Error::from_raw_os_error(-res)));
        }
        Ok(res)
    }

    fn submit_linked_write_fsync(
        &mut self,
        file: BlockFileId,
        write_entry: squeue::Entry,
        expected_len: usize,
    ) -> Result<()> {
        let fsync_entry = opcode::Fsync::new(types::Fixed(file.0))
            .flags(types::FsyncFlags::DATASYNC)
            .build()
            .user_data(4);
        // SAFETY: Caller guarantees buffers referenced by `write_entry` outlive completion reaping.
        unsafe {
            let mut sq = self.ring.submission();
            sq.push(&write_entry)
                .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
            sq.push(&fsync_entry)
                .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
        }
        self.ring.submit_and_wait(2)?;

        let mut reaped = 0usize;
        let mut first_err: Option<ZenonError> = None;
        while reaped < 2 {
            for cqe in self.ring.completion() {
                reaped += 1;
                let res = cqe.result();
                if res < 0 {
                    let errno = -res;
                    if first_err.is_none() || errno != libc::ECANCELED {
                        first_err = Some(ZenonError::Io(std::io::Error::from_raw_os_error(errno)));
                    }
                } else if cqe.user_data() == 3
                    && (res as usize) != expected_len
                    && first_err.is_none()
                {
                    first_err = Some(ZenonError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "short O_DIRECT write",
                    )));
                }
            }
            if reaped < 2 {
                self.ring.submit_and_wait(2 - reaped)?;
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    fn submit_synced_write(
        &mut self,
        file: BlockFileId,
        offset: u64,
        ptr: *const u8,
        aligned_len: usize,
        use_fixed_buf: bool,
    ) -> Result<()> {
        if self.rwf_dsync_supported {
            let entry = if use_fixed_buf {
                opcode::WriteFixed::new(types::Fixed(file.0), ptr, aligned_len as u32, 0)
                    .offset(offset)
                    .rw_flags(libc::RWF_DSYNC)
                    .build()
                    .user_data(3)
            } else {
                opcode::Write::new(types::Fixed(file.0), ptr, aligned_len as u32)
                    .offset(offset)
                    .rw_flags(libc::RWF_DSYNC)
                    .build()
                    .user_data(3)
            };
            let res = self.submit_one_and_wait_raw(entry)?;
            if res >= 0 {
                if (res as usize) != aligned_len {
                    return Err(ZenonError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "short O_DIRECT RWF_DSYNC write",
                    )));
                }
                return Ok(());
            }
            let errno = -res;
            if errno != libc::EOPNOTSUPP && errno != libc::EINVAL {
                return Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)));
            }
            self.rwf_dsync_supported = false;
        }

        let write_entry = if use_fixed_buf {
            opcode::WriteFixed::new(types::Fixed(file.0), ptr, aligned_len as u32, 0)
                .offset(offset)
                .build()
                .flags(squeue::Flags::IO_LINK)
                .user_data(3)
        } else {
            opcode::Write::new(types::Fixed(file.0), ptr, aligned_len as u32)
                .offset(offset)
                .build()
                .flags(squeue::Flags::IO_LINK)
                .user_data(3)
        };
        self.submit_linked_write_fsync(file, write_entry, aligned_len)
    }
}

impl Drop for LinuxIoUringEnv {
    fn drop(&mut self) {
        if self.fixed_bufs {
            let _ = self.ring.submitter().unregister_buffers();
        }
        let _ = self.ring.submitter().unregister_files();
        for fd in self.fixed_fds.iter_mut().flatten() {
            // SAFETY: each fd in fixed_fds is uniquely owned by LinuxIoUringEnv.
            unsafe { libc::close(*fd) };
        }
    }
}

impl BlockIo for LinuxIoUringEnv {
    fn open_direct(&mut self, path: &Path, prealloc_bytes: u64) -> Result<BlockFileId> {
        let fd = open_and_prealloc_fd(path, prealloc_bytes, &mut self.scratch_io, false)?;
        match self.alloc_fixed_slot(fd) {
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
        self.ring.submitter().register_files_update(file.0, &[-1])?;
        self.fixed_fds[file.0 as usize] = None;
        // SAFETY: fd was owned by this slot and removed from fixed file table.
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
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn read_at(&mut self, file: BlockFileId, offset: u64, buf: &mut AlignedBuf) -> Result<usize> {
        let _ = self.raw_fd(file)?;
        if !(offset as usize).is_multiple_of(SECTOR_SIZE) {
            return Err(ZenonError::InvalidArg("O_DIRECT offset unaligned".into()));
        }
        if self.fixed_bufs && buf.len() <= self.scratch_io.len() {
            let entry = opcode::ReadFixed::new(
                types::Fixed(file.0),
                self.scratch_io.as_mut_ptr(),
                buf.len() as u32,
                0,
            )
            .offset(offset)
            .build()
            .user_data(1);
            let n = self.submit_one_and_wait(entry)? as usize;
            buf[..n].copy_from_slice(&self.scratch_io[..n]);
            return Ok(n);
        }
        let entry = opcode::Read::new(types::Fixed(file.0), buf.as_mut_ptr(), buf.len() as u32)
            .offset(offset)
            .build()
            .user_data(1);
        Ok(self.submit_one_and_wait(entry)? as usize)
    }

    fn write_at(
        &mut self,
        file: BlockFileId,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<usize> {
        let _ = self.raw_fd(file)?;
        let aligned_len = align_up(len, SECTOR_SIZE);
        if !(offset as usize).is_multiple_of(SECTOR_SIZE) || aligned_len > buf.len() {
            return Err(ZenonError::InvalidArg(
                "O_DIRECT write alignment invalid".into(),
            ));
        }
        if self.fixed_bufs && aligned_len <= self.scratch_io.len() {
            self.scratch_io[..aligned_len].copy_from_slice(&buf[..aligned_len]);
            let entry = opcode::WriteFixed::new(
                types::Fixed(file.0),
                self.scratch_io.as_ptr(),
                aligned_len as u32,
                0,
            )
            .offset(offset)
            .build()
            .user_data(2);
            return Ok(self.submit_one_and_wait(entry)? as usize);
        }
        let entry = opcode::Write::new(types::Fixed(file.0), buf.as_ptr(), aligned_len as u32)
            .offset(offset)
            .build()
            .user_data(2);
        Ok(self.submit_one_and_wait(entry)? as usize)
    }

    fn write_batch_and_sync(&mut self, file: BlockFileId, writes: &[(u64, &[u8])]) -> Result<()> {
        let _ = self.raw_fd(file)?;
        if writes.is_empty() {
            return self.fdatasync(file);
        }
        for (idx, &(offset, data)) in writes.iter().enumerate() {
            if !(offset as usize).is_multiple_of(SECTOR_SIZE) {
                return Err(ZenonError::InvalidArg("O_DIRECT offset unaligned".into()));
            }
            let is_last = idx + 1 == writes.len();
            let aligned_len = align_up(data.len(), SECTOR_SIZE);
            if aligned_len == 0 {
                if is_last {
                    return self.fdatasync(file);
                }
                continue;
            }
            if aligned_len <= self.scratch_io.len() {
                self.scratch_io[..data.len()].copy_from_slice(data);
                if aligned_len > data.len() {
                    self.scratch_io[data.len()..aligned_len].fill(0);
                }
                let ptr = self.scratch_io.as_ptr();
                if is_last {
                    self.submit_synced_write(file, offset, ptr, aligned_len, self.fixed_bufs)?;
                    return Ok(());
                }
                let entry = if self.fixed_bufs {
                    opcode::WriteFixed::new(types::Fixed(file.0), ptr, aligned_len as u32, 0)
                        .offset(offset)
                        .build()
                        .user_data(3)
                } else {
                    opcode::Write::new(types::Fixed(file.0), ptr, aligned_len as u32)
                        .offset(offset)
                        .build()
                        .user_data(3)
                };
                self.submit_one_and_wait(entry)?;
            } else {
                let mut tmp = AlignedBuf::new_zeroed(aligned_len, SECTOR_SIZE);
                tmp[..data.len()].copy_from_slice(data);
                if is_last {
                    self.submit_synced_write(file, offset, tmp.as_ptr(), aligned_len, false)?;
                    return Ok(());
                }
                let entry =
                    opcode::Write::new(types::Fixed(file.0), tmp.as_ptr(), aligned_len as u32)
                        .offset(offset)
                        .build()
                        .user_data(3);
                self.submit_one_and_wait(entry)?;
            }
        }
        self.fdatasync(file)
    }

    fn fdatasync(&mut self, file: BlockFileId) -> Result<()> {
        let _ = self.raw_fd(file)?;
        let entry = opcode::Fsync::new(types::Fixed(file.0))
            .flags(types::FsyncFlags::DATASYNC)
            .build()
            .user_data(4);
        self.submit_one_and_wait(entry)?;
        Ok(())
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

impl Clock for LinuxIoUringEnv {
    #[inline]
    fn now_ns(&self) -> u64 {
        CoreClock::now_ns()
    }

    #[inline]
    fn wall_unix_us(&self) -> u64 {
        CoreClock::wall_us()
    }
}

impl Rng for LinuxIoUringEnv {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        xorshift64(&mut self.rng_state)
    }
}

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

#[cfg(test)]
mod tests {
    use zenon_core::{Lsn, RaftTerm, StorageEnv, TabletId, TxId};

    use super::*;
    use crate::{CoreWal, WalConfig, WalRecord, WalRecordKind};

    fn verify_block_io<E: StorageEnv>(mut env: E, tag: &str) {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../target/{tag}"));
        env.create_dir_all(&dir).unwrap();
        let file_path = dir.join("probe.dat");
        let _ = std::fs::remove_file(&file_path);

        let fid = env.open_direct(&file_path, 64 * 1024).unwrap();
        assert_eq!(env.file_len(fid).unwrap(), 64 * 1024);

        let mut wbuf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
        wbuf[..5].copy_from_slice(b"ZENON");
        env.write_at(fid, 0, &wbuf, 4096).unwrap();
        env.fdatasync(fid).unwrap();

        env.write_batch_and_sync(fid, &[(4096, b"RWF_DSYNC_NT")])
            .unwrap();

        let mut rbuf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
        let n = env.read_at(fid, 0, &mut rbuf).unwrap();
        assert_eq!(n, 4096);
        assert_eq!(&rbuf[..5], b"ZENON");

        let n2 = env.read_at(fid, 4096, &mut rbuf).unwrap();
        assert_eq!(n2, 4096);
        assert_eq!(&rbuf[..12], b"RWF_DSYNC_NT");
        assert!(rbuf[12..4096].iter().all(|&b| b == 0));

        env.close(fid).unwrap();
        env.unlink(&file_path).unwrap();
    }

    fn verify_core_wal_roundtrip<E: StorageEnv>(env: E, tag: &str) {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../target/{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = WalConfig {
            segment_size: 32 * 1024,
            batch_buf_size: 16 * 1024,
            gc_live_ratio_threshold: 0.5,
        };
        let mut wal = CoreWal::open(env, &dir, cfg).unwrap();
        let mut expected = Vec::new();
        for i in 1..=6u64 {
            let rec = WalRecord {
                kind: WalRecordKind::Put,
                tablet_id: TabletId(1),
                raft_term: RaftTerm(2),
                tablet_lsn: Lsn(i),
                tx_id: TxId(i * 10),
                payload: vec![(i as u8) ^ 0xA5; 1024],
            };
            wal.append_record(&rec);
            expected.push(rec);
            if i % 2 == 0 {
                wal.flush_group_commit(true).unwrap();
            }
        }
        let env = wal.close().unwrap();
        let (wal2, recovered) = CoreWal::recover(env, &dir, cfg).unwrap();
        assert_eq!(recovered, expected);
        let _ = wal2.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_io_uring_and_posix_fallback() {
        let uring_env = LinuxIoUringEnv::new(42).unwrap();
        assert_eq!(uring_env.io_path(), BlockIoPath::IoUringDirect);
        verify_block_io(uring_env, "test_wal_block_io_uring");

        let posix_env = LinuxPosixEnv::new(42).unwrap();
        assert_eq!(posix_env.io_path(), BlockIoPath::PosixFallback);
        verify_block_io(posix_env, "test_wal_block_io_posix");
    }

    #[test]
    fn core_wal_uring_and_posix_recovery() {
        let uring_env = LinuxKernelEnv::new(77).unwrap();
        assert_eq!(uring_env.io_path(), BlockIoPath::IoUringDirect);
        verify_core_wal_roundtrip(uring_env, "test_wal_recovery_uring");

        let posix_env = LinuxKernelEnv::new_posix_fallback(77).unwrap();
        assert_eq!(posix_env.io_path(), BlockIoPath::PosixFallback);
        verify_core_wal_roundtrip(posix_env, "test_wal_recovery_posix");
    }
}
