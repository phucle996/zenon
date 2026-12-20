use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use io_uring::{IoUring, opcode, squeue, types};

use crate::nt_copy::{nt_sfence, stream_bytes_nt_aligned};
use crate::probe::kernel::{KernelCapabilities, probe_kernel};
use crate::storage_env::{BlockFileId, BlockIo, Clock, Rng};
use crate::{AlignedBuf, CoreId, Result, SECTOR_SIZE, ZenonError, align_up};

const MAX_FIXED_FILES: usize = 256;
const RING_ENTRIES: u32 = 256;
const SCRATCH_IO_BYTES: usize = 4 * 1024 * 1024;
const SCRATCH_IO_FALLBACK_BYTES: usize = 512 * 1024;
const MIN_MEMLOCK_FOR_4M_ARENA: u64 = 64 * 1024 * 1024;
const PREZERO_CHUNK_BYTES: usize = 512 * 1024;
const PBUF_COUNT: u16 = 64;
const PBUF_SIZE: usize = 4096;
const PBUF_BGID: u16 = 1;

const IOPRIO_WHO_PROCESS: libc::c_int = 1;
const IOPRIO_CLASS_IDLE: libc::c_int = 3;
const IOPRIO_CLASS_SHIFT: libc::c_int = 13;

pub fn probe_kernel_capabilities() -> Result<KernelCapabilities> {
    probe_kernel()
}

pub fn pin_thread_to_core(core: CoreId) -> Result<()> {
    // SAFETY: cpu_set_t is a plain POD struct initialized via CPU_ZERO / CPU_SET.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core.0 as usize, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

pub fn configure_shadow_thread(core: CoreId) -> Result<()> {
    pin_thread_to_core(core)?;
    // SAFETY: sched_param is POD; SCHED_IDLE sets lowest CPU priority without root.
    unsafe {
        let param = libc::sched_param { sched_priority: 0 };
        let _ = libc::sched_setscheduler(0, libc::SCHED_IDLE, &param);
        let ioprio = IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT;
        let _ = libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, ioprio);
    }
    Ok(())
}

pub struct LinuxCoreRing {
    ring: IoUring,
    fixed_fds: Vec<Option<RawFd>>,
    scratch_io: AlignedBuf,
    fixed_bufs: bool,
    rwf_dsync_supported: bool,
    pbuf_ring_mem: AlignedBuf,
    pbuf_pool: AlignedBuf,
    pbuf_ring_registered: bool,
    rng_state: u64,
}

impl LinuxCoreRing {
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

        let pbuf_ring_bytes =
            (PBUF_COUNT as usize) * std::mem::size_of::<io_uring::types::BufRingEntry>();
        let mut pbuf_ring_mem =
            AlignedBuf::new_zeroed(pbuf_ring_bytes.max(SECTOR_SIZE), SECTOR_SIZE);
        let pbuf_pool = AlignedBuf::new_zeroed((PBUF_COUNT as usize) * PBUF_SIZE, SECTOR_SIZE);

        // SAFETY: pbuf_ring_mem and pbuf_pool are page-aligned and outlive ring registration.
        let pbuf_ring_registered = unsafe {
            let res = ring.submitter().register_buf_ring_with_flags(
                pbuf_ring_mem.as_ptr() as u64,
                PBUF_COUNT,
                PBUF_BGID,
                0,
            );
            if res.is_ok() {
                let entries = pbuf_ring_mem
                    .as_mut_ptr()
                    .cast::<io_uring::types::BufRingEntry>();
                for i in 0..PBUF_COUNT {
                    let e = &mut *entries.add(i as usize);
                    e.set_addr(pbuf_pool.as_ptr().add((i as usize) * PBUF_SIZE) as u64);
                    e.set_len(PBUF_SIZE as u32);
                    e.set_bid(i);
                }
                let tail_ptr =
                    io_uring::types::BufRingEntry::tail(entries.cast_const()) as *mut u16;
                std::ptr::write_volatile(tail_ptr, PBUF_COUNT);
                true
            } else {
                false
            }
        };

        Ok(Self {
            ring,
            fixed_fds: vec![None; MAX_FIXED_FILES],
            scratch_io,
            fixed_bufs,
            rwf_dsync_supported: true,
            pbuf_ring_mem,
            pbuf_pool,
            pbuf_ring_registered,
            rng_state: seed.max(1),
        })
    }

    #[inline(always)]
    pub fn pbuf_ring_active(&self) -> bool {
        self.pbuf_ring_registered
    }

    #[inline(always)]
    pub fn pbuf_slice(&self, bid: u16, len: usize) -> &[u8] {
        let off = (bid as usize) * PBUF_SIZE;
        let clamped = len.min(PBUF_SIZE);
        &self.pbuf_pool[off..off + clamped]
    }

    #[inline(always)]
    pub fn recycle_pbuf(&mut self, bid: u16) {
        if !self.pbuf_ring_registered {
            return;
        }
        // SAFETY: pbuf_ring_mem holds PBUF_COUNT valid BufRingEntry structs registered with io_uring.
        unsafe {
            let entries = self
                .pbuf_ring_mem
                .as_mut_ptr()
                .cast::<io_uring::types::BufRingEntry>();
            let tail_ptr = io_uring::types::BufRingEntry::tail(entries.cast_const()) as *mut u16;
            let tail = std::ptr::read_volatile(tail_ptr);
            let slot = (tail & (PBUF_COUNT - 1)) as usize;
            let e = &mut *entries.add(slot);
            e.set_addr(self.pbuf_pool.as_ptr().add((bid as usize) * PBUF_SIZE) as u64);
            e.set_len(PBUF_SIZE as u32);
            e.set_bid(bid);
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            std::ptr::write_volatile(tail_ptr, tail.wrapping_add(1));
        }
    }

    pub fn submit_send_zc(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        let entry = opcode::SendZc::new(types::Fd(fd), data.as_ptr(), data.len() as u32)
            .build()
            .user_data(0x5E4D);
        // SAFETY: `data` stays valid until both completion and notification CQEs are reaped below.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|_| ZenonError::Full("sq full".into()))?;
        }
        self.ring.submit_and_wait(1)?;
        let mut sent = 0usize;
        let mut need_notif = false;
        loop {
            let mut got_any = false;
            for cqe in self.ring.completion() {
                got_any = true;
                if io_uring::cqueue::notif(cqe.flags()) {
                    need_notif = false;
                } else {
                    if cqe.result() < 0 {
                        return Err(ZenonError::Io(std::io::Error::from_raw_os_error(
                            -cqe.result(),
                        )));
                    }
                    sent = cqe.result() as usize;
                    need_notif = io_uring::cqueue::more(cqe.flags());
                }
            }
            if !need_notif && got_any {
                break;
            }
            if need_notif {
                self.ring.submit_and_wait(1)?;
            }
        }
        Ok(sent)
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

impl Drop for LinuxCoreRing {
    fn drop(&mut self) {
        if self.pbuf_ring_registered {
            let _ = self.ring.submitter().unregister_buf_ring(PBUF_BGID);
        }
        if self.fixed_bufs {
            let _ = self.ring.submitter().unregister_buffers();
        }
        let _ = self.ring.submitter().unregister_files();
        for fd in self.fixed_fds.iter_mut().flatten() {
            // SAFETY: each fd in fixed_fds is uniquely owned by LinuxCoreRing.
            unsafe {
                libc::close(*fd);
            }
        }
    }
}

pub type LinuxKernelEnv = LinuxCoreRing;

impl BlockIo for LinuxCoreRing {
    fn open_direct(&mut self, path: &Path, prealloc_bytes: u64) -> Result<BlockFileId> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| ZenonError::InvalidArg("nul byte in path".into()))?;
        // SAFETY: c_path is NUL-terminated; O_DIRECT enforces zero OS page-cache bypass.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_DIRECT | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: libc::stat is a plain POD C struct zero-initialized before fstat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd and writable stat buffer.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: fd was opened above and is closed on error path.
            unsafe {
                libc::close(fd);
            }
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
                        unsafe {
                            libc::close(fd);
                        }
                        return Err(ZenonError::Io(terr));
                    }
                } else {
                    // SAFETY: fd was opened above and is closed on error path.
                    unsafe {
                        libc::close(fd);
                    }
                    return Err(ZenonError::Io(err));
                }
            }
            let zero_cap = ((target_size - start_off) as usize)
                .min(PREZERO_CHUNK_BYTES)
                .min(self.scratch_io.len());
            if zero_cap > 0 {
                self.scratch_io[..zero_cap].fill(0);
                let mut off = start_off;
                while off < target_size {
                    let chunk = ((target_size - off) as usize).min(zero_cap);
                    // SAFETY: scratch_io is 4 KiB-aligned and chunk/off are sector-aligned.
                    let written = unsafe {
                        libc::pwrite(
                            fd,
                            self.scratch_io.as_ptr().cast::<libc::c_void>(),
                            chunk,
                            off as libc::off_t,
                        )
                    };
                    if written < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        // SAFETY: fd was opened above and is closed on error path.
                        unsafe {
                            libc::close(fd);
                        }
                        return Err(ZenonError::Io(err));
                    }
                    if written as usize != chunk {
                        // SAFETY: fd was opened above and is closed on error path.
                        unsafe {
                            libc::close(fd);
                        }
                        return Err(ZenonError::Io(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "short O_DIRECT pre-zero write",
                        )));
                    }
                    off += chunk as u64;
                }
            }
            // SAFETY: valid fd, commits pre-converted extent metadata once at creation.
            if unsafe { libc::fdatasync(fd) } != 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: fd was opened above and is closed on error path.
                unsafe {
                    libc::close(fd);
                }
                return Err(ZenonError::Io(err));
            }
        }
        match self.alloc_fixed_slot(fd) {
            Ok(id) => Ok(id),
            Err(e) => {
                // SAFETY: fd was opened above and failed slot registration.
                unsafe {
                    libc::close(fd);
                }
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
            stream_bytes_nt_aligned(&mut self.scratch_io[..aligned_len], &buf[..aligned_len]);
            nt_sfence();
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
                stream_bytes_nt_aligned(&mut self.scratch_io[..aligned_len], data);
                nt_sfence();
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
                stream_bytes_nt_aligned(&mut tmp[..aligned_len], data);
                nt_sfence();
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
        let fd = self.raw_fd(file)?;
        // SAFETY: libc::stat is a plain POD C struct zero-initialized before fstat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd and writable stat buffer.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        Ok(st.st_size as u64)
    }

    fn unlink(&mut self, path: &Path) -> Result<()> {
        std::fs::remove_file(path)?;
        Ok(())
    }

    fn list_dir(&self, dir: &Path) -> Result<Vec<String>> {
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

    fn create_dir_all(&mut self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }
}

impl Clock for LinuxCoreRing {
    #[inline]
    fn now_ns(&self) -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts is valid writable timespec storage.
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts);
        }
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }

    #[inline]
    fn wall_unix_us(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }
}

impl Rng for LinuxCoreRing {
    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hugepage::HugeSlab;

    #[test]
    fn linux_direct_io_and_huge_slab() {
        let caps = probe_kernel_capabilities().unwrap();
        assert!(caps.single_issuer && caps.read_write_fixed && caps.send_zc);

        let slab = HugeSlab::allocate(64 * 1024).unwrap();
        assert!(slab.len() >= 64 * 1024);

        let mut ring = LinuxCoreRing::new(42).unwrap();
        assert!(ring.pbuf_ring_active());

        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test_core_direct_io");
        ring.create_dir_all(&dir).unwrap();
        let file_path = dir.join("probe.dat");
        let _ = std::fs::remove_file(&file_path);

        let fid = ring.open_direct(&file_path, 64 * 1024).unwrap();
        assert_eq!(ring.file_len(fid).unwrap(), 64 * 1024);
        assert!(ring.fixed_bufs);

        let mut wbuf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
        wbuf[..5].copy_from_slice(b"ZENON");
        ring.write_at(fid, 0, &wbuf, 4096).unwrap();
        ring.fdatasync(fid).unwrap();

        ring.write_batch_and_sync(fid, &[(4096, b"RWF_DSYNC_NT")])
            .unwrap();

        let mut rbuf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
        let n = ring.read_at(fid, 0, &mut rbuf).unwrap();
        assert_eq!(n, 4096);
        assert_eq!(&rbuf[..5], b"ZENON");

        let n2 = ring.read_at(fid, 4096, &mut rbuf).unwrap();
        assert_eq!(n2, 4096);
        assert_eq!(&rbuf[..12], b"RWF_DSYNC_NT");
        assert!(rbuf[12..4096].iter().all(|&b| b == 0));

        ring.close(fid).unwrap();
        ring.unlink(&file_path).unwrap();
    }
}
