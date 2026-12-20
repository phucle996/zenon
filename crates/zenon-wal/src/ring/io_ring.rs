use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::Path;

use io_uring::{IoUring, opcode, squeue, types};
use zenon_core::{AlignedBuf, Result, SECTOR_SIZE, ZenonError};

use super::barrier::{InOrderCommitBarrier, PendingTxHandle, RingSlotPool};
use super::sector::{
    RingRecordKind, batch_encoded_sectors, encode_batch_into_sectors, parse_sector_header,
};
use super::{MAX_RING_SEGMENTS, RING_FIXED_SLOTS, RING_SLOT_BUF_BYTES};

const RING_SQ_ENTRIES: u32 = 128;
const USER_DATA_LINKED_WRITE: u64 = 1u64 << 63;

#[derive(Debug, Clone, Copy)]
pub struct PerCoreRingWalConfig {
    pub core_id: u16,
    pub num_segments: usize,
    pub segment_bytes: u64,
    pub queue_depth: usize,
    pub use_nt_store: bool,
    pub use_rwf_dsync: bool,
}

impl Default for PerCoreRingWalConfig {
    fn default() -> Self {
        Self {
            core_id: 0,
            num_segments: 8,
            segment_bytes: 16 * 1024 * 1024,
            queue_depth: RING_FIXED_SLOTS,
            use_nt_store: true,
            use_rwf_dsync: true,
        }
    }
}

impl PerCoreRingWalConfig {
    pub fn validate(&self) -> Result<()> {
        if self.num_segments == 0 || self.num_segments > MAX_RING_SEGMENTS {
            return Err(ZenonError::InvalidArg(
                "num_segments must be in 1..=64".into(),
            ));
        }
        let min_bytes = (SECTOR_SIZE as u64) * 2;
        if self.segment_bytes < min_bytes || !self.segment_bytes.is_multiple_of(SECTOR_SIZE as u64)
        {
            return Err(ZenonError::InvalidArg(
                "segment_bytes must be >= 8192 and sector-aligned".into(),
            ));
        }
        if self.queue_depth == 0 || self.queue_depth > RING_FIXED_SLOTS {
            return Err(ZenonError::InvalidArg(
                "queue_depth must be in 1..=8".into(),
            ));
        }
        Ok(())
    }
}

pub struct PerCoreRingWal {
    ring: IoUring,
    cfg: PerCoreRingWalConfig,
    fds: Vec<RawFd>,
    arena: AlignedBuf,
    l1_scratch: AlignedBuf,
    slots: RingSlotPool,
    barrier: InOrderCommitBarrier,
    buf_free_mask: u8,
    in_flight_per_slot: [u16; MAX_RING_SEGMENTS],
    write_offset: u64,
    sector_seq: u32,
    buffers_registered: bool,
    rwf_dsync_active: bool,
    scratch_txs: Vec<PendingTxHandle>,
    scratch_durable: Vec<PendingTxHandle>,
    scratch_freed: Vec<(u8, u8)>,
    pending_rotated_txs: Vec<u64>,
}

fn open_and_init_segment(
    path: &Path,
    segment_bytes: u64,
    zero_buf: &AlignedBuf,
) -> Result<(RawFd, u64)> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal path".into()))?;
    // SAFETY: c_path is NUL-terminated; O_DIRECT bypasses kernel page cache.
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

    // SAFETY: libc::stat is POD and initialized before fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing uniquely owned fd on error.
        unsafe { libc::close(fd) };
        return Err(ZenonError::Io(err));
    }

    if (st.st_size as u64) < segment_bytes {
        // QUIRK: pre-writing zeroed extents converts ext4/xfs unwritten extents once so hot-path RWF_DSYNC overwrites incur zero metadata journal syncs.
        // SAFETY: valid fd, mode 0 allocates and extends file to segment_bytes.
        let rc = unsafe { libc::fallocate(fd, 0, 0, segment_bytes as libc::off_t) };
        if rc != 0 {
            // SAFETY: fallback to ftruncate when filesystem rejects fallocate.
            let _ = unsafe { libc::ftruncate(fd, segment_bytes as libc::off_t) };
        }
        let mut off = 0u64;
        while off < segment_bytes {
            let chunk = ((segment_bytes - off) as usize).min(zero_buf.len());
            // SAFETY: zero_buf is 4 KiB-aligned and chunk is sector-aligned.
            let written = unsafe {
                libc::pwrite(
                    fd,
                    zero_buf.as_ptr().cast::<libc::c_void>(),
                    chunk,
                    off as libc::off_t,
                )
            };
            if written != chunk as isize {
                let err = std::io::Error::last_os_error();
                // SAFETY: closing uniquely owned fd on error.
                unsafe { libc::close(fd) };
                return Err(ZenonError::Io(err));
            }
            off += chunk as u64;
        }
        // SAFETY: valid fd, persists initial converted extents once during bootstrap.
        if unsafe { libc::fdatasync(fd) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: closing uniquely owned fd on error.
            unsafe { libc::close(fd) };
            return Err(ZenonError::Io(err));
        }
        return Ok((fd, 0));
    }

    let mut sec0 = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
    // SAFETY: sec0 is 4 KiB-aligned for O_DIRECT pread of sector 0.
    let n = unsafe { libc::pread(fd, sec0.as_mut_ptr().cast::<libc::c_void>(), SECTOR_SIZE, 0) };
    let existing_gen = if n == SECTOR_SIZE as isize {
        parse_sector_header(&sec0)
            .map_or(0, |(seg_gen, seq, _, _)| if seq == 0 { seg_gen } else { 0 })
    } else {
        0
    };
    Ok((fd, existing_gen))
}

fn probe_rwf_dsync(
    ring: &mut IoUring,
    file_idx: u32,
    arena_ptr: *const u8,
    probe_len: u32,
    buffers_registered: bool,
) -> Result<bool> {
    let entry = if buffers_registered {
        opcode::WriteFixed::new(types::Fixed(file_idx), arena_ptr, probe_len, 0)
            .offset(0)
            .rw_flags(libc::RWF_DSYNC)
            .build()
            .user_data(0)
    } else {
        opcode::Write::new(types::Fixed(file_idx), arena_ptr, probe_len)
            .offset(0)
            .rw_flags(libc::RWF_DSYNC)
            .build()
            .user_data(0)
    };
    // SAFETY: arena_ptr points to registered buffer 0 and outlives completion reaping.
    unsafe {
        ring.submission()
            .push(&entry)
            .map_err(|_| ZenonError::Full("sq full during RWF_DSYNC probe".into()))?;
    }
    ring.submit_and_wait(1)?;
    let cqe = ring
        .completion()
        .next()
        .ok_or_else(|| ZenonError::Io(std::io::Error::other("missing probe cqe")))?;
    let res = cqe.result();
    if res >= 0 {
        return Ok(true);
    }
    let errno = -res;
    if errno == libc::EOPNOTSUPP || errno == libc::EINVAL {
        return Ok(false);
    }
    Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)))
}

impl PerCoreRingWal {
    pub fn open(dir: &Path, cfg: PerCoreRingWalConfig) -> Result<Self> {
        cfg.validate()?;
        std::fs::create_dir_all(dir)?;

        let mut ring: IoUring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_coop_taskrun()
            .build(RING_SQ_ENTRIES)
            .map_err(|e| {
                ZenonError::KernelUnsupported(format!("io_uring ring wal init failed: {e}"))
            })?;

        let arena = AlignedBuf::new_zeroed(RING_FIXED_SLOTS * RING_SLOT_BUF_BYTES, SECTOR_SIZE);
        let l1_scratch = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);

        let mut fds = Vec::with_capacity(cfg.num_segments);
        let mut existing_gens = Vec::with_capacity(cfg.num_segments);
        for idx in 0..cfg.num_segments {
            let path = dir.join(format!("wal_core_{}_slot_{idx}.seg", cfg.core_id));
            match open_and_init_segment(&path, cfg.segment_bytes, &arena) {
                Ok((fd, seg_gen)) => {
                    fds.push(fd);
                    existing_gens.push(seg_gen);
                }
                Err(e) => {
                    for opened in fds {
                        // SAFETY: closing uniquely owned fds on open failure.
                        unsafe { libc::close(opened) };
                    }
                    return Err(e);
                }
            }
        }

        if let Err(e) = ring.submitter().register_files(&fds) {
            for fd in fds {
                // SAFETY: closing uniquely owned fds on registration failure.
                unsafe { libc::close(fd) };
            }
            return Err(ZenonError::KernelUnsupported(format!(
                "register_files failed: {e}"
            )));
        }

        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; RING_FIXED_SLOTS];
        for (i, iov) in iovs.iter_mut().enumerate() {
            // SAFETY: arena holds RING_FIXED_SLOTS * RING_SLOT_BUF_BYTES contiguous bytes.
            iov.iov_base = unsafe { arena.as_ptr().add(i * RING_SLOT_BUF_BYTES) }
                .cast::<libc::c_void>()
                .cast_mut();
            iov.iov_len = RING_SLOT_BUF_BYTES;
        }
        // QUIRK: unprivileged Linux hosts often cap RLIMIT_MEMLOCK to 8 MiB; fall back to unpinned Write on ENOMEM across multi-core rings.
        // SAFETY: arena outlives io_uring registration (unregistered explicitly in Drop when buffers_registered).
        let buffers_registered = match unsafe { ring.submitter().register_buffers(&iovs) } {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => false,
            Err(e) => {
                let _ = ring.submitter().unregister_files();
                for fd in fds {
                    // SAFETY: closing uniquely owned fds on registration failure.
                    unsafe { libc::close(fd) };
                }
                return Err(ZenonError::KernelUnsupported(format!(
                    "register_buffers failed: {e}"
                )));
            }
        };

        let max_gen = existing_gens.iter().copied().max().unwrap_or(0);
        let empty_slot = existing_gens.iter().position(|&g| g == 0);
        let initial_slot = empty_slot.unwrap_or_else(|| {
            existing_gens
                .iter()
                .enumerate()
                .min_by_key(|&(_, g)| g)
                .map_or(0, |(idx, _)| idx)
        });
        let initial_gen = max_gen + 1;
        let mut slots =
            RingSlotPool::with_initial_gen(cfg.num_segments, initial_slot, initial_gen)?;
        for (idx, &seg_gen) in existing_gens.iter().enumerate() {
            if idx != initial_slot && seg_gen > 0 {
                slots.set_existing_occupied(idx, seg_gen);
            }
        }

        let rwf_dsync_active = if cfg.use_rwf_dsync {
            let probe_len = if empty_slot.is_some() {
                SECTOR_SIZE as u32
            } else {
                0
            };
            probe_rwf_dsync(
                &mut ring,
                initial_slot as u32,
                arena.as_ptr(),
                probe_len,
                buffers_registered,
            )?
        } else {
            false
        };

        Ok(Self {
            ring,
            cfg,
            fds,
            arena,
            l1_scratch,
            slots,
            barrier: InOrderCommitBarrier::new(cfg.queue_depth),
            buf_free_mask: u8::MAX,
            in_flight_per_slot: [0u16; MAX_RING_SEGMENTS],
            write_offset: 0,
            sector_seq: 0,
            buffers_registered,
            rwf_dsync_active,
            scratch_txs: Vec::with_capacity(64),
            scratch_durable: Vec::with_capacity(64),
            scratch_freed: Vec::with_capacity(RING_FIXED_SLOTS),
            pending_rotated_txs: Vec::new(),
        })
    }

    #[inline(always)]
    pub fn buffers_registered(&self) -> bool {
        self.buffers_registered
    }

    #[inline(always)]
    pub fn rwf_dsync_active(&self) -> bool {
        self.rwf_dsync_active
    }

    #[inline(always)]
    pub fn in_flight(&self) -> usize {
        self.barrier.in_flight()
    }

    #[inline(always)]
    pub fn can_submit(&self) -> bool {
        self.barrier.can_submit() && self.buf_free_mask != 0
    }

    #[inline(always)]
    pub fn durable_batch_seq(&self) -> u64 {
        self.barrier.durable_batch_seq()
    }

    #[inline(always)]
    pub fn active_slot(&self) -> usize {
        self.slots.active_slot()
    }

    #[inline(always)]
    pub fn active_gen(&self) -> u64 {
        self.slots.active_gen()
    }

    #[inline(always)]
    pub fn slot_pool(&self) -> &RingSlotPool {
        &self.slots
    }

    #[inline(always)]
    pub fn mark_slot_free(&mut self, slot: usize) {
        self.slots.mark_slot_free(slot);
    }

    #[inline(always)]
    pub fn reclaim_checkpointed(&mut self, checkpoint_lsn: u64) -> usize {
        self.slots.reclaim_checkpointed(checkpoint_lsn)
    }

    #[inline(always)]
    pub fn needs_tail_checkpoint(&self) -> bool {
        self.slots.needs_tail_checkpoint()
    }

    fn rotate_segment(&mut self) -> Result<()> {
        if self.barrier.in_flight() > 0 {
            let drained = self.flush_all()?;
            self.pending_rotated_txs.extend_from_slice(&drained);
        }
        if self.slots.acquire_next_slot().is_none() {
            let Some(oldest) = self
                .slots
                .oldest_occupied_non_active(&self.in_flight_per_slot)
            else {
                if self.cfg.num_segments == 1 && self.in_flight_per_slot[0] == 0 {
                    let next_gen = self.slots.active_gen() + 1;
                    self.slots = RingSlotPool::with_initial_gen(1, 0, next_gen)?;
                    self.write_offset = 0;
                    self.sector_seq = 0;
                    return Ok(());
                }
                return Err(ZenonError::Full(
                    "all ring wal segments occupied or have in-flight I/O".into(),
                ));
            };
            self.slots.mark_slot_free(oldest);
            let _ = self.slots.acquire_next_slot();
        }
        self.write_offset = 0;
        self.sector_seq = 0;
        Ok(())
    }

    pub fn submit_batch_async(
        &mut self,
        records: &[RingRecordKind],
        tx_ids: &[u64],
    ) -> Result<u64> {
        if !self.barrier.can_submit() || self.buf_free_mask == 0 {
            return Err(ZenonError::Full("ring wal queue depth full".into()));
        }

        let needed_sectors = batch_encoded_sectors(records);
        let needed_bytes = (needed_sectors * SECTOR_SIZE) as u64;
        if needed_bytes > RING_SLOT_BUF_BYTES as u64 || needed_bytes > self.cfg.segment_bytes {
            return Err(ZenonError::InvalidArg(
                "batch exceeds fixed buffer or segment capacity".into(),
            ));
        }

        if self.write_offset + needed_bytes > self.cfg.segment_bytes {
            self.rotate_segment()?;
        }

        let buf_slot = self.buf_free_mask.trailing_zeros() as u8;
        let seg_slot = self.slots.active_slot();
        let seg_gen = self.slots.active_gen();
        let write_off = self.write_offset;
        let start_seq = self.sector_seq;

        let buf_off = (buf_slot as usize) * RING_SLOT_BUF_BYTES;
        let dst_buf = &mut self.arena[buf_off..buf_off + RING_SLOT_BUF_BYTES];
        // SAFETY: l1_scratch is uniquely owned and has exact length SECTOR_SIZE.
        let scratch_arr: &mut [u8; SECTOR_SIZE] =
            unsafe { &mut *self.l1_scratch.as_mut_ptr().cast::<[u8; SECTOR_SIZE]>() };

        let written_bytes = encode_batch_into_sectors(
            seg_gen,
            start_seq,
            records,
            scratch_arr,
            dst_buf,
            self.cfg.use_nt_store,
        )?;

        self.scratch_txs.clear();
        for &tx_id in tx_ids {
            self.scratch_txs.push(PendingTxHandle {
                tx_id,
                hlc_ts: 0,
                batch_seq: 0,
                flags: 0,
            });
        }
        let needed_sqes = if self.rwf_dsync_active { 1 } else { 2 };
        {
            let sq = self.ring.submission();
            if sq.len() + needed_sqes > sq.capacity() {
                return Err(ZenonError::Full("io_uring sq full".into()));
            }
        }
        let batch_seq =
            self.barrier
                .register_in_flight(buf_slot, seg_slot as u8, &self.scratch_txs)?;

        let buf_ptr = self.arena[buf_off..buf_off + written_bytes].as_ptr();
        if self.rwf_dsync_active {
            let sqe = if self.buffers_registered {
                opcode::WriteFixed::new(
                    types::Fixed(seg_slot as u32),
                    buf_ptr,
                    written_bytes as u32,
                    buf_slot as u16,
                )
                .offset(write_off)
                .rw_flags(libc::RWF_DSYNC)
                .build()
                .user_data(batch_seq)
            } else {
                opcode::Write::new(types::Fixed(seg_slot as u32), buf_ptr, written_bytes as u32)
                    .offset(write_off)
                    .rw_flags(libc::RWF_DSYNC)
                    .build()
                    .user_data(batch_seq)
            };
            // SAFETY: arena buffer `buf_slot` stays pinned until CQE releases it via barrier.
            unsafe {
                self.ring
                    .submission()
                    .push(&sqe)
                    .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
            }
        } else {
            let write_sqe = if self.buffers_registered {
                opcode::WriteFixed::new(
                    types::Fixed(seg_slot as u32),
                    buf_ptr,
                    written_bytes as u32,
                    buf_slot as u16,
                )
                .offset(write_off)
                .build()
                .flags(squeue::Flags::IO_LINK)
                .user_data(USER_DATA_LINKED_WRITE | batch_seq)
            } else {
                opcode::Write::new(types::Fixed(seg_slot as u32), buf_ptr, written_bytes as u32)
                    .offset(write_off)
                    .build()
                    .flags(squeue::Flags::IO_LINK)
                    .user_data(USER_DATA_LINKED_WRITE | batch_seq)
            };
            let fsync_sqe = opcode::Fsync::new(types::Fixed(seg_slot as u32))
                .flags(types::FsyncFlags::DATASYNC)
                .build()
                .user_data(batch_seq);
            // SAFETY: registered buffer `buf_slot` stays pinned until linked fsync CQE completes.
            unsafe {
                let mut sq = self.ring.submission();
                sq.push(&write_sqe)
                    .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
                sq.push(&fsync_sqe)
                    .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
            }
        }

        self.buf_free_mask &= !(1u8 << buf_slot);
        self.in_flight_per_slot[seg_slot] += 1;
        self.write_offset += written_bytes as u64;
        self.sector_seq += (written_bytes / SECTOR_SIZE) as u32;

        let mut max_lsn = 0u64;
        for rec in records {
            if let RingRecordKind::Data { tablet_lsn, .. } = rec {
                max_lsn = max_lsn.max(*tablet_lsn);
            }
        }
        self.slots.record_active_progress(self.sector_seq, max_lsn);

        self.ring.submit()?;
        Ok(batch_seq)
    }

    pub fn poll_completions_into(
        &mut self,
        wait_min: usize,
        out_tx_ids: &mut Vec<u64>,
    ) -> Result<usize> {
        let mut rotated_bonus = 0usize;
        if !self.pending_rotated_txs.is_empty() {
            out_tx_ids.append(&mut self.pending_rotated_txs);
            rotated_bonus = 1;
        }
        if self.barrier.in_flight() == 0 {
            return Ok(rotated_bonus);
        }
        let target_batches = wait_min.min(self.barrier.in_flight());
        let mut committed_batches = 0usize;

        loop {
            let want_cqe = if target_batches > committed_batches {
                1
            } else {
                0
            };
            self.ring.submit_and_wait(want_cqe)?;

            let mut ready = [0u64; RING_FIXED_SLOTS * 4];
            let mut ready_len = 0usize;
            let mut first_err: Option<i32> = None;

            for cqe in self.ring.completion() {
                let res = cqe.result();
                if res < 0 && first_err.is_none() {
                    first_err = Some(-res);
                }
                let ud = cqe.user_data();
                if (ud & USER_DATA_LINKED_WRITE) != 0 {
                    continue;
                }
                if ready_len < ready.len() {
                    ready[ready_len] = ud;
                    ready_len += 1;
                }
            }
            if let Some(errno) = first_err {
                return Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)));
            }

            for &batch_seq in &ready[..ready_len] {
                self.scratch_durable.clear();
                self.scratch_freed.clear();
                committed_batches += self.barrier.complete_out_of_order(
                    batch_seq,
                    &mut self.scratch_durable,
                    &mut self.scratch_freed,
                )?;
                for handle in &self.scratch_durable {
                    debug_assert!(handle.is_durable());
                    out_tx_ids.push(handle.tx_id);
                }
                for &(buf_slot, seg_slot) in &self.scratch_freed {
                    self.buf_free_mask |= 1u8 << buf_slot;
                    self.in_flight_per_slot[seg_slot as usize] -= 1;
                }
            }

            if committed_batches >= target_batches || self.barrier.in_flight() == 0 {
                break;
            }
        }

        Ok(committed_batches)
    }

    pub fn poll_completions(&mut self, wait_min: usize) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        self.poll_completions_into(wait_min, &mut out)?;
        Ok(out)
    }

    pub fn flush_all(&mut self) -> Result<Vec<u64>> {
        let remaining = self.barrier.in_flight();
        if remaining == 0 {
            return Ok(Vec::new());
        }
        self.poll_completions(remaining)
    }
}

impl Drop for PerCoreRingWal {
    fn drop(&mut self) {
        let _ = self.flush_all();
        if self.buffers_registered {
            let _ = self.ring.submitter().unregister_buffers();
        }
        let _ = self.ring.submitter().unregister_files();
        for &fd in &self.fds {
            // SAFETY: each fd in self.fds is uniquely owned by PerCoreRingWal.
            unsafe {
                libc::close(fd);
            }
        }
    }
}
