use std::os::fd::RawFd;

use io_uring::{IoUring, cqueue, opcode, squeue, types};

use super::ConnHandle;

pub(crate) const URING_OP_REPLY: u64 = 0;
pub(crate) const URING_OP_LISTEN: u64 = 1;
pub(crate) const URING_OP_RECV: u64 = 2;
pub(crate) const URING_OP_SEND: u64 = 3;
pub(crate) const URING_OP_POLL: u64 = 4;
pub(crate) const URING_OP_CANCEL: u64 = 5;

const URING_TAG_REPLY: u64 = URING_OP_REPLY << 60;
const URING_TAG_LISTEN: u64 = URING_OP_LISTEN << 60;
const URING_TAG_CANCEL: u64 = URING_OP_CANCEL << 60;

#[inline(always)]
pub(crate) const fn encode_uring_tag(op: u64, h: ConnHandle) -> u64 {
    (op << 60) | ((h.generation as u64) << 16) | (h.index as u64)
}

#[inline(always)]
pub(crate) const fn decode_uring_tag(tag: u64) -> (u64, ConnHandle) {
    let op = tag >> 60;
    let generation = (tag >> 16) as u16;
    let index = tag as u16;
    (op, ConnHandle { index, generation })
}

pub(crate) struct WorkerIoUring {
    ring: IoUring,
    fixed_slots: u32,
}

impl WorkerIoUring {
    pub(crate) fn try_new(max_conns: usize, reply_fd: RawFd, listen_fd: RawFd) -> Option<Self> {
        let entries = (max_conns * 2).clamp(1024, 4096).next_power_of_two() as u32;
        let ring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_coop_taskrun()
            .build(entries)
            .or_else(|_| IoUring::new(entries))
            .ok()?;

        let fixed_slots = max_conns.min(u32::MAX as usize) as u32;
        if ring.submitter().register_files_sparse(fixed_slots).is_err() {
            return None;
        }

        let mut this = Self { ring, fixed_slots };
        if !this.arm_reply_poll(reply_fd) || !this.arm_listen_poll(listen_fd) {
            return None;
        }
        if this.ring.submit().is_err() {
            return None;
        }
        Some(this)
    }

    #[inline(always)]
    fn push_sqe(&mut self, entry: squeue::Entry) -> bool {
        // SAFETY: caller upholds pointer/fd lifetime invariants for the submitted SQE.
        if unsafe { self.ring.submission().push(&entry) }.is_ok() {
            return true;
        }
        let _ = self.ring.submit();
        // SAFETY: submission queue was flushed via submit(); caller upholds SQE invariants.
        unsafe { self.ring.submission().push(&entry) }.is_ok()
    }

    #[inline]
    pub(crate) fn arm_reply_poll(&mut self, reply_fd: RawFd) -> bool {
        let sqe = opcode::PollAdd::new(types::Fd(reply_fd), libc::POLLIN as u32)
            .multi(true)
            .build()
            .user_data(URING_TAG_REPLY);
        self.push_sqe(sqe)
    }

    #[inline]
    pub(crate) fn arm_listen_poll(&mut self, listen_fd: RawFd) -> bool {
        let sqe = opcode::PollAdd::new(types::Fd(listen_fd), libc::POLLIN as u32)
            .multi(true)
            .build()
            .user_data(URING_TAG_LISTEN);
        self.push_sqe(sqe)
    }

    #[inline]
    pub(crate) fn register_conn_fd(&self, slot: u16, fd: RawFd) -> bool {
        let slot_u32 = slot as u32;
        if slot_u32 >= self.fixed_slots {
            return false;
        }
        self.ring
            .submitter()
            .register_files_update(slot_u32, &[fd])
            .is_ok()
    }

    #[inline]
    pub(crate) fn unregister_conn_fd(&self, slot: u16) {
        let slot_u32 = slot as u32;
        if slot_u32 < self.fixed_slots {
            let _ = self.ring.submitter().register_files_update(slot_u32, &[-1]);
        }
    }

    #[inline]
    pub(crate) fn submit_recv_fixed(&mut self, handle: ConnHandle, ptr: *mut u8, len: u32) -> bool {
        let sqe = opcode::Recv::new(types::Fixed(handle.index as u32), ptr, len)
            .build()
            .user_data(encode_uring_tag(URING_OP_RECV, handle));
        self.push_sqe(sqe)
    }

    #[inline]
    pub(crate) fn submit_send_fixed(
        &mut self,
        handle: ConnHandle,
        ptr: *const u8,
        len: u32,
    ) -> bool {
        let sqe = opcode::Send::new(types::Fixed(handle.index as u32), ptr, len)
            .flags(libc::MSG_NOSIGNAL)
            .build()
            .user_data(encode_uring_tag(URING_OP_SEND, handle));
        self.push_sqe(sqe)
    }

    #[inline]
    pub(crate) fn submit_poll_fd(&mut self, handle: ConnHandle, fd: RawFd, mask: u32) -> bool {
        let sqe = opcode::PollAdd::new(types::Fd(fd), mask)
            .build()
            .user_data(encode_uring_tag(URING_OP_POLL, handle));
        self.push_sqe(sqe)
    }

    #[inline]
    pub(crate) fn cancel_user_data(&mut self, user_data: u64) -> bool {
        let sqe = opcode::AsyncCancel::new(user_data)
            .build()
            .user_data(URING_TAG_CANCEL);
        self.push_sqe(sqe)
    }

    #[inline]
    pub(crate) fn submit_and_wait(&mut self, want: usize, timeout_ms: i32) -> std::io::Result<()> {
        if want == 0 {
            let _ = self.ring.submit()?;
            return Ok(());
        }
        let ts = types::Timespec::new()
            .sec((timeout_ms.max(0) / 1000) as u64)
            .nsec(((timeout_ms.max(0) % 1000) * 1_000_000) as u32);
        let args = types::SubmitArgs::new().timespec(&ts);
        match self.ring.submitter().submit_with_args(want, &args) {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ETIME) => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[inline]
    pub(crate) fn drain_cqes(&mut self, out: &mut [(u64, i32, u32)]) -> usize {
        let mut cq = self.ring.completion();
        let mut count = 0usize;
        while count < out.len() {
            let Some(cqe) = cq.next() else {
                break;
            };
            out[count] = (cqe.user_data(), cqe.result(), cqe.flags());
            count += 1;
        }
        count
    }

    #[inline(always)]
    pub(crate) fn cqe_has_more(flags: u32) -> bool {
        cqueue::more(flags)
    }

    #[inline]
    pub(crate) fn submit_now(&mut self) {
        let _ = self.ring.submit();
    }
}
