use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use zenon_core::{Result, ZenonError};

use super::ConnHandle;

pub(crate) const EPOLL_TAG_REPLY: u64 = u64::MAX;
pub(crate) const EPOLL_TAG_LISTEN: u64 = u64::MAX - 1;
pub(crate) const EPOLL_BASE_EVENTS: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
pub(crate) const EPOLL_RW_EVENTS: u32 = (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP) as u32;

#[inline(always)]
pub(crate) const fn encode_conn_tag(h: ConnHandle) -> u64 {
    ((h.generation as u64) << 32) | (h.index as u64)
}

#[inline(always)]
pub(crate) const fn decode_conn_tag(tag: u64) -> ConnHandle {
    ConnHandle {
        index: tag as u32,
        generation: (tag >> 32) as u32,
    }
}

pub(crate) struct WorkerEpoll {
    fd: OwnedFd,
}

impl WorkerEpoll {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: epoll_create1 with EPOLL_CLOEXEC takes no pointers and returns a new fd or -1.
        let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: raw is a valid newly created epoll fd exclusively owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    #[inline]
    pub(crate) fn add(&self, target_fd: RawFd, events: u32, tag: u64) -> Result<()> {
        let mut ev = libc::epoll_event { events, u64: tag };
        // SAFETY: self.fd is valid, ev is a valid initialized epoll_event.
        let rc = unsafe {
            libc::epoll_ctl(self.fd.as_raw_fd(), libc::EPOLL_CTL_ADD, target_fd, &mut ev)
        };
        if rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn modify(&self, target_fd: RawFd, events: u32, tag: u64) -> Result<()> {
        let mut ev = libc::epoll_event { events, u64: tag };
        // SAFETY: self.fd is valid, ev is a valid initialized epoll_event.
        let rc = unsafe {
            libc::epoll_ctl(self.fd.as_raw_fd(), libc::EPOLL_CTL_MOD, target_fd, &mut ev)
        };
        if rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn del(&self, target_fd: RawFd) {
        // SAFETY: Linux >= 2.6.9 accepts NULL event pointer for EPOLL_CTL_DEL.
        unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                target_fd,
                std::ptr::null_mut(),
            );
        }
    }

    #[inline]
    pub(crate) fn wait(
        &self,
        events: &mut [libc::epoll_event],
        timeout_ms: i32,
    ) -> std::io::Result<usize> {
        // SAFETY: self.fd is valid and events points to events.len() writable epoll_event slots.
        let n = unsafe {
            libc::epoll_wait(
                self.fd.as_raw_fd(),
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                timeout_ms,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}
