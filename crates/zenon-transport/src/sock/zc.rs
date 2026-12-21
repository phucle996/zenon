use std::os::fd::RawFd;

use io_uring::{IoUring, opcode, types};
use zenon_core::{Result, SelectedSockIoPath, ZenonError, bootstrap_probe};

const RING_ENTRIES: u32 = 128;

pub struct SockZcEngine {
    ring: Option<IoUring>,
    send_fn: fn(&mut Self, RawFd, &[u8]) -> Result<usize>,
    path: SelectedSockIoPath,
}

impl SockZcEngine {
    pub fn new() -> Self {
        let probed = bootstrap_probe()
            .map(|p| p.sock_io_path)
            .unwrap_or(SelectedSockIoPath::PosixSend);
        if probed == SelectedSockIoPath::IoUringSendZc
            && let Ok(ring) = IoUring::builder()
                .setup_single_issuer()
                .setup_defer_taskrun()
                .setup_coop_taskrun()
                .build(RING_ENTRIES)
        {
            return Self {
                ring: Some(ring),
                send_fn: Self::send_io_uring_zc,
                path: SelectedSockIoPath::IoUringSendZc,
            };
        }
        Self::new_posix_fallback()
    }

    pub fn new_posix_fallback() -> Self {
        Self {
            ring: None,
            send_fn: Self::send_posix,
            path: SelectedSockIoPath::PosixSend,
        }
    }

    #[inline(always)]
    pub const fn io_path(&self) -> SelectedSockIoPath {
        self.path
    }

    #[inline(always)]
    pub fn send_zc(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        (self.send_fn)(self, fd, data)
    }

    fn send_io_uring_zc(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        let entry = opcode::SendZc::new(types::Fd(fd), data.as_ptr(), data.len() as u32)
            .build()
            .user_data(0x5E4D);
        // SAFETY: `send_io_uring_zc` is only bound when `self.ring` is `Some`.
        let ring = unsafe { self.ring.as_mut().unwrap_unchecked() };
        // SAFETY: `data` stays valid until both completion and notification CQEs are reaped below.
        unsafe {
            ring.submission()
                .push(&entry)
                .map_err(|_| ZenonError::Full("sq full".into()))?;
        }
        if let Err(err) = ring.submit_and_wait(1) {
            if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) {
                self.downgrade_to_posix();
                return Self::send_posix(self, fd, data);
            }
            return Err(ZenonError::Io(err));
        }

        let mut sent = 0usize;
        let mut err_no: Option<i32> = None;
        let mut need_notif = false;
        loop {
            let mut got_any = false;
            for cqe in ring.completion() {
                got_any = true;
                if io_uring::cqueue::notif(cqe.flags()) {
                    need_notif = false;
                } else {
                    let res = cqe.result();
                    if res < 0 {
                        err_no = Some(-res);
                    } else {
                        sent = res as usize;
                    }
                    need_notif = io_uring::cqueue::more(cqe.flags());
                }
            }
            if !need_notif && got_any {
                break;
            }
            if need_notif {
                ring.submit_and_wait(1)?;
            }
        }
        if let Some(errno) = err_no {
            if matches!(
                errno,
                libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP | libc::EINVAL
            ) {
                self.downgrade_to_posix();
                return Self::send_posix(self, fd, data);
            }
            return Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)));
        }
        Ok(sent)
    }

    fn send_posix(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        // SAFETY: `fd` is a valid socket descriptor and `data` points to `data.len()` readable bytes.
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n >= 0 {
            Ok(n as usize)
        } else {
            Err(ZenonError::Io(std::io::Error::last_os_error()))
        }
    }

    #[cold]
    fn downgrade_to_posix(&mut self) {
        self.ring = None;
        self.send_fn = Self::send_posix;
        self.path = SelectedSockIoPath::PosixSend;
    }
}

impl Default for SockZcEngine {
    fn default() -> Self {
        Self::new()
    }
}
