use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

static SIGINT_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_sig: libc::c_int) {
    SIGINT_FLAG.store(true, Ordering::SeqCst);
}

pub(crate) fn sigint_received() -> bool {
    SIGINT_FLAG.load(Ordering::SeqCst)
}

pub(crate) struct SigintGuard {
    prev: libc::sigaction,
    installed: bool,
}

impl SigintGuard {
    pub(crate) fn install() -> Self {
        SIGINT_FLAG.store(false, Ordering::SeqCst);
        // SAFETY: `sigaction` is POD and populated completely before `libc::sigaction`.
        let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: `sigaction` is POD; `sa_flags = 0` omits `SA_RESTART` so blocking reads wake on Ctrl+C.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_sigint as *const () as usize;
        sa.sa_flags = 0;
        // SAFETY: `sigemptyset` initializes a valid stack `sigset_t`.
        unsafe {
            libc::sigemptyset(&mut sa.sa_mask);
        }
        // SAFETY: `on_sigint` is async-signal-safe (single atomic store); `prev` receives prior disposition.
        let installed = unsafe { libc::sigaction(libc::SIGINT, &sa, &mut prev) } == 0;
        Self { prev, installed }
    }
}

impl Drop for SigintGuard {
    fn drop(&mut self) {
        SIGINT_FLAG.store(false, Ordering::SeqCst);
        if self.installed {
            // SAFETY: Restores the exact previous disposition returned by `libc::sigaction`.
            unsafe {
                libc::sigaction(libc::SIGINT, &self.prev, std::ptr::null_mut());
            }
        }
    }
}

pub(crate) struct TermGuard {
    orig: libc::termios,
    active: bool,
}

impl TermGuard {
    pub(crate) fn enter_raw() -> Self {
        Self::enter_with(|t| {
            t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            t.c_iflag &= !(libc::IXON | libc::ICRNL);
            t.c_cc[libc::VMIN] = 1;
            t.c_cc[libc::VTIME] = 0;
        })
    }

    pub(crate) fn enter_no_echo() -> Self {
        Self::enter_with(|t| {
            t.c_lflag &= !libc::ECHO;
        })
    }

    fn enter_with(modify: impl FnOnce(&mut libc::termios)) -> Self {
        let fd = libc::STDIN_FILENO;
        // SAFETY: `termios` is POD and initialized by `tcgetattr` before any reads.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is `STDIN_FILENO` and `orig` is valid mutable memory.
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Self {
                orig,
                active: false,
            };
        }
        let mut next = orig;
        modify(&mut next);
        // SAFETY: Restored unconditionally in `Drop`.
        let ok = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &next) } == 0;
        Self { orig, active: ok }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Restores original terminal attributes saved by `tcgetattr`.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
            }
        }
    }
}

pub(crate) fn read_hidden_password(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let guard = TermGuard::enter_no_echo();
    let mut line = String::new();
    let n = io::stdin().read_line(&mut line)?;
    let was_tty = guard.is_active();
    drop(guard);
    if was_tty {
        eprintln!();
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "password input cancelled (EOF)",
        ));
    }
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_owned())
}

pub(crate) fn stdin_byte_ready(timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid single-element `pollfd` struct on the stack.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & libc::POLLIN) != 0
}

pub(crate) struct SecretKey32 {
    bytes: [u8; 32],
}

impl SecretKey32 {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub(crate) fn get(&self) -> [u8; 32] {
        self.bytes
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        for slot in &mut self.bytes {
            // SAFETY: `slot` is valid aligned mutable memory owned by `self`.
            unsafe {
                std::ptr::write_volatile(slot, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}
