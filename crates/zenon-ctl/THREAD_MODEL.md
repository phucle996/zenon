# zenon-ctl Thread & Signal Model

## Execution Threads

- **Default (CLI / UDS / SQL Shell):** Strictly single-threaded synchronous I/O on the main thread. No async runtime (`tokio`) or background poller threads are spawned.
- **Offline DR Restore (`zenonctl restore`):** Delegates parallel chunk download, AEAD decryption, zstd decompression, and disk writes to `zenon-backup::run_parallel_restore`, sized to `std::thread::available_parallelism()`. All worker threads are joined before `run_offline_restore` returns.

## Terminal & Signal Ownership

- **Single Global Atomic:** `SIGINT_FLAG: AtomicBool` in `term.rs` is the sole cross-context state, written only from the async-signal-safe `on_sigint` handler (`Ordering::SeqCst`) and polled by `/watch`, `/watch-box`, and `/listen` loops.
- **`sigaction` Without `SA_RESTART`:** `SigintGuard::install()` installs `on_sigint` via `libc::sigaction` with `sa_flags = 0` so blocking socket polls return `EINTR` promptly on `Ctrl+C` and restores the previous disposition on `Drop`.
- **Single-Owner TTY State:** `TermGuard` owns `STDIN_FILENO` `termios` transitions (`enter_raw` for `LineEditor`, `enter_no_echo` for `read_hidden_password`). Escape sequence decoding uses `libc::poll` with a 25 ms timeout so bare `Esc` never stalls stdin.
- **Piped / Non-Interactive Mode:** When `!io::stdin().is_terminal()`, `TermGuard` is never activated; both `connect` and `attach` switch to line-buffered stdin reading and exit non-zero on the first command or protocol error.
