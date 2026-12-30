# zenon-ctl (`zenonctl`)

Standalone command-line interface and interactive shell for operating ZenonDB nodes and connecting over the native ZNW1 protocol.

## Capabilities

- **Interactive ZNW1 SQL & Stream Shell (`connect` / `sql` / `login`):**
  - URI (`zenon://[user[:pass]@]host[:port][/namespace]`) with IPv6 literal and `@`-in-password support.
  - Multiline SQL editing (quote- and comment-aware `;` termination), interactive transactions (`BEGIN`/`COMMIT`/`ROLLBACK`), catalog slash commands (`/dt`, `/d`, `/dn`, `/db`, `/dr`, `/dl`, `/map`, `/c`).
  - Dedicated-connection live streams (`/watch`, `/watch-box`, `/listen`) and transactional `/notify`, cleanly interruptible via `SIGINT`.
  - Zero-dependency raw-terminal line editor with `VecDeque` history, full CSI/SS3 escape decoding, and context-aware Tab completion.
- **UDS Control Plane (`--socket <path> <cmd>` & `attach` REPL):**
  - Local `SO_PEERCRED`-authenticated node inspection (`ping`, `status`, `hardware`, `metrics`, `slowlog`, `topology`, `identity`, `namespaces`, `wal`) and operations (`seal`, `snapshot`, `backup`, `restore-ns`, `transfer-leader`, `tls reload|revoke`, `shutdown`).
  - Per-operation timeouts (5s fast ops, 300s backup/snapshot/restore/seal) and strict idempotent-only auto-reconnect retry in REPL mode.
- **Offline Utilities:**
  - `config validate <zenon.toml>` against probed hardware Source-of-Truth (`zenon-core::probe`).
  - `restore` for bare-metal full-node disaster recovery from LocalFS or S3 with non-empty directory protection (`--force`), traversal validation, and volatile-zeroized AEAD keys (`--key-file`, `ZENON_BACKUP_KEY`).

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Module topology, control/data plane boundaries, and safety invariants.
- [THREAD_MODEL.md](./THREAD_MODEL.md) — Process/thread execution model, signal handling, and terminal ownership.
