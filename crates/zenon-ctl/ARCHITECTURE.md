# zenon-ctl Architecture

`zenon-ctl` is a thin, single-binary operator and client entrypoint (`zenonctl`) that separates four execution planes without sharing mutable global state across them.

## System Topology

```mermaid
flowchart LR
    CLI["main.rs\nGlobal Arg Parser"] --> Connect["connect/\nZNW1 SQL & Stream Shell"]
    CLI --> Uds["uds/\nUDS Control CLI & REPL"]
    CLI --> Cfg["config_cmd.rs\nOffline SOT Validator"]
    CLI --> Restore["restore.rs\nOffline Parallel DR"]

    Connect --> LineEdit["line_edit.rs\nRaw TTY Editor"]
    Connect --> Term["term.rs\nRAII TermGuard & SigintGuard"]
    LineEdit --> Term
    Restore --> Term

    Connect --> Client["zenon-client (ZNW1 TCP/TLS)"]
    Uds --> Transport["zenon-transport (UDS SO_PEERCRED)"]
    Cfg --> Config["zenon-config + zenon-core::probe"]
    Restore --> Backup["zenon-backup (LocalFS / S3)"]
```

## Module Layout

```text
crates/zenon-ctl/src/
├── main.rs            Strict pre-subcommand global flag parsing & dispatch
├── term.rs            RAII TermGuard (raw/no-echo), SigintGuard (sigaction), poll helper, SecretKey32
├── line_edit.rs       Raw TTY editor: VecDeque history, CSI/SS3 parser, Tab completion
├── config_cmd.rs      Offline `config validate` against BootstrapHardwareProfile
├── restore.rs         Offline bare-metal DR restore (--force, traversal checks, env/file keys)
├── uds/
│   ├── mod.rs         UDS client execution, op-class timeout policy, idempotency classification
│   ├── parse.rs       Control command parser & argument validation
│   └── repl.rs        Quoted-token `attach` REPL with read-only retry discipline
├── connect/
│   ├── mod.rs         Interactive/piped shell loop & quote/comment-aware SQL terminator
│   ├── args.rs        URI (IPv6 + '@' password) & CLI option parser, UTF-8 byte producer_id cap
│   ├── session.rs     ZNW1 pool/conn session, slash command router, tx lifecycle
│   ├── stream.rs      Dedicated-connection /watch, /watch-box, /listen, and /notify handlers
│   └── format.rs      Bounds-safe Unicode table renderer & static LUT hex formatter
└── tests.rs           Contract unit tests
```

## Safety & Operational Invariants

1. **Non-Idempotent Mutation Protection:** In `uds/repl.rs`, auto-reconnect retries on transport errors are restricted strictly to `is_idempotent_read_op(op)`. Mutations (`backup`, `restore-ns`, `snapshot`, `seal`, `transfer-leader`, `tls reload|revoke`, `shutdown`) fail fast and never double-fire.
2. **Stream/Transaction Isolation:** `/watch`, `/watch-box`, and `/listen` acquire a dedicated connection from `ZenonPool` instead of multiplexing onto the active interactive SQL connection, preventing protocol desynchronization with an open `BEGIN` transaction.
3. **Destructive DR Guardrails:** `restore` refuses to write into a non-empty `--data-dir` unless `--force` is explicitly provided, validates archive names against path traversal, rejects unimplemented offline PITR flags instead of silently dropping WAL records, and volatile-zeroizes AEAD key material on drop.
4. **RAII Terminal & Signal Safety:** All POSIX `tcsetattr` and `sigaction` mutations are wrapped in `Drop` guards (`TermGuard`, `SigintGuard`) in `term.rs`, guaranteeing clean terminal restoration on every return path and immediate `SIGINT` wakeup without `SA_RESTART`.
