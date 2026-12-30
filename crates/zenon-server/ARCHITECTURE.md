# zenon-server Architecture

`zenon-server` composes Zenon's lower-level storage, WAL, planner, engine, pool, identity, TLS, transport, stream, backup, and sans-I/O Raft crates into the `zenond` runtime.

## System Topology

```mermaid
flowchart TB
    Client["Clients / SDKs / zenonctl"] -->|ZNW1 TCP/TLS/kTLS| FL["Frontline Workers (N cores)\ningress/{mod,uring,epoll,native/}"]
    Op["zenonctl / Ops"] -->|UDS SO_PEERCRED / HTTP| CTL["Control Plane\ncontrol/{uds/,admin_http.rs}"]

    FL -->|Read-only local SQL| SNAP["SnapshotPublisher (ArcSwap)\nruntime/snapshot_bus.rs"]
    FL -->|SPSC WriteReq| WR["Primary Writer Core\nruntime/writer/"]
    WR -->|SPSC WriteReply + eventfd| FL
    WR -->|publish ReadSnapshot| SNAP
    WR -->|publish WAL batch| BROKER["WalRingBroker"]
    WR <-->|L4 Binary Raft / Meta\nZCLU PeerTransport| CL["ClusterRuntime\ncluster/{raft_loop,meta_apply,peer_transport}"]
    WR -->|ForwardReq| FWD["Leader Forwarder\ncluster/forwarder.rs"]
    WR <-->|SPSC 2PC intents| LANES["Secondary Writer Lanes\nruntime/writer/lanes.rs"]

    BROKER --> LOG["Logistics Lanes\nruntime/logistics.rs"]
    BROKER --> CDC["CDC Egress\nruntime/cdc_egress.rs"]
    LOG --> HUB["StreamHub (WATCH / NOTIFY / BOX / LOCK)\nruntime/stream_hub.rs"]
    HUB -->|SPSC + bounded overflow| FL
    CTL -->|EngineCmd mpsc| WR
```

## Module Layout

```text
crates/zenon-server/src/
├── lib.rs                      Public facade preserving all root re-exports
├── main.rs                     zenond CLI, ConfigVault boot, signal loop
├── config.rs                   ServerConfig & AuthMode (ConfigVault -> ServerConfig binding)
├── ingress/
│   ├── mod.rs                  Frontline worker loop (io_uring + epoll fallback, zombie reaper)
│   ├── uring.rs                WorkerIoUring fixed-fd SQE/CQE wrapper (checked SQE submission)
│   ├── epoll.rs                Fallback epoll multiplexer
│   └── native/
│       ├── mod.rs              192B cache-aligned NativeConn, PollMeta, per-slot gen NativeConnSlab
│       ├── io.rs               Bounded non-blocking TCP/kTLS/rustls read/write/flush
│       ├── tls_handshake.rs    Cold non-blocking TLS 1.2/1.3 & mTLS/kTLS upgrade path
│       ├── auth.rs             Hello -> Auth -> Ready state machine, SCRAM/mTLS/rate-limiter
│       ├── session.rs          Frame decoder, BatchExec, writer-reply & close lifecycle
│       ├── session_ops.rs      WATCH, LISTEN/NOTIFY, RBAC-gated LOCK & BOX, FetchMetadata
│       ├── dispatch.rs         Local ReadSnapshot fast path vs. writer SPSC routing
│       └── wire.rs             Row/columnar ZNW1 encoders & single-source SQLSTATE mapper
├── cluster/
│   ├── mod.rs                  PeerSpec, mode/role parsers, 64B-isolated LocalRaftView
│   ├── peer_transport.rs       AllowAll / PSK CorePeerMesh wrapper
│   ├── raft_loop.rs            ClusterRuntime, L4 binary Raft codec, .seg WAL recovery, live sync
│   ├── meta_apply.rs           Meta-Raft replication, L4 binary MetaCommand forwarding, hot-standby
│   └── forwarder.rs            Multi-tenant (ns_id) pooled TLS/plain ZNW1 leader forwarder
├── runtime/
│   ├── server.rs               ZenonServer handle, AdminStats, EventFd, clean shutdown
│   ├── bootstrap.rs            start_server() + RAII StartupRollback thread-leak guard
│   ├── lanes.rs                CoreTopologyPlan & Frontline -> Logistics SPSC channels
│   ├── logistics.rs            WAL preconversion, PITR archiving, UDS ctl, offloaded cron backup
│   ├── snapshot_bus.rs         Epoch-gated SnapshotPublisher & bounded WorkerSnapshotCache
│   ├── stream_hub.rs           WATCH/NOTIFY/producer routing with zero-lock COMMIT fast path
│   ├── cdc_egress.rs           Outbound Kafka / NATS / Webhook WAL broker worker
│   └── writer/
│       ├── mod.rs              WriterWake (Dekker sleep_poll_if_empty), WriteReq/WriteReply/EngineCmd
│       ├── loop_core.rs        Group-commit batch loop, WAL flush + durability reply release
│       ├── lanes.rs            IntraLaneMesh SPSC 2PC coordinator & secondary writer lanes
│       ├── locks.rs            Parked SQL & advisory stream lock waiter table
│       ├── boxes.rs            BoxWatchHub (div-free RR dispatch, WAL-deferred BoxPush/BoxAck)
│       ├── apply/              Split into mod.rs, cmd.rs, standalone.rs, cluster_apply.rs
│       └── cluster/            Split into mod.rs (ReadIndex applied check), batch.rs, exec.rs, ddl.rs, meta.rs
├── control/
│   ├── admin_http.rs           Bounded HTTP/1.1 reader, serde_json responses, strict target validation
│   └── uds/                    SO_PEERCRED UDS admin ops (backup, snapshot, TLS reload/revoke)
└── sql/                        RBAC, namespace, snapshot/backup DDL & system views
```

## Hot-Path Memory Layouts & Invariants

```text
NativeConn (#[repr(C, align(64))], 192B == 3 cache lines; Option<NativeConn> == 192B):
  Hot fields: io, read_buf/pos, write_buf/pos, generation, ns_id, epochs, session_id, flags, identity, prepared_stmts
  Out-of-line cold Box<NativeConnCold>: tls_meta, cert_user, peer_ip, SCRAM state, active_txs, pending_batch, write_tail

PollMeta (#[repr(C, align(16))], 16B):
  Dense parallel array indexed by slot index so epoll/zombie scans touch 16B/conn instead of 192B.

LocalRaftView (3x 64B cache lines):
  Line 0: role, term, leader_id, hot_standby, lead_transferee, voter_count, is_local_voter (dirty-checked writes)
  Line 1: lease_deadline_ns, last_leader_contact_ns
  Line 2: commit_index, applied_index
```

### Critical Safety & Durability Contracts

1. **`io_uring` DMA Lifetime Safety:** `arm_conn_uring` never submits `IORING_OP_RECV` while `CONN_FLAG_AWAITING_WRITER` is set, and `handle_native_writer_reply` never calls `process_native_frames`/`consume_read` while `CONN_FLAG_URING_RECV` is set. Every `submit_*` call checks SQE push success before setting `CONN_FLAG_URING_*`.
2. **WAL Durability Before Ack:** Both SQL commits (`PendingReply` with `TX_FLAG_DURABLE`) and `BoxPush`/`BoxAck` (`PendingBoxAck`) defer client `OkAck` until `flush_wal_group_commit_with_sync` succeeds.
3. **Follower & ReadIndex Linearizability:** `apply_committed_cluster_entries` stops advancing `applied_index` on any apply error; `complete_pending_reads` verifies `applied_index >= required_lsn` before executing linearizable ReadIndex reads.
4. **Protocol & DoS Bounds:** `read_buf` is capped at `4 KiB` pre-auth / `2 MiB` authed; `write_buf + tail <= 8 MiB`; `pending_batch <= 256` (no nesting); `prepared_stmts <= 256`; `active_txs <= 64`; `StreamHub` overflow queue `<= 4096`; `live_sync_receivers <= 64`; `WorkerSnapshotCache` `<= 1024`.
