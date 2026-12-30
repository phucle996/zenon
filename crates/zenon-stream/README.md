# `zenon-stream`

Native WAL-tapped CDC, resumable table `WATCH`, transactional `LISTEN`/`NOTIFY`, Kafka Produce v3 / RecordBatch v2, and outbound sink engine for **Zenon**.

## Responsibilities

- **Wait-Free Commit Tap (`tap.rs`):**
  - SPSC `CommitTapProducer` / `CommitTapConsumer` (`Send + !Sync` enforced via `PhantomData<Cell<()>>`) wrapping `zenon_core::SpscRing<CommitTapEvent>` (`size_of <= 128B`) with a 64B-isolated `dropped` counter and bounded per-namespace `NsReplayRing`.
- **Resumable Table `WATCH` (`watch.rs`):**
  - Broadcast and consumer-group (`WatchDeliveryMode::Group`) delivery with `OrderedDelta` and `Coalesced` granularities, LSN replay & gap detection, live identity-epoch RBAC revocation (`SELECT | WATCH`), div-free round-robin member selection, and reused scratch buffers.
- **Transactional `LISTEN`/`NOTIFY` (`notify.rs`):**
  - Transaction-scoped staging (`stage_tx_notify`, `rollback_tx`, `commit_tx`) delivering only on commit with strict namespace & RBAC (`LISTEN` / `NOTIFY`) isolation, group failover, and reused scratch buffers.
- **Binary Stream Payloads (`wire.rs`):**
  - Zero-`.unwrap()` little-endian codecs for `WireWatchOpen`, `WireWatchAck`, `WireWatchEvent`, `WireWatchGap`, `WireListenOpen`, `WireNotifySend`, and `WireNotifyPush`.
- **CDC Framing & Outbound Sinks (`cdc/`):**
  - `cdc/record_batch.rs`: OOM-proof, checked-arithmetic Kafka `RecordBatch v2` (`CRC32C`, varints, headers, `WalChangeRecord` JSON serialization, compile-time-verified L1 prefetch) and `encode_kafka_produce_v3_multi`.
  - `cdc/codec.rs`: CRLF-sanitized HTTP Webhook, NATS `PUB`, and Kafka Produce v3 encoders with RFC-8259 JSON escaping.
  - `cdc/sink.rs`: `CdcSinkTransport` (zero-alloc flat 2-pass Kafka partition grouping, keep-alive HTTP body draining, Kafka/NATS ACK handling) and strict one-way `OneWaySinkDispatcher` (`Shutdown::Read`).

## Module Layout

```text
crates/zenon-stream/src/
├── lib.rs                 # Public facade re-exports + unit tests
├── identity.rs            # ClientSessionKey, ConnStreamTarget, AttachState, ProducerId re-export
├── tap.rs                 # !Sync CommitTapProducer/Consumer, CommitTapEvent, NsReplayRing
├── watch.rs               # WatchEngine (broadcast/group, coalesced/ordered, replay/gap, RBAC)
├── notify.rs              # NotifyEngine (transactional stage/commit/rollback, broadcast/group)
├── wire.rs                # Zero-unwrap binary codecs for WATCH/LISTEN/NOTIFY frames
└── cdc/
    ├── mod.rs             # CDC submodules
    ├── record_batch.rs    # Kafka RecordBatch v2 codec & WAL change JSON encoder
    ├── codec.rs           # CRLF-safe HTTP Webhook, NATS PUB, and Kafka Produce v3 encoders
    └── sink.rs            # CdcSinkTransport (2-pass flat Kafka batch, HTTP keep-alive) & OneWaySinkDispatcher
```

## Further Reading

- [Architecture & Memory Layouts](ARCHITECTURE.md)
- [Concurrency & Threading Model](THREAD_MODEL.md)
