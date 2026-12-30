# `zenon-stream` Architecture

`zenon-stream` decouples OLTP commit execution from push fan-out and external CDC egress via a wait-free SPSC commit tap and reusable zero-allocation batch encoders.

---

## 1. End-to-End Streaming Flow

```mermaid
flowchart LR
    Writer["Writer Core (ZenonEngine Commit)"]
    WalRing["zenon-wal::WalRingBroker (CDC Before/After)"]

    subgraph Tap["Lock-Free Handoff (tap.rs)"]
        Prod["CommitTapProducer (!Sync)"]
        Ring["SpscRing<CommitTapEvent> + 64B dropped"]
        Cons["CommitTapConsumer (!Sync)"]
    end

    subgraph Hub["Stream Hub (Single-Owner Event Loop)"]
        Watch["WatchEngine (subs + NsReplayRing + Coalesce)"]
        Notify["NotifyEngine (staged_txs + listeners)"]
        Wire["wire.rs (WATCH / LISTEN / NOTIFY payloads)"]
    end

    subgraph Egress["CDC Egress (cdc/)"]
        RB["cdc::record_batch (OOM-proof Kafka v2 + JSON)"]
        Codec["cdc::codec (CRLF-safe Webhook / NATS / Kafka v3)"]
        Sink["cdc::sink::CdcSinkTransport (2-pass flat Kafka + Keep-Alive HTTP)"]
        OneWay["cdc::sink::OneWaySinkDispatcher (Shutdown::Read)"]
    end

    Writer -->|"try_publish()"| Prod --> Ring --> Cons
    Cons --> Watch --> Wire
    Cons --> OneWay
    Writer --> Notify --> Wire
    WalRing --> RB --> Sink
    WalRing --> Codec --> Sink
```

---

## 2. Data Structures, Zero-Alloc Batching & Safety Guards

### 2.1 `CommitTapEvent` & `CommitTapInner` (`tap.rs`)

```text
CommitTapEvent (<= 128B, Copy, const-asserted):
  ns_id(4) | table_id(4) | bucket_id(2) | lsn(8) | hlc_ts(8) | op(1)
  producer: ProducerId(48) | pk_len(1) | pk_hint: [u8; 32]

CommitTapInner:
  ring:    SpscRing<CommitTapEvent>
  dropped: AlignedCounter (#[repr(align(64))] AtomicU64)
```

### 2.2 Zero-Alloc 2-Pass Flat Kafka Partition Grouping (`cdc/sink.rs`)

`CdcSinkTransport::send_kafka_multi_batch` partitions a batch across 16 inline partitions (`bucket_id & 15`, 0 `div`) without allocating per-partition `Vec`s:

```text
Pass 1 (stack [usize; 16]):  counts[bucket & 15] += 1  -> prefix offsets[16]
Pass 2 (reused order_scratch): order_scratch[cursor[p]++] = item_idx
Encode:  encode_record_batch_v2_indexed(items, &order_scratch[off..off+cnt]) -> part_bufs[p]
Frame:   stack [(i32, &[u8]); 16] -> encode_kafka_produce_v3_multi -> frame_scratch
```

### 2.3 Security & Hardening Invariants

1. **OOM-Bomb & Overflow Proof `decode_record_batch_v2`:**
   - Rejects forged `rec_count` (`rec_count * 7 > remaining`), forged `hdr_count` (`hdr_count * 2 > remaining`), zero/negative `rec_len < 1`, and overlong varints (`shift >= 64`) using `checked_mul` / `checked_add` before allocating any `Vec`.
   - Locks `const _: () = assert!(size_of::<WalChangeRecord>() >= 128)` to prove the `unsafe { ptr.add(64) }` L1 prefetch hint is strictly in-bounds.
2. **Protocol Smuggling Defense (`cdc/codec.rs`):**
   - Strips `\r`, `\n`, `\0` from all HTTP paths, hosts, custom `X-Zenon-*` headers, and NATS subjects; escapes `producer` via `push_json_escaped_str`.
3. **Keep-Alive Stream Integrity (`cdc/sink.rs::read_http_2xx_ack`):**
   - Parses `Content-Length`, `Connection: close`, and `Transfer-Encoding` headers; drains full response body bytes before reusing a keep-alive TCP socket, or cleanly closes the socket on chunked/oversized responses.
4. **Live Identity-Epoch RBAC Revocation (`watch.rs`, `notify.rs`):**
   - Every delivery checks `bound_epoch != snap.epoch`; revoked subscriptions/listeners emit `Revoked` and are evicted using reused `revoked_scratch` buffers.
