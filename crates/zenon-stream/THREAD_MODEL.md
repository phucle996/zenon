# `zenon-stream` Threading & Concurrency Model

---

## 1. Ownership & Thread Affinity Matrix

| Component | `Send` | `Sync` | Ownership | Synchronization |
| :--- | :---: | :---: | :--- | :--- |
| `CommitTapProducer` | Yes | **No** (`PhantomData<Cell<()>>`) | Single writer thread | Wait-free SPSC `try_push` + 64B-isolated `dropped` counter |
| `CommitTapConsumer` | Yes | **No** (`PhantomData<Cell<()>>`) | Single stream-hub thread | Wait-free SPSC `try_pop` batch drain (`drain_into`) |
| `WatchEngine` | Yes | No (`&mut self`) | Single stream-hub thread | Exclusive mutable access; reads immutable `&IdentitySnapshot` |
| `NotifyEngine` | Yes | No (`&mut self`) | Single writer / hub thread | Exclusive mutable access; stages per `TxId`, flushes on commit |
| `CdcSinkTransport` | Yes | No (`&mut self`) | Dedicated CDC egress worker | Exclusive TCP socket + reusable scratch buffers (`io_timeout = 500ms`) |
| `OneWaySinkDispatcher` | Yes | No (`&mut self`) | Stream-hub thread | Exclusive one-way TCP sockets (`Shutdown::Read`, `50ms` connect timeout) |

---

## 2. Concurrency Invariants

1. **Type-Enforced SPSC Soundness:** Both `CommitTapProducer` and `CommitTapConsumer` are `!Sync` while remaining `Send`, allowing each half to be moved once onto its pinned OS thread while preventing concurrent multi-producer or multi-consumer calls at compile time.
2. **Non-Blocking Writer Isolation:** `CommitTapProducer::try_publish` never blocks the OLTP writer. If the consumer lags behind, the event is dropped, `dropped` is incremented on its own 64B cache line, and `WatchEngine` detects any evicted LSN window via `NsReplayRing::evicted_up_to_lsn()` to emit `GapDetected`.
3. **Strict One-Way Egress Option:** When `ack_protocol == false` (or in `OneWaySinkDispatcher`), `TcpStream::shutdown(Shutdown::Read)` is invoked immediately after connect so inbound bytes from untrusted external endpoints are discarded in the kernel and never parsed.
