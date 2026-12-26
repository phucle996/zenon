use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zenon_config::StreamSinkConfig;
use zenon_core::{CoreClock, NamespaceId, Result, ZenonError};
use zenon_stream::{CdcRecordMeta, CdcSinkConfigSpec, CdcSinkTransport, SinkKind};
use zenon_wal::{
    SavedWalReaderCheckpoint, WalChangeRecord, WalPollOutcome, WalReaderId, WalReaderKind,
    WalReaderPolicy, WalReaderSpec, WalRingBroker,
};

use crate::runtime::snapshot_bus::SnapshotPublisher;
use zenon_engine::ReadSnapshot;

const CKPT_FILENAME: &str = "wal_readers.ckpt";
const CKPT_SAVE_INTERVAL_NS: u64 = 250_000_000;
const INITIAL_RETRY_BACKOFF_MS: u64 = 25;
const MAX_RETRY_BACKOFF_MS: u64 = 1000;

struct SinkRunner {
    cfg: StreamSinkConfig,
    transport: CdcSinkTransport,
    reader_id: Option<WalReaderId>,
    saved_lsn: u64,
    next_retry_at_ns: u64,
    retry_backoff_ms: u64,
    batch_scratch: Vec<Arc<WalChangeRecord>>,
}

impl SinkRunner {
    fn try_bind_reader(
        &mut self,
        broker: &WalRingBroker,
        snap: &ReadSnapshot,
    ) -> Option<WalReaderId> {
        if let Some(id) = self.reader_id {
            return Some(id);
        }
        let ns_filter = if !self.cfg.namespace.is_empty() {
            let resolved = snap.ns_id_by_name(&self.cfg.namespace)?;
            Some(NamespaceId(resolved))
        } else if self.cfg.ns_id > 0 {
            Some(NamespaceId(self.cfg.ns_id))
        } else {
            None
        };
        let reader_name = format!("cdc:{}", self.cfg.name);
        let max_lag = self.cfg.max_lag_entries.max(64);
        let id = broker
            .register_reader(WalReaderSpec {
                name: reader_name,
                kind: WalReaderKind::CdcSink,
                policy: WalReaderPolicy::Evictable {
                    max_lag_entries: max_lag,
                },
                ns_filter,
                start_after_lsn: self.saved_lsn,
                durable: true,
            })
            .ok()?;
        self.reader_id = Some(id);
        Some(id)
    }

    fn poll_and_deliver(
        &mut self,
        broker: &WalRingBroker,
        snap: &ReadSnapshot,
        now_ns: u64,
    ) -> bool {
        if self.next_retry_at_ns != 0 && now_ns < self.next_retry_at_ns {
            return false;
        }
        let Some(reader_id) = self.try_bind_reader(broker, snap) else {
            return false;
        };

        match broker.poll_batch(reader_id, 256, &mut self.batch_scratch) {
            WalPollOutcome::Empty => false,
            WalPollOutcome::GapDetected { resume_lsn, .. } => {
                self.saved_lsn = self.saved_lsn.max(resume_lsn);
                true
            }
            WalPollOutcome::Records { .. } => {
                let items: Vec<(&WalChangeRecord, CdcRecordMeta<'_>)> = self
                    .batch_scratch
                    .iter()
                    .map(|rec| {
                        let schema = snap.schema_by_id(rec.table_id);
                        let namespace = snap.ns_name_by_id(rec.ns_id.0).unwrap_or("unknown");
                        let table = schema.map_or("unknown", |s| s.name.as_str());
                        (
                            rec.as_ref(),
                            CdcRecordMeta {
                                namespace,
                                table,
                                schema,
                            },
                        )
                    })
                    .collect();

                let sent = self.transport.send_wal_batch(&items);
                if sent > 0 {
                    let ack_lsn = self.batch_scratch[sent - 1].lsn.0;
                    broker.ack(reader_id, ack_lsn);
                    self.saved_lsn = self.saved_lsn.max(ack_lsn);
                    self.retry_backoff_ms = INITIAL_RETRY_BACKOFF_MS;
                    self.next_retry_at_ns = 0;
                }
                if sent < items.len() {
                    broker.rewind_cursor_to_acked(reader_id);
                    self.next_retry_at_ns =
                        now_ns.saturating_add(self.retry_backoff_ms.saturating_mul(1_000_000));
                    self.retry_backoff_ms =
                        (self.retry_backoff_ms.saturating_mul(2)).min(MAX_RETRY_BACKOFF_MS);
                    return false;
                }
                sent > 0
            }
        }
    }
}

pub(crate) fn spawn_cdc_egress_thread(
    sinks: &[StreamSinkConfig],
    data_dir: PathBuf,
    wal_broker: Arc<WalRingBroker>,
    read_snapshot: Arc<SnapshotPublisher>,
    shutdown: Arc<AtomicBool>,
) -> Result<Option<JoinHandle<()>>> {
    if sinks.is_empty() {
        return Ok(None);
    }

    let ckpt_path = data_dir.join(CKPT_FILENAME);
    let saved_ckpts: Vec<SavedWalReaderCheckpoint> =
        WalRingBroker::load_checkpoints(&ckpt_path).unwrap_or_default();

    let mut runners = Vec::with_capacity(sinks.len());
    for cfg in sinks {
        if !cfg.outbound_only {
            continue;
        }
        let kind = SinkKind::parse(&cfg.kind)?;
        let endpoint = cfg.endpoint.parse().map_err(|e| {
            ZenonError::InvalidArg(format!("invalid sink endpoint '{}': {e}", cfg.endpoint))
        })?;
        let reader_name = format!("cdc:{}", cfg.name);
        let saved_lsn = saved_ckpts
            .iter()
            .find(|c| c.name == reader_name)
            .map_or(0, |c| c.acked_lsn);
        let mut runner = SinkRunner {
            cfg: cfg.clone(),
            transport: CdcSinkTransport::new(CdcSinkConfigSpec {
                name: cfg.name.clone(),
                kind,
                endpoint,
                topic: cfg.topic.clone(),
                ack_protocol: cfg.ack_protocol,
            }),
            reader_id: None,
            saved_lsn,
            next_retry_at_ns: 0,
            retry_backoff_ms: INITIAL_RETRY_BACKOFF_MS,
            batch_scratch: Vec::with_capacity(64),
        };
        let init_snap = read_snapshot.load();
        let _ = runner.try_bind_reader(&wal_broker, &init_snap);
        runners.push(runner);
    }

    if runners.is_empty() {
        return Ok(None);
    }

    let handle = thread::Builder::new()
        .name("zenon-cdc-egress".into())
        .spawn(move || {
            let mut wake_gen = 0u64;
            let mut last_ckpt_save_ns = CoreClock::coarse_ns();
            let mut ckpt_dirty = false;

            loop {
                let now_ns = CoreClock::coarse_ns();
                let snap = read_snapshot.load();
                let mut did_work = false;
                for runner in &mut runners {
                    if runner.poll_and_deliver(&wal_broker, &snap, now_ns) {
                        did_work = true;
                        ckpt_dirty = true;
                    }
                }

                if ckpt_dirty && now_ns.saturating_sub(last_ckpt_save_ns) >= CKPT_SAVE_INTERVAL_NS {
                    let _ = wal_broker.save_checkpoints(&ckpt_path);
                    last_ckpt_save_ns = now_ns;
                    ckpt_dirty = false;
                }

                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                if !did_work {
                    wal_broker.wait_for_updates(&mut wake_gen, Duration::from_millis(25));
                }
            }

            if ckpt_dirty {
                let _ = wal_broker.save_checkpoints(&ckpt_path);
            }
            for runner in &runners {
                if let Some(id) = runner.reader_id {
                    wal_broker.unregister_reader(id);
                }
            }
        })?;

    Ok(Some(handle))
}
