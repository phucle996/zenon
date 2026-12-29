use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use arc_swap::ArcSwap;
use zenon_backup::{
    BackupProfileRegistry, BackupRequest, CoreWalArchiveQueue, DEFAULT_ARCHIVE_MAX_RAM_BYTES,
    DEFAULT_ARCHIVE_TIMEOUT_MS, RedactedBackupProfile, TargetBackend, WalArchiveEntry,
    run_parallel_backup,
};
use zenon_core::{
    AlignedBuf, CoreClock, CronSpec, Result, SECTOR_SIZE, ZenonError, align_up,
    configure_logistics_thread,
};
use crate::runtime::lanes::{LogisticsLaneInbox, LogisticsTask};
use zenon_identity::IdentityEngine;
use zenon_observability::LogConsumer;
use zenon_pool::ZenonPoolManager;
use zenon_tls::TlsEngine;
use zenon_transport::{read_ctl_frame, write_ctl_frame};
use zenon_wal::WalRingBroker;

use crate::control::uds::{UdsCtlServer, handle_uds_ctl_op};
use crate::runtime::server::{EventFd, MAX_LOGISTICS_POLLFDS, MAX_UDS_CTL_CONNS, POLL_TIMEOUT_MS};
use crate::runtime::stream_hub::StreamHub;
use crate::runtime::writer::{EngineCmd, WriterWake};
use crate::topology_runtime::NativeForwardConn;

const PRECONVERT_CHUNK_BYTES: usize = 512 * 1024;

pub(crate) struct LogisticsLaneArgs {
    pub(crate) inbox: LogisticsLaneInbox,
    pub(crate) writer_inbox: Option<LogisticsLaneInbox>,
    pub(crate) wake_efd: Arc<EventFd>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) cmd_tx: mpsc::Sender<EngineCmd>,
    pub(crate) writer_wake: Arc<WriterWake>,
    pub(crate) forward_pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    pub(crate) seal_threshold: usize,
    pub(crate) interval: Duration,
    pub(crate) tls_engines: Vec<Arc<TlsEngine>>,
    pub(crate) wal_preconverted_slots: Arc<AtomicU64>,
    pub(crate) pitr_archived_segments: Arc<AtomicU64>,
    pub(crate) pitr_archive_gaps: Arc<AtomicU64>,
    pub(crate) backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    pub(crate) backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    pub(crate) data_dir: PathBuf,
    pub(crate) uds_ctl: Option<UdsCtlServer>,
    pub(crate) log_consumer: LogConsumer,
    pub(crate) identity: Arc<IdentityEngine>,
    pub(crate) stream_hub: Arc<StreamHub>,
    pub(crate) wal_broker: Option<Arc<WalRingBroker>>,
}

pub(crate) fn run_logistics_lane(args: LogisticsLaneArgs) {
    let LogisticsLaneArgs {
        inbox,
        writer_inbox,
        wake_efd,
        shutdown,
        cmd_tx,
        writer_wake,
        forward_pool,
        seal_threshold,
        interval,
        tls_engines,
        wal_preconverted_slots,
        pitr_archived_segments,
        pitr_archive_gaps,
        backup_profiles,
        backup_profiles_redacted,
        data_dir,
        mut uds_ctl,
        mut log_consumer,
        identity,
        stream_hub,
        wal_broker,
    } = args;
    let binding = inbox.binding;
    let _ = configure_logistics_thread(binding.logistics_core);
    let lane_id = binding.lane_id as usize;
    let interval_ns = interval.as_nanos().max(1) as u64;
    let mut last_tick_ns = CoreClock::coarse_ns();
    let mut tasks: Vec<LogisticsTask> = Vec::with_capacity(64);
    let mut prezero_buf = AlignedBuf::new_zeroed(PRECONVERT_CHUNK_BYTES, SECTOR_SIZE);
    let mut pitr_queue = CoreWalArchiveQueue::new(
        lane_id as u16,
        DEFAULT_ARCHIVE_MAX_RAM_BYTES,
        DEFAULT_ARCHIVE_TIMEOUT_MS,
    );
    let mut pitr_seen_segs: hashbrown::HashSet<u64> = hashbrown::HashSet::new();
    let mut pitr_reported_archived = 0u64;
    let mut pitr_reported_gaps = 0usize;
    let mut cron_last_minute: Vec<(String, u64)> = Vec::new();
    let wake_fd = wake_efd.as_raw_fd();
    let mut pollfds = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; MAX_LOGISTICS_POLLFDS];

    loop {
        tasks.clear();
        inbox.drain_into(&mut tasks, 64);
        if let Some(w_inbox) = writer_inbox.as_ref() {
            w_inbox.drain_into(&mut tasks, 64);
        }
        let _ = log_consumer.drain_to_stdio(64);
        if let Some(broker) = wal_broker.as_ref() {
            let id_snap = identity.snapshot_guard();
            stream_hub.drain_wal_and_tick(broker, &id_snap, CoreClock::coarse_ns());
        }

        let mut stop = false;
        for task in tasks.drain(..) {
            match task {
                LogisticsTask::PreconvertWalSlot { path, target_bytes } => {
                    if let Ok(true) = preconvert_wal_slot(&path, target_bytes, &mut prezero_buf) {
                        wal_preconverted_slots.fetch_add(1, Ordering::Release);
                    }
                }
                LogisticsTask::SealTabletToColdPax {
                    table_id,
                    tablet_id,
                    checkpoint_lsn: _,
                } => {
                    if cmd_tx
                        .send(EngineCmd::SealTabletToColdPax {
                            table_id,
                            tablet_id,
                        })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::RepackColdPax {
                    table_id,
                    tablet_id,
                } => {
                    if cmd_tx
                        .send(EngineCmd::RepackColdPax {
                            table_id,
                            tablet_id,
                        })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::ReclaimWalSlots { checkpoint_lsn } => {
                    if cmd_tx
                        .send(EngineCmd::ReclaimWalSlots { checkpoint_lsn })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::PrewarmPoolLane { lane_id: target } => {
                    let _ = forward_pool.sweep_lane(target as usize, CoreClock::wall_ms());
                }
                LogisticsTask::ReloadTlsFromFiles => {
                    for eng in &tls_engines {
                        let _ = eng.reload_from_files();
                    }
                }
                LogisticsTask::HibernateNamespace { ns_id } => {
                    if cmd_tx
                        .send(EngineCmd::HibernateNamespace { ns_id, reply: None })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::Shutdown => {
                    stop = true;
                }
            }
        }
        if stop || shutdown.load(Ordering::Acquire) {
            break;
        }

        let now_ns = CoreClock::coarse_ns();
        if now_ns.saturating_sub(last_tick_ns) >= interval_ns {
            last_tick_ns = now_ns;
            let _ = forward_pool.sweep_lane(lane_id, CoreClock::wall_ms());
            poll_pitr_archive_tick(&mut PitrTickState {
                lane_id,
                data_dir: &data_dir,
                backup_profiles: &backup_profiles,
                backup_profiles_redacted: &backup_profiles_redacted,
                queue: &mut pitr_queue,
                seen_segs: &mut pitr_seen_segs,
                reported_archived: &mut pitr_reported_archived,
                reported_gaps: &mut pitr_reported_gaps,
                archived_segments: &pitr_archived_segments,
                archive_gaps: &pitr_archive_gaps,
            });
            if lane_id == 0 {
                poll_cron_backup_tick(
                    &data_dir,
                    &backup_profiles,
                    &backup_profiles_redacted,
                    &mut cron_last_minute,
                );
                if cmd_tx
                    .send(EngineCmd::ShadowTick { seal_threshold })
                    .is_err()
                {
                    break;
                }
                writer_wake.notify_always();
            }
        }

        pollfds[0] = libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut nfds = 1usize;
        let mut listener_idx = 0usize;
        let mut conn_base = 0usize;
        let mut conn_count = 0usize;
        if let Some(ctl) = uds_ctl.as_ref() {
            listener_idx = nfds;
            pollfds[nfds] = libc::pollfd {
                fd: ctl.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
            conn_base = nfds;
            conn_count = ctl.conns.len().min(MAX_UDS_CTL_CONNS);
            for stream in ctl.conns.iter().take(conn_count) {
                pollfds[nfds] = libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }
        }

        // SAFETY: pollfds holds nfds <= MAX_LOGISTICS_POLLFDS valid open file descriptors.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), nfds as libc::nfds_t, POLL_TIMEOUT_MS) };
        if pollfds[0].revents & libc::POLLIN != 0 {
            wake_efd.drain();
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if rc <= 0 {
            continue;
        }

        if let Some(ctl) = uds_ctl.as_mut() {
            let mut drop_mask = [false; MAX_UDS_CTL_CONNS];
            let mut shutdown_requested = false;
            for (idx, drop_slot) in drop_mask.iter_mut().enumerate().take(conn_count) {
                let revents = pollfds[conn_base + idx].revents;
                if revents == 0 {
                    continue;
                }
                if revents & libc::POLLIN != 0 {
                    match read_ctl_frame(&mut ctl.conns[idx], &mut ctl.req_buf) {
                        Ok(hdr) => {
                            let (status, resp_body, do_shutdown) = handle_uds_ctl_op(
                                hdr.op,
                                &ctl.req_buf,
                                ctl,
                                &cmd_tx,
                                &writer_wake,
                                &forward_pool,
                                &shutdown,
                            );
                            if write_ctl_frame(
                                &mut ctl.conns[idx],
                                hdr.op,
                                status,
                                &resp_body,
                                &mut ctl.resp_scratch,
                            )
                            .is_err()
                            {
                                *drop_slot = true;
                            }
                            if do_shutdown {
                                shutdown_requested = true;
                                break;
                            }
                        }
                        Err(_) => {
                            *drop_slot = true;
                        }
                    }
                } else if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    *drop_slot = true;
                }
            }
            for idx in (0..conn_count).rev() {
                if drop_mask[idx] {
                    ctl.conns.swap_remove(idx);
                }
            }
            if shutdown_requested {
                break;
            }
            if pollfds[listener_idx].revents & libc::POLLIN != 0 {
                loop {
                    match ctl.listener.accept_verified() {
                        Ok(Some((stream, _cred))) => {
                            if ctl.conns.len() < MAX_UDS_CTL_CONNS {
                                ctl.conns.push(stream);
                            }
                        }
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
            }
        }
    }
}

pub(crate) fn max_tls_epoch(client_tls: Option<&TlsEngine>, peer_tls: Option<&TlsEngine>) -> u64 {
    let e1 = client_tls.map_or(0, TlsEngine::epoch);
    let e2 = peer_tls.map_or(0, TlsEngine::epoch);
    e1.max(e2)
}

fn poll_cron_backup_tick(
    data_dir: &Path,
    backup_profiles: &Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &ArcSwap<Vec<RedactedBackupProfile>>,
    last_minute: &mut Vec<(String, u64)>,
) {
    let redacted = backup_profiles_redacted.load();
    if !redacted.iter().any(|p| p.cron_schedule.is_some()) {
        return;
    }
    let now_ms = CoreClock::wall_ms();
    let now_secs = now_ms / 1_000;
    let minute_bucket = now_secs / 60;

    for r in redacted.iter() {
        let Some(expr) = r.cron_schedule.as_deref() else {
            continue;
        };
        let Ok(spec) = CronSpec::parse(expr) else {
            continue;
        };
        if !spec.matches_unix_secs(now_secs) {
            continue;
        }
        if let Some((_, prev_min)) = last_minute.iter_mut().find(|(n, _)| n == &r.name) {
            if *prev_min == minute_bucket {
                continue;
            }
            *prev_min = minute_bucket;
        } else {
            last_minute.push((r.name.clone(), minute_bucket));
        }

        let profile = {
            let reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
            reg.get(&r.name).cloned()
        };
        let Some(profile) = profile else {
            continue;
        };
        let target = TargetBackend::from_kind(&profile.target, 2);
        let req = BackupRequest {
            data_dir: data_dir.to_path_buf(),
            backup_id: now_ms.max(1),
            base_archive: None,
            namespace_filter: None,
            worker_threads: 2,
            zstd_level: profile.zstd_level,
            chunk_size_bytes: profile.chunk_size_bytes,
            aead_key: profile.aead_key,
            checkpoint_lsn: 0,
        };
        let _ = run_parallel_backup(&req, &target);
    }
}

struct PitrTickState<'a> {
    lane_id: usize,
    data_dir: &'a Path,
    backup_profiles: &'a Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
    queue: &'a mut CoreWalArchiveQueue,
    seen_segs: &'a mut hashbrown::HashSet<u64>,
    reported_archived: &'a mut u64,
    reported_gaps: &'a mut usize,
    archived_segments: &'a AtomicU64,
    archive_gaps: &'a AtomicU64,
}

fn poll_pitr_archive_tick(state: &mut PitrTickState<'_>) {
    let PitrTickState {
        lane_id,
        data_dir,
        backup_profiles,
        backup_profiles_redacted,
        queue: pitr_queue,
        seen_segs,
        reported_archived,
        reported_gaps,
        archived_segments: pitr_archived_segments,
        archive_gaps: pitr_archive_gaps,
    } = state;
    let lane_id = *lane_id;
    let reported_archived = &mut **reported_archived;
    let reported_gaps = &mut **reported_gaps;
    let redacted = backup_profiles_redacted.load();
    let Some(profile_name) = redacted
        .iter()
        .find(|p| p.pitr_enabled)
        .map(|p| p.name.clone())
    else {
        return;
    };
    let profile = {
        let reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
        reg.get(&profile_name).cloned()
    };
    let Some(profile) = profile else {
        return;
    };
    pitr_queue.max_ram_bytes = profile.archive_max_ram_bytes;
    pitr_queue.archive_timeout_ms = profile.archive_timeout_ms;

    if lane_id == 0 {
        let wal_dir = data_dir.join("wal");
        if let Ok(rd) = std::fs::read_dir(&wal_dir) {
            let mut segs: Vec<(u64, PathBuf)> = Vec::new();
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if let Some(hex) = s.strip_prefix("wal-").and_then(|x| x.strip_suffix(".seg"))
                    && hex.len() == 16
                    && let Ok(seg_id) = u64::from_str_radix(hex, 16)
                {
                    segs.push((seg_id, entry.path()));
                }
            }
            segs.sort_unstable_by_key(|(id, _)| *id);
            if segs.len() > 1 {
                let sealed_count = segs.len() - 1;
                let now_ms = CoreClock::wall_ms();
                for (seg_id, path) in segs.into_iter().take(sealed_count) {
                    if !seen_segs.insert(seg_id) {
                        continue;
                    }
                    if let Ok(raw_bytes) = std::fs::read(&path)
                        && !raw_bytes.is_empty()
                    {
                        let _ = pitr_queue.enqueue_sealed_segment(WalArchiveEntry {
                            core_id: 0,
                            segment_seq: seg_id,
                            min_lsn: seg_id,
                            max_lsn: seg_id,
                            max_tx_id: 0,
                            sealed_at_ms: now_ms,
                            raw_bytes,
                        });
                    }
                }
            }
        }
    }

    if pitr_queue.pending_count() > 0 {
        let target = TargetBackend::from_kind(&profile.target, 1);
        let _ = pitr_queue.poll_upload(
            CoreClock::wall_ms(),
            &target,
            profile.aead_key,
            profile.zstd_level,
        );
    }

    if pitr_queue.archived_count > *reported_archived {
        let delta = pitr_queue.archived_count - *reported_archived;
        *reported_archived = pitr_queue.archived_count;
        pitr_archived_segments.fetch_add(delta, Ordering::Release);
    }
    if pitr_queue.gaps.len() > *reported_gaps {
        let delta = (pitr_queue.gaps.len() - *reported_gaps) as u64;
        *reported_gaps = pitr_queue.gaps.len();
        pitr_archive_gaps.fetch_add(delta, Ordering::Release);
    }
}

fn preconvert_wal_slot(
    path: &Path,
    target_bytes: u64,
    prezero_buf: &mut AlignedBuf,
) -> Result<bool> {
    if target_bytes == 0 {
        return Ok(false);
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.len() >= target_bytes
    {
        return Ok(false);
    }

    let tmp_path = path.with_extension("seg.prealloc");
    let c_tmp = CString::new(tmp_path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal prealloc path".into()))?;
    let c_dst = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal segment path".into()))?;

    // SAFETY: c_tmp is NUL-terminated; O_DIRECT avoids polluting OS page cache with pre-zeroed WAL extents.
    let mut fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_DIRECT | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        // QUIRK: tmpfs/overlayfs reject O_DIRECT with EINVAL/EOPNOTSUPP; fall back to buffered pre-zero + fdatasync.
        if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
            // SAFETY: c_tmp is NUL-terminated.
            fd = unsafe {
                libc::open(
                    c_tmp.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }
        } else {
            return Err(ZenonError::Io(err));
        }
    }
    // SAFETY: fd is a freshly opened uniquely owned file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let target_size = align_up(target_bytes as usize, SECTOR_SIZE) as u64;
    // SAFETY: owned holds a valid open fd; mode 0 allocates physical extents and sets i_size.
    let rc = unsafe { libc::fallocate(owned.as_raw_fd(), 0, 0, target_size as libc::off_t) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) {
            // SAFETY: fallback to ftruncate when filesystem rejects fallocate.
            if unsafe { libc::ftruncate(owned.as_raw_fd(), target_size as libc::off_t) } != 0 {
                let terr = std::io::Error::last_os_error();
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ZenonError::Io(terr));
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
    }

    let chunk_cap = prezero_buf.len().min(PRECONVERT_CHUNK_BYTES);
    let mut off = 0u64;
    while off < target_size {
        let chunk = ((target_size - off) as usize).min(chunk_cap);
        // SAFETY: owned is open and prezero_buf is 4 KiB-aligned with chunk <= prezero_buf.len().
        let n = unsafe {
            libc::pwrite(
                owned.as_raw_fd(),
                prezero_buf.as_ptr().cast::<libc::c_void>(),
                chunk,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
        if n == 0 {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(std::io::Error::new(
                ErrorKind::WriteZero,
                "short preconvert wal write",
            )));
        }
        off += n as u64;
    }

    loop {
        // SAFETY: owned is a valid open fd.
        if unsafe { libc::fdatasync(owned.as_raw_fd()) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
    }
    drop(owned);

    // QUIRK: link(2) fails atomically with EEXIST if CoreWal already opened & populated `path`, preventing rename from clobbering a live WAL segment.
    // SAFETY: c_tmp and c_dst are valid NUL-terminated paths.
    let link_rc = unsafe { libc::link(c_tmp.as_ptr(), c_dst.as_ptr()) };
    let link_err = if link_rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    let _ = std::fs::remove_file(&tmp_path);

    if let Some(err) = link_err {
        if err.kind() == ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(ZenonError::Io(err));
    }

    if let Some(parent) = path.parent() {
        let _ = fsync_parent_dir(parent);
    }
    Ok(true)
}

fn fsync_parent_dir(dir: &Path) -> Result<()> {
    let c_path = CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in dir path".into()))?;
    // SAFETY: c_path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: fd is a freshly opened directory descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    loop {
        // SAFETY: owned holds a valid directory fd.
        if unsafe { libc::fsync(owned.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(ZenonError::Io(err));
        }
    }
}
