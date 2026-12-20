use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::{CoreId, Result, TenantId, TxId, Value, ZenonError};
use zenon_env::{
    KernelCapabilities, LinuxKernelEnv, NetListener, configure_shadow_thread, pin_thread_to_core,
    probe_kernel_capabilities,
};
use zenon_sql::OutputCol;
use zenon_storage::CowSnapshotManifest;
use zenon_wal::WalConfig;
use zenon_wire::{
    AdmissionController, AuthCredential, AuthOutcome, AuthSession, CancelKey, ConnHandle, ConnSlab,
    ConnSlot, ConnState, FormatCode, FrontendMsg, Portal, PreparedStmt, ScramCredentials, SqlState,
    StartupPacket, StartupParams, TargetKind, TenantLimits, TxStatus, decode_frontend,
    decode_param_value, decode_startup, encode_backend_key_data, encode_bind_complete,
    encode_close_complete, encode_command_complete, encode_data_row, encode_empty_query_response,
    encode_error_response, encode_no_data, encode_parameter_description, encode_parameter_status,
    encode_parse_complete, encode_portal_suspended, encode_ready_for_query,
    new_tls_server_connection, resolve_format, write_ssl_response,
};

use crate::backend::{EngineStats, ZenonEngine, col_type_from_pg_oid};

const READ_BUF_CAP: usize = 8192;
const WRITE_BUF_CAP: usize = 16384;
const POLL_TIMEOUT_MS: i32 = 20;
const ESTIMATED_QUERY_MEM: u64 = 4096;

#[derive(Debug, Clone)]
pub enum AuthMode {
    Trust,
    Cleartext {
        user: String,
        password: String,
    },
    ScramSha256 {
        user: String,
        creds: ScramCredentials,
    },
}

#[derive(Clone)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub cores: usize,
    pub auth: AuthMode,
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
    pub admin_addr: Option<SocketAddr>,
    pub wal_config: WalConfig,
    pub tenant_limits: TenantLimits,
    pub max_slab_conns: usize,
    pub seal_threshold: usize,
    pub shadow_interval: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:5432".parse().unwrap(),
            data_dir: PathBuf::from("./zenon_data"),
            cores: 1,
            auth: AuthMode::Trust,
            tls_config: None,
            admin_addr: None,
            wal_config: WalConfig::default(),
            tenant_limits: TenantLimits::default(),
            max_slab_conns: 1024,
            seal_threshold: 4096,
            shadow_interval: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct AdminStats {
    pub active_connections: usize,
    pub engine: EngineStats,
    pub repacked_tablets: u64,
    pub coalesced_pairs: u64,
    pub wal_reclaimed_segments: u64,
    pub undo_gc_records: u64,
    pub sealed_tablets: u64,
}

enum EngineCmd {
    GetStats(mpsc::SyncSender<AdminStats>),
    SealAll(mpsc::SyncSender<Result<usize>>),
    CaptureSnapshot {
        name: String,
        reply: mpsc::SyncSender<Result<CowSnapshotManifest>>,
    },
    ShadowTick {
        seal_threshold: usize,
    },
    Shutdown,
}

#[derive(Default)]
struct ConnAux {
    tls: Option<rustls::ServerConnection>,
    stmt_output_cols: HashMap<String, Vec<OutputCol>>,
    extended_skip_until_sync: bool,
    closing: bool,
}

pub struct ZenonServer {
    listen_addr: SocketAddr,
    admin_addr: Option<SocketAddr>,
    kernel_caps: KernelCapabilities,
    shutdown_flag: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<EngineCmd>,
    frontline_handle: Option<JoinHandle<()>>,
    shadow_handle: Option<JoinHandle<()>>,
    admin_handle: Option<JoinHandle<()>>,
}

impl ZenonServer {
    pub fn start(cfg: ServerConfig) -> Result<Self> {
        let kernel_caps = probe_kernel_capabilities()?;
        let listener = NetListener::bind_reuseport(cfg.listen_addr, 1024)?;
        let listen_addr = listener.local_addr();

        let (admin_listener, admin_addr) = match cfg.admin_addr {
            Some(addr) => {
                let l = TcpListener::bind(addr)?;
                l.set_nonblocking(true)?;
                let bound = l.local_addr()?;
                (Some(l), Some(bound))
            }
            None => (None, None),
        };

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = mpsc::channel::<EngineCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<()>>(1);

        let avail_cpus = thread::available_parallelism().map_or(1, |n| n.get());
        let frontline_core = CoreId(0);
        let shadow_core = CoreId(((cfg.cores.saturating_sub(1)) % avail_cpus) as u16);

        let fl_shutdown = Arc::clone(&shutdown_flag);
        let fl_cfg = cfg.clone();
        let frontline_handle =
            thread::Builder::new()
                .name("zenon-worker-0".into())
                .spawn(move || {
                    run_frontline_worker(
                        frontline_core,
                        listener,
                        fl_cfg,
                        fl_shutdown,
                        cmd_rx,
                        ready_tx,
                    );
                })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                shutdown_flag.store(true, Ordering::Release);
                let _ = frontline_handle.join();
                return Err(e);
            }
            Err(_) => {
                shutdown_flag.store(true, Ordering::Release);
                let _ = frontline_handle.join();
                return Err(ZenonError::Io(std::io::Error::other(
                    "frontline worker terminated during startup",
                )));
            }
        }

        let sh_shutdown = Arc::clone(&shutdown_flag);
        let sh_tx = cmd_tx.clone();
        let seal_threshold = cfg.seal_threshold;
        let shadow_interval = cfg.shadow_interval;
        let shadow_handle =
            thread::Builder::new()
                .name("zenon-shadow-0".into())
                .spawn(move || {
                    run_shadow_worker(
                        shadow_core,
                        sh_shutdown,
                        sh_tx,
                        seal_threshold,
                        shadow_interval,
                    );
                })?;

        let admin_handle = if let Some(al) = admin_listener {
            let ad_shutdown = Arc::clone(&shutdown_flag);
            let ad_tx = cmd_tx.clone();
            Some(
                thread::Builder::new()
                    .name("zenon-admin".into())
                    .spawn(move || {
                        run_admin_http(al, listen_addr, ad_shutdown, ad_tx);
                    })?,
            )
        } else {
            None
        };

        Ok(Self {
            listen_addr,
            admin_addr,
            kernel_caps,
            shutdown_flag,
            cmd_tx,
            frontline_handle: Some(frontline_handle),
            shadow_handle: Some(shadow_handle),
            admin_handle,
        })
    }

    #[inline(always)]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    #[inline(always)]
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    #[inline(always)]
    pub fn kernel_caps(&self) -> KernelCapabilities {
        self.kernel_caps
    }

    pub fn stats(&self) -> Result<AdminStats> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::GetStats(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("stats channel closed")))
    }

    pub fn seal_all(&self) -> Result<usize> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::SealAll(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("seal channel closed")))?
    }

    pub fn capture_snapshot(&self, name: impl Into<String>) -> Result<CowSnapshotManifest> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::CaptureSnapshot {
                name: name.into(),
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("snapshot channel closed")))?
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.shutdown_flag.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.cmd_tx.send(EngineCmd::Shutdown);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        if let Some(a) = self.admin_addr {
            let _ = TcpStream::connect_timeout(&a, Duration::from_millis(50));
        }
        if let Some(h) = self.shadow_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.admin_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.frontline_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ZenonServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

struct ShadowCounters {
    repacked_tablets: u64,
    coalesced_pairs: u64,
    wal_reclaimed_segments: u64,
    undo_gc_records: u64,
    sealed_tablets: u64,
}

fn run_frontline_worker(
    core: CoreId,
    listener: NetListener,
    cfg: ServerConfig,
    shutdown: Arc<AtomicBool>,
    cmd_rx: mpsc::Receiver<EngineCmd>,
    ready_tx: mpsc::SyncSender<Result<()>>,
) {
    let _ = pin_thread_to_core(core);

    let env = match LinuxKernelEnv::new(0x5A45_4E4F_4E01) {
        Ok(e) => e,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    let mut engine = match ZenonEngine::open(env, &cfg.data_dir, cfg.wal_config) {
        Ok(eng) => eng,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    if ready_tx.send(Ok(())).is_err() {
        let _ = engine.close();
        return;
    }

    let mut slab = ConnSlab::new(cfg.max_slab_conns.max(16), READ_BUF_CAP, WRITE_BUF_CAP);
    let mut admission = AdmissionController::new(cfg.tenant_limits);
    let mut aux_map: HashMap<u32, ConnAux> = HashMap::new();
    let mut active_handles: Vec<ConnHandle> = Vec::with_capacity(64);
    let mut poll_fds: Vec<libc::pollfd> = Vec::with_capacity(65);
    let mut read_scratch = [0u8; 8192];
    let mut next_pid: i32 = 1000;
    let mut shadow_stats = ShadowCounters {
        repacked_tablets: 0,
        coalesced_pairs: 0,
        wal_reclaimed_segments: 0,
        undo_gc_records: 0,
        sealed_tablets: 0,
    };

    let listen_fd = listener.as_raw_fd();

    loop {
        let mut stop = shutdown.load(Ordering::Acquire);
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                EngineCmd::GetStats(reply) => {
                    let st = AdminStats {
                        active_connections: slab.active_count(),
                        engine: engine.stats(),
                        repacked_tablets: shadow_stats.repacked_tablets,
                        coalesced_pairs: shadow_stats.coalesced_pairs,
                        wal_reclaimed_segments: shadow_stats.wal_reclaimed_segments,
                        undo_gc_records: shadow_stats.undo_gc_records,
                        sealed_tablets: shadow_stats.sealed_tablets,
                    };
                    let _ = reply.send(st);
                }
                EngineCmd::SealAll(reply) => {
                    let res = engine.seal_all_tables();
                    if let Ok(n) = res {
                        shadow_stats.sealed_tablets += n as u64;
                    }
                    let _ = reply.send(res);
                }
                EngineCmd::CaptureSnapshot { name, reply } => {
                    let _ = reply.send(engine.capture_snapshot(&name));
                }
                EngineCmd::ShadowTick { seal_threshold } => {
                    if let Ok(sealed) = engine.seal_tables_above_threshold(seal_threshold) {
                        shadow_stats.sealed_tablets += sealed as u64;
                    }
                    if let Ok(rep) = engine.run_shadow_maintenance() {
                        shadow_stats.repacked_tablets += rep.repacked_tablets as u64;
                        shadow_stats.coalesced_pairs += rep.coalesced_pairs as u64;
                        shadow_stats.wal_reclaimed_segments += rep.wal_reclaimed_segments as u64;
                        shadow_stats.undo_gc_records += rep.undo_gc_records as u64;
                    }
                }
                EngineCmd::Shutdown => {
                    stop = true;
                }
            }
        }
        if stop {
            break;
        }

        poll_fds.clear();
        poll_fds.push(libc::pollfd {
            fd: listen_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for &h in &active_handles {
            if let Some(slot) = slab.get(h) {
                let aux = aux_map.get(&h.index);
                let mut ev = libc::POLLIN;
                if !slot.write_buf.is_empty()
                    || aux
                        .and_then(|a| a.tls.as_ref())
                        .is_some_and(|t| t.wants_write())
                {
                    ev |= libc::POLLOUT;
                }
                poll_fds.push(libc::pollfd {
                    fd: slot.fd,
                    events: ev,
                    revents: 0,
                });
            }
        }

        // SAFETY: poll_fds is a valid contiguous array of pollfd structs.
        let ready = unsafe {
            libc::poll(
                poll_fds.as_mut_ptr(),
                poll_fds.len() as libc::nfds_t,
                POLL_TIMEOUT_MS,
            )
        };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }

        if (poll_fds[0].revents & libc::POLLIN) != 0 {
            accept_pending(
                listen_fd,
                &mut slab,
                &mut aux_map,
                &mut active_handles,
                &mut next_pid,
            );
        }

        let mut to_close: Vec<ConnHandle> = Vec::new();
        let conn_count = active_handles.len().min(poll_fds.len().saturating_sub(1));
        for i in 0..conn_count {
            let revents = poll_fds[i + 1].revents;
            if revents == 0 {
                continue;
            }
            let handle = active_handles[i];
            let close_now = drive_connection(
                handle,
                revents,
                &mut slab,
                &mut aux_map,
                &mut admission,
                &mut engine,
                &cfg,
                &mut read_scratch,
            );
            if close_now {
                to_close.push(handle);
            }
        }

        if !to_close.is_empty() {
            for h in to_close {
                close_connection(h, &mut slab, &mut aux_map, &mut admission, &mut engine);
                if let Some(pos) = active_handles.iter().position(|&x| x == h) {
                    active_handles.swap_remove(pos);
                }
            }
        }
    }

    for h in active_handles {
        close_connection(h, &mut slab, &mut aux_map, &mut admission, &mut engine);
    }
    let _ = engine.close();
}

fn accept_pending(
    listen_fd: i32,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    active_handles: &mut Vec<ConnHandle>,
    next_pid: &mut i32,
) {
    loop {
        // SAFETY: listen_fd is a valid non-blocking listening socket.
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted
            {
                break;
            }
            break;
        }
        zenon_env::linux::tune_accepted_socket(client_fd);
        let pid = *next_pid;
        *next_pid = next_pid.wrapping_add(1);
        let cancel_key = CancelKey {
            process_id: pid,
            secret_key: pid.wrapping_mul(0x045d_9f3b),
        };
        if let Some(handle) = slab.allocate(client_fd, cancel_key) {
            aux_map.insert(handle.index, ConnAux::default());
            active_handles.push(handle);
        } else {
            let mut err_buf = Vec::with_capacity(128);
            encode_error_response(
                "FATAL",
                SqlState::TooManyConnections,
                "connection slab exhausted",
                None,
                &mut err_buf,
            );
            let _ = write_fd_nonblocking(client_fd, &err_buf);
            // SAFETY: client_fd is freshly accepted and not owned elsewhere.
            unsafe {
                libc::close(client_fd);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_connection(
    handle: ConnHandle,
    revents: i16,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    admission: &mut AdmissionController,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    cfg: &ServerConfig,
    read_scratch: &mut [u8; 8192],
) -> bool {
    let Some(slot) = slab.get_mut(handle) else {
        return true;
    };
    let aux = aux_map.entry(handle.index).or_default();

    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let mut peer_eof = false;
    if (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        match read_conn(slot, aux, read_scratch) {
            Ok(true) => peer_eof = true,
            Ok(false) => {}
            Err(_) => return true,
        }
    }

    if !aux.closing {
        process_conn_frames(slot, aux, admission, engine, cfg);
    }

    if flush_conn(slot, aux).is_err() {
        return true;
    }

    if aux.closing
        && slot.write_buf.is_empty()
        && !aux.tls.as_ref().is_some_and(|t| t.wants_write())
    {
        return true;
    }

    peer_eof && slot.unread().is_empty() && slot.write_buf.is_empty()
}

fn read_conn(slot: &mut ConnSlot, aux: &mut ConnAux, scratch: &mut [u8; 8192]) -> Result<bool> {
    let fd = slot.fd;
    loop {
        // SAFETY: fd is valid and scratch is writable.
        let n = unsafe {
            libc::recv(
                fd,
                scratch.as_mut_ptr().cast::<libc::c_void>(),
                scratch.len(),
                0,
            )
        };
        if n == 0 {
            return Ok(true);
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ZenonError::Io(err));
        }

        let got = &scratch[..n as usize];
        if let Some(tls) = aux.tls.as_mut() {
            let mut cursor = std::io::Cursor::new(got);
            while (cursor.position() as usize) < got.len() {
                tls.read_tls(&mut cursor)
                    .map_err(|e| ZenonError::WireProtocol(format!("tls read: {e}")))?;
                tls.process_new_packets()
                    .map_err(|e| ZenonError::WireProtocol(format!("tls handshake: {e}")))?;
                let mut plain = [0u8; 4096];
                loop {
                    match tls.reader().read(&mut plain) {
                        Ok(0) => break,
                        Ok(m) => slot.append_read(&plain[..m]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(ZenonError::Io(e)),
                    }
                }
            }
        } else {
            slot.append_read(got);
        }
    }
}

fn flush_conn(slot: &mut ConnSlot, aux: &mut ConnAux) -> Result<()> {
    if let Some(tls) = aux.tls.as_mut() {
        if !slot.write_buf.is_empty() {
            tls.writer()
                .write_all(&slot.write_buf)
                .map_err(|e| ZenonError::WireProtocol(format!("tls write: {e}")))?;
            slot.write_buf.clear();
        }
        let mut encrypted = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut encrypted)
                .map_err(|e| ZenonError::WireProtocol(format!("tls flush: {e}")))?;
        }
        if !encrypted.is_empty() {
            let written = write_fd_nonblocking(slot.fd, &encrypted)?;
            if written < encrypted.len() {
                return Err(ZenonError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "partial tls socket write",
                )));
            }
        }
        return Ok(());
    }

    while !slot.write_buf.is_empty() {
        let written = write_fd_nonblocking(slot.fd, &slot.write_buf)?;
        if written == 0 {
            break;
        }
        slot.write_buf.drain(..written);
    }
    Ok(())
}

fn write_fd_nonblocking(fd: i32, data: &[u8]) -> Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    loop {
        // SAFETY: fd is valid, data points to readable bytes; MSG_NOSIGNAL prevents SIGPIPE.
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(0);
        }
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ZenonError::Io(err));
    }
}

fn close_connection(
    handle: ConnHandle,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    admission: &mut AdmissionController,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
) {
    let Some(slot) = slab.get(handle) else {
        return;
    };
    let fd = slot.fd;
    let tx_id = slot.tx_id;
    if tx_id.0 != 0 {
        engine.abort_tx(tx_id);
    }
    aux_map.remove(&handle.index);
    slab.release_with_admission(handle, admission);
    if fd >= 0 {
        // SAFETY: fd was uniquely owned by this ConnSlot.
        unsafe {
            libc::close(fd);
        }
    }
}

fn process_conn_frames(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    admission: &mut AdmissionController,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    cfg: &ServerConfig,
) {
    loop {
        if aux.closing {
            return;
        }
        if slot.state == ConnState::Startup {
            match decode_startup(slot.unread()) {
                Ok(None) => return,
                Ok(Some((pkt, consumed))) => {
                    slot.consume_read(consumed);
                    handle_startup_packet(slot, aux, admission, cfg, pkt);
                }
                Err(e) => {
                    encode_error_response(
                        "FATAL",
                        SqlState::from_zenon_error(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
            }
            continue;
        }

        let decoded = decode_frontend(slot.unread());
        let (msg, consumed) = match decoded {
            Ok(None) => return,
            Ok(Some(pair)) => pair,
            Err(e) => {
                encode_error_response(
                    "FATAL",
                    SqlState::from_zenon_error(&e),
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
        };

        if slot.state == ConnState::Auth {
            match msg {
                FrontendMsg::Password(payload) => {
                    let payload_owned = payload.to_vec();
                    slot.consume_read(consumed);
                    match slot
                        .auth
                        .handle_password(&payload_owned, &mut slot.write_buf)
                    {
                        Ok(AuthOutcome::Continue) => {}
                        Ok(AuthOutcome::Authenticated) => {
                            finish_authentication(slot);
                        }
                        Err(e) => {
                            encode_error_response(
                                "FATAL",
                                SqlState::from_zenon_error(&e),
                                &e.to_string(),
                                None,
                                &mut slot.write_buf,
                            );
                            aux.closing = true;
                            return;
                        }
                    }
                }
                FrontendMsg::Terminate => {
                    slot.consume_read(consumed);
                    aux.closing = true;
                    return;
                }
                _ => {
                    slot.consume_read(consumed);
                    encode_error_response(
                        "FATAL",
                        SqlState::ProtocolViolation,
                        "expected password message during authentication",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
            }
            continue;
        }

        match msg {
            FrontendMsg::Terminate => {
                slot.consume_read(consumed);
                aux.closing = true;
                return;
            }
            FrontendMsg::Query(sql) => {
                let sql_owned = sql.to_owned();
                slot.consume_read(consumed);
                handle_simple_query(slot, admission, engine, &sql_owned);
            }
            FrontendMsg::Parse {
                name,
                query,
                param_oids,
            } => {
                let name = name.to_owned();
                let query = query.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_parse(slot, aux, engine, name, query, param_oids);
            }
            FrontendMsg::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            } => {
                let portal = portal.to_owned();
                let statement = statement.to_owned();
                let params: Vec<Option<Vec<u8>>> =
                    params.into_iter().map(|p| p.map(|b| b.to_vec())).collect();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_bind(
                    slot,
                    aux,
                    engine,
                    portal,
                    statement,
                    param_formats,
                    params,
                    result_formats,
                );
            }
            FrontendMsg::Describe { kind, name } => {
                let name = name.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_describe(slot, aux, kind, &name);
            }
            FrontendMsg::Execute { portal, max_rows } => {
                let portal = portal.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_execute(slot, aux, admission, engine, &portal, max_rows);
            }
            FrontendMsg::Close { kind, name } => {
                let name = name.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                match kind {
                    TargetKind::Statement => {
                        slot.stmts.remove(&name);
                        aux.stmt_output_cols.remove(&name);
                    }
                    TargetKind::Portal => {
                        slot.portals.remove(&name);
                    }
                }
                encode_close_complete(&mut slot.write_buf);
            }
            FrontendMsg::Flush => {
                slot.consume_read(consumed);
                let _ = flush_conn(slot, aux);
            }
            FrontendMsg::Sync => {
                slot.consume_read(consumed);
                aux.extended_skip_until_sync = false;
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            }
            FrontendMsg::Password(_)
            | FrontendMsg::CopyData(_)
            | FrontendMsg::CopyDone
            | FrontendMsg::CopyFail(_) => {
                slot.consume_read(consumed);
                encode_error_response(
                    "ERROR",
                    SqlState::FeatureNotSupported,
                    "unexpected message in current connection state",
                    None,
                    &mut slot.write_buf,
                );
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            }
        }
    }
}

fn handle_startup_packet(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    admission: &mut AdmissionController,
    cfg: &ServerConfig,
    pkt: StartupPacket,
) {
    match pkt {
        StartupPacket::SslRequest => {
            if let Some(tls_cfg) = &cfg.tls_config {
                write_ssl_response(true, &mut slot.write_buf);
                let _ = flush_conn(slot, aux);
                match new_tls_server_connection(Arc::clone(tls_cfg)) {
                    Ok(conn) => {
                        aux.tls = Some(conn);
                        slot.tls_upgraded = true;
                    }
                    Err(e) => {
                        encode_error_response(
                            "FATAL",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.closing = true;
                    }
                }
            } else {
                write_ssl_response(false, &mut slot.write_buf);
            }
        }
        StartupPacket::GssEncRequest => {
            write_ssl_response(false, &mut slot.write_buf);
        }
        StartupPacket::CancelRequest(_) => {
            aux.closing = true;
        }
        StartupPacket::Startup(params) => {
            handle_startup_auth(slot, aux, admission, cfg, params);
        }
    }
}

fn handle_startup_auth(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    admission: &mut AdmissionController,
    cfg: &ServerConfig,
    params: StartupParams,
) {
    let tenant_id = params
        .extra
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("tenant_id"))
        .and_then(|(_, v)| v.parse::<u32>().ok())
        .map(TenantId)
        .unwrap_or(TenantId(1));

    if let Err(adm_err) = admission.admit_connection(tenant_id) {
        adm_err.write_error_response(&mut slot.write_buf);
        aux.closing = true;
        return;
    }

    slot.tenant_id = tenant_id;
    slot.admitted = true;
    slot.user = params.user;
    slot.database = params.database;
    slot.application_name = params.application_name;

    let cred = match &cfg.auth {
        AuthMode::Trust => AuthCredential::Trust,
        AuthMode::Cleartext { user, password } => {
            if !user.is_empty() && slot.user != *user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    &format!("role '{}' does not exist", slot.user),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            AuthCredential::Cleartext(password.clone())
        }
        AuthMode::ScramSha256 { user, creds } => {
            if !user.is_empty() && slot.user != *user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    &format!("role '{}' does not exist", slot.user),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            AuthCredential::ScramSha256(creds.clone())
        }
    };

    let (auth_sess, outcome) = AuthSession::start(cred, &mut slot.write_buf);
    slot.auth = auth_sess;
    if outcome == AuthOutcome::Authenticated {
        finish_authentication(slot);
    } else {
        slot.state = ConnState::Auth;
    }
}

fn finish_authentication(slot: &mut ConnSlot) {
    encode_parameter_status("server_version", "16.0 (Zenon 0.1.0)", &mut slot.write_buf);
    encode_parameter_status("server_encoding", "UTF8", &mut slot.write_buf);
    encode_parameter_status("client_encoding", "UTF8", &mut slot.write_buf);
    encode_parameter_status("standard_conforming_strings", "on", &mut slot.write_buf);
    encode_parameter_status("DateStyle", "ISO, MDY", &mut slot.write_buf);
    encode_parameter_status("TimeZone", "UTC", &mut slot.write_buf);
    encode_parameter_status("integer_datetimes", "on", &mut slot.write_buf);
    encode_parameter_status("is_superuser", "on", &mut slot.write_buf);
    encode_backend_key_data(
        slot.cancel_key.process_id,
        slot.cancel_key.secret_key,
        &mut slot.write_buf,
    );
    encode_ready_for_query(TxStatus::Idle, &mut slot.write_buf);
    slot.state = ConnState::Idle;
}

fn handle_simple_query(
    slot: &mut ConnSlot,
    admission: &mut AdmissionController,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    sql: &str,
) {
    let stmts = split_sql_statements(sql);
    if stmts.is_empty() {
        encode_empty_query_response(&mut slot.write_buf);
        encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
        return;
    }

    for stmt_sql in stmts {
        if slot.state == ConnState::TxFailed {
            if is_rollback_or_end(stmt_sql) {
                if slot.tx_id.0 != 0 {
                    engine.abort_tx(slot.tx_id);
                    slot.tx_id = TxId(0);
                }
                slot.state = ConnState::Idle;
                encode_command_complete("ROLLBACK", &mut slot.write_buf);
                continue;
            }
            encode_error_response(
                "ERROR",
                SqlState::InFailedSqlTransaction,
                "current transaction is aborted, commands ignored until end of transaction block",
                None,
                &mut slot.write_buf,
            );
            break;
        }

        if let Err(adm_err) = admission.admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM) {
            adm_err.write_error_response(&mut slot.write_buf);
            break;
        }
        slot.inflight_query = true;
        slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;

        let mut conn_tx = if slot.tx_id.0 != 0 {
            Some(slot.tx_id)
        } else {
            None
        };
        let res = engine.execute_sql_statement(&mut conn_tx, stmt_sql, &[]);

        admission.release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
        slot.inflight_query = false;
        slot.reserved_mem_bytes = 0;

        match res {
            Ok(exec) => {
                slot.tx_id = conn_tx.unwrap_or(TxId(0));
                slot.state = if conn_tx.is_some() {
                    ConnState::InTx
                } else {
                    ConnState::Idle
                };
                if !exec.columns.is_empty() {
                    engine
                        .prebaked_row_desc(&exec.columns, &[])
                        .write_to(&mut slot.write_buf);
                    for row in &exec.rows {
                        encode_data_row(row, &[], &mut slot.write_buf);
                    }
                }
                encode_command_complete(&exec.command_tag, &mut slot.write_buf);
            }
            Err(e) => {
                update_tx_state_on_error(slot, conn_tx, engine);
                encode_error_response(
                    "ERROR",
                    SqlState::from_zenon_error(&e),
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                break;
            }
        }
    }

    encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
}

fn handle_parse(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    name: String,
    query: String,
    param_oids: Vec<u32>,
) {
    match engine.prepare_statement(&query, &param_oids) {
        Ok(info) => {
            let row_desc = if info.output_cols.is_empty() {
                None
            } else {
                Some(engine.prebaked_row_desc(&info.output_cols, &[]).clone())
            };
            aux.stmt_output_cols.insert(name.clone(), info.output_cols);
            slot.stmts.insert(
                name,
                PreparedStmt {
                    sql: query,
                    param_oids: info.param_oids,
                    row_desc,
                },
            );
            encode_parse_complete(&mut slot.write_buf);
        }
        Err(e) => {
            encode_error_response(
                "ERROR",
                SqlState::from_zenon_error(&e),
                &e.to_string(),
                None,
                &mut slot.write_buf,
            );
            aux.extended_skip_until_sync = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_bind(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    portal: String,
    statement: String,
    param_formats: Vec<FormatCode>,
    params: Vec<Option<Vec<u8>>>,
    result_formats: Vec<FormatCode>,
) {
    if !slot.stmts.contains_key(&statement) {
        encode_error_response(
            "ERROR",
            SqlState::InvalidSqlStatementName,
            &format!("prepared statement '{statement}' does not exist"),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    }

    let row_desc = aux.stmt_output_cols.get(&statement).and_then(|cols| {
        if cols.is_empty() {
            None
        } else {
            Some(engine.prebaked_row_desc(cols, &result_formats).clone())
        }
    });

    slot.portals.insert(
        portal,
        Portal {
            stmt_name: statement,
            param_formats,
            params,
            result_formats,
            row_desc,
            completed: false,
        },
    );
    encode_bind_complete(&mut slot.write_buf);
}

fn handle_describe(slot: &mut ConnSlot, aux: &mut ConnAux, kind: TargetKind, name: &str) {
    match kind {
        TargetKind::Statement => {
            let Some(stmt) = slot.stmts.get(name) else {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidSqlStatementName,
                    &format!("prepared statement '{name}' does not exist"),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            };
            encode_parameter_description(&stmt.param_oids, &mut slot.write_buf);
            if let Some(rd) = &stmt.row_desc {
                rd.write_to(&mut slot.write_buf);
            } else {
                encode_no_data(&mut slot.write_buf);
            }
        }
        TargetKind::Portal => {
            let Some(portal) = slot.portals.get(name) else {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidCursorName,
                    &format!("portal '{name}' does not exist"),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            };
            if let Some(rd) = &portal.row_desc {
                rd.write_to(&mut slot.write_buf);
            } else {
                encode_no_data(&mut slot.write_buf);
            }
        }
    }
}

fn handle_execute(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    admission: &mut AdmissionController,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    portal_name: &str,
    max_rows: u32,
) {
    let Some(portal) = slot.portals.get(portal_name).cloned() else {
        encode_error_response(
            "ERROR",
            SqlState::InvalidCursorName,
            &format!("portal '{portal_name}' does not exist"),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    };
    let Some(stmt) = slot.stmts.get(&portal.stmt_name).cloned() else {
        encode_error_response(
            "ERROR",
            SqlState::InvalidSqlStatementName,
            &format!("prepared statement '{}' does not exist", portal.stmt_name),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    };

    if slot.state == ConnState::TxFailed {
        if is_rollback_or_end(&stmt.sql) {
            if slot.tx_id.0 != 0 {
                engine.abort_tx(slot.tx_id);
                slot.tx_id = TxId(0);
            }
            slot.state = ConnState::Idle;
            encode_command_complete("ROLLBACK", &mut slot.write_buf);
            return;
        }
        encode_error_response(
            "ERROR",
            SqlState::InFailedSqlTransaction,
            "current transaction is aborted, commands ignored until end of transaction block",
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    }

    let mut decoded_params: Vec<Value> = Vec::with_capacity(portal.params.len());
    for (i, raw) in portal.params.iter().enumerate() {
        let oid = stmt.param_oids.get(i).copied().unwrap_or(25);
        let col_type = col_type_from_pg_oid(oid);
        let fmt = resolve_format(&portal.param_formats, i);
        match decode_param_value(raw.as_deref(), col_type, fmt) {
            Ok(v) => decoded_params.push(v),
            Err(e) => {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidTextRepresentation,
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            }
        }
    }

    if let Err(adm_err) = admission.admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM) {
        adm_err.write_error_response(&mut slot.write_buf);
        aux.extended_skip_until_sync = true;
        return;
    }
    slot.inflight_query = true;
    slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;

    let mut conn_tx = if slot.tx_id.0 != 0 {
        Some(slot.tx_id)
    } else {
        None
    };
    let res = engine.execute_sql_statement(&mut conn_tx, &stmt.sql, &decoded_params);

    admission.release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
    slot.inflight_query = false;
    slot.reserved_mem_bytes = 0;

    match res {
        Ok(exec) => {
            slot.tx_id = conn_tx.unwrap_or(TxId(0));
            slot.state = if conn_tx.is_some() {
                ConnState::InTx
            } else {
                ConnState::Idle
            };
            let limit = if max_rows == 0 {
                exec.rows.len()
            } else {
                (max_rows as usize).min(exec.rows.len())
            };
            for row in &exec.rows[..limit] {
                encode_data_row(row, &portal.result_formats, &mut slot.write_buf);
            }
            if max_rows > 0 && exec.rows.len() > limit {
                encode_portal_suspended(&mut slot.write_buf);
            } else {
                if let Some(p) = slot.portals.get_mut(portal_name) {
                    p.completed = true;
                }
                encode_command_complete(&exec.command_tag, &mut slot.write_buf);
            }
        }
        Err(e) => {
            update_tx_state_on_error(slot, conn_tx, engine);
            encode_error_response(
                "ERROR",
                SqlState::from_zenon_error(&e),
                &e.to_string(),
                None,
                &mut slot.write_buf,
            );
            aux.extended_skip_until_sync = true;
        }
    }
}

fn update_tx_state_on_error(
    slot: &mut ConnSlot,
    conn_tx: Option<TxId>,
    engine: &ZenonEngine<LinuxKernelEnv>,
) {
    match conn_tx {
        Some(tx_id) if engine.is_tx_pending(tx_id) => {
            slot.tx_id = tx_id;
            slot.state = ConnState::TxFailed;
        }
        _ => {
            slot.tx_id = TxId(0);
            slot.state = ConnState::Idle;
        }
    }
}

fn split_sql_statements(sql: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = sql.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b';' {
            let part = sql[start..i].trim();
            if !part.is_empty() {
                out.push(part);
            }
            start = i + 1;
        }
        i += 1;
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn is_rollback_or_end(sql: &str) -> bool {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(';');
    first.eq_ignore_ascii_case("rollback")
        || first.eq_ignore_ascii_case("commit")
        || first.eq_ignore_ascii_case("end")
}

fn run_shadow_worker(
    core: CoreId,
    shutdown: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<EngineCmd>,
    seal_threshold: usize,
    interval: Duration,
) {
    let _ = configure_shadow_thread(core);
    let step = Duration::from_millis(25);
    let mut last_run = Instant::now();

    while !shutdown.load(Ordering::Acquire) {
        thread::sleep(step);
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if last_run.elapsed() >= interval {
            last_run = Instant::now();
            if cmd_tx
                .send(EngineCmd::ShadowTick { seal_threshold })
                .is_err()
            {
                break;
            }
        }
    }
}

fn run_admin_http(
    listener: TcpListener,
    pg_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<EngineCmd>,
) {
    let fd = listener.as_raw_fd();
    while !shutdown.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to a single valid pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
        if rc <= 0 {
            continue;
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        let mut req_buf = [0u8; 2048];
        let Ok(n) = stream.read(&mut req_buf) else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        let mut line = req_str.lines().next().unwrap_or("").split_whitespace();
        let method = line.next().unwrap_or("");
        let path = line.next().unwrap_or("");

        let (status, body) = match (method, path) {
            ("GET", "/health") => (
                "200 OK",
                format!("{{\"status\":\"ok\",\"listen\":\"{pg_addr}\"}}"),
            ),
            ("GET", "/metrics") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx.send(EngineCmd::GetStats(tx)).is_ok()
                    && let Ok(stats) = rx.recv_timeout(Duration::from_secs(2))
                {
                    let json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".into());
                    ("200 OK", json)
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"error\":\"unavailable\"}".into(),
                    )
                }
            }
            ("POST", "/seal") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx.send(EngineCmd::SealAll(tx)).is_ok()
                    && let Ok(Ok(sealed)) = rx.recv_timeout(Duration::from_secs(5))
                {
                    ("200 OK", format!("{{\"sealed_tablets\":{sealed}}}"))
                } else {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"seal failed\"}".into(),
                    )
                }
            }
            ("POST", "/snapshot") => {
                let (tx, rx) = mpsc::sync_channel(1);
                let name = format!("http_snap_{}", std::process::id());
                if cmd_tx
                    .send(EngineCmd::CaptureSnapshot { name, reply: tx })
                    .is_ok()
                    && let Ok(Ok(manifest)) = rx.recv_timeout(Duration::from_secs(5))
                {
                    (
                        "200 OK",
                        format!(
                            "{{\"snapshot_id\":{},\"read_ts\":{},\"tables\":{}}}",
                            manifest.snapshot_id,
                            manifest.read_ts.0,
                            manifest.tables.len()
                        ),
                    )
                } else {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"snapshot failed\"}".into(),
                    )
                }
            }
            _ => ("404 Not Found", "{\"error\":\"not found\"}".into()),
        };

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}
