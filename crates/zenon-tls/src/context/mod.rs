pub(crate) mod rustls_cfg;

use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use rustls_pki_types::ServerName;
use zenon_core::{Result, ZenonError};

use crate::cert::{CertSerial, parse_peer_cert_der};
use crate::transport::ktls::{
    KtlsUpgrade, try_upgrade_client_to_ktls, try_upgrade_server_to_ktls,
};
use crate::transport::{AcceptedTlsStream, TlsSessionMeta, TlsStream};

pub use rustls_cfg::{
    ALPN_ZENON_NATIVE, ALPN_ZENON_PEER, AlpnProtocol, ClientAuthMode, SUPPORTED_TLS_VERSIONS,
    TlsBundle, TlsFilePaths, TlsPemBundle, TlsVersionPolicy, build_client_config,
    build_client_config_with_policy,
};
use rustls_cfg::{compile_bundle, read_pem_files};

static SIGHUP_PENDING: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sighup(_sig: libc::c_int) {
    SIGHUP_PENDING.store(true, Ordering::Release);
}

pub fn install_sighup_flag() -> Result<&'static AtomicBool> {
    // SAFETY: `handle_sighup` performs only an async-signal-safe atomic store; `sigaction` is zero-initialized before populating fields.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_sighup as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut()) != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(&SIGHUP_PENDING)
}

#[inline(always)]
pub fn check_tls_epoch_fast(cached_epoch: u64, current_epoch: u64) -> bool {
    cached_epoch == current_epoch
}

#[inline(never)]
pub fn check_tls_epoch_asm(meta: &TlsSessionMeta, current_epoch: u64) -> bool {
    !meta.has_peer_cert || check_tls_epoch_fast(meta.cached_tls_epoch, current_epoch)
}

pub struct TlsEngine {
    bundle: ArcSwap<TlsBundle>,
    revoked: Arc<ArcSwap<Box<[CertSerial]>>>,
    epoch: AtomicU64,
    paths: Option<TlsFilePaths>,
    alpn: AlpnProtocol,
    client_auth_mode: ClientAuthMode,
    version_policy: TlsVersionPolicy,
    enable_ktls: bool,
    reload_lock: Mutex<()>,
}

impl TlsEngine {
    pub fn from_pem(
        pem: &TlsPemBundle,
        client_auth_mode: ClientAuthMode,
        alpn: AlpnProtocol,
        enable_ktls: bool,
    ) -> Result<Self> {
        Self::from_pem_with_policy(
            pem,
            client_auth_mode,
            alpn,
            TlsVersionPolicy::Tls12And13,
            enable_ktls,
        )
    }

    pub fn from_pem_with_policy(
        pem: &TlsPemBundle,
        client_auth_mode: ClientAuthMode,
        alpn: AlpnProtocol,
        version_policy: TlsVersionPolicy,
        enable_ktls: bool,
    ) -> Result<Self> {
        let empty: Box<[CertSerial]> = Box::new([]);
        let revoked = Arc::new(ArcSwap::from_pointee(empty));
        let initial_epoch = 1;
        let compiled = compile_bundle(
            pem,
            client_auth_mode,
            alpn,
            version_policy,
            &revoked,
            initial_epoch,
        )?;
        Ok(Self {
            bundle: ArcSwap::from_pointee(compiled),
            revoked,
            epoch: AtomicU64::new(initial_epoch),
            paths: None,
            alpn,
            client_auth_mode,
            version_policy,
            enable_ktls,
            reload_lock: Mutex::new(()),
        })
    }

    pub fn from_files(
        paths: TlsFilePaths,
        client_auth_mode: ClientAuthMode,
        alpn: AlpnProtocol,
        enable_ktls: bool,
    ) -> Result<Self> {
        let pem = read_pem_files(&paths)?;
        let mut engine = Self::from_pem(&pem, client_auth_mode, alpn, enable_ktls)?;
        engine.paths = Some(paths);
        Ok(engine)
    }

    pub fn reload_from_files(&self) -> Result<u64> {
        let paths = self.paths.as_ref().ok_or_else(|| {
            ZenonError::InvalidArg("TLS engine was not initialized from files".into())
        })?;
        let pem = read_pem_files(paths)?;
        self.reload_from_pem(&pem)
    }

    pub fn reload_from_pem(&self, pem: &TlsPemBundle) -> Result<u64> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let next_epoch = self.epoch.load(Ordering::Acquire) + 1;
        let compiled = compile_bundle(
            pem,
            self.client_auth_mode,
            self.alpn,
            self.version_policy,
            &self.revoked,
            next_epoch,
        )?;
        self.bundle.store(Arc::new(compiled));
        self.epoch.store(next_epoch, Ordering::Release);
        Ok(next_epoch)
    }

    pub fn revoke_serial(&self, serial: CertSerial) -> u64 {
        let _guard = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.revoked.load();
        let mut next = cur.to_vec();
        if let Err(pos) = next.binary_search(&serial) {
            next.insert(pos, serial);
        }
        self.revoked.store(Arc::new(next.into_boxed_slice()));

        let next_epoch = self.epoch.load(Ordering::Acquire) + 1;
        let cur_bundle = self.bundle.load();
        let updated_bundle = TlsBundle {
            epoch: next_epoch,
            server_config: Arc::clone(&cur_bundle.server_config),
            client_config: cur_bundle.client_config.clone(),
            client_auth_mode: cur_bundle.client_auth_mode,
        };
        self.bundle.store(Arc::new(updated_bundle));
        // QUIRK: publish `revoked` and `bundle` before Release-storing `epoch` so any hot-path Acquire load of `epoch` observes the revocation.
        self.epoch.store(next_epoch, Ordering::Release);
        next_epoch
    }

    #[inline]
    pub fn is_serial_revoked(&self, serial: &CertSerial) -> bool {
        self.revoked.load().binary_search(serial).is_ok()
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bundle(&self) -> Arc<TlsBundle> {
        self.bundle.load_full()
    }

    #[inline]
    pub fn client_auth_mode(&self) -> ClientAuthMode {
        self.client_auth_mode
    }

    #[inline]
    pub fn ktls_enabled(&self) -> bool {
        self.enable_ktls
    }

    #[inline]
    pub fn check_tls_session(&self, meta: &mut TlsSessionMeta) -> Result<()> {
        if !meta.has_peer_cert {
            return Ok(());
        }
        let current_epoch = self.epoch();
        if check_tls_epoch_fast(meta.cached_tls_epoch, current_epoch) {
            return Ok(());
        }
        self.check_tls_session_slow(meta, current_epoch)
    }

    #[cold]
    #[inline(never)]
    fn check_tls_session_slow(&self, meta: &mut TlsSessionMeta, current_epoch: u64) -> Result<()> {
        if self.is_serial_revoked(&meta.peer_serial) {
            return Err(ZenonError::AuthFailed("certificate revoked".into()));
        }
        meta.cached_tls_epoch = current_epoch;
        Ok(())
    }

    pub fn new_nonblocking_server_conn(&self) -> Result<(ServerConnection, u64)> {
        let bundle = self.bundle();
        let conn = ServerConnection::new(Arc::clone(&bundle.server_config)).map_err(|e| {
            ZenonError::AuthFailed(format!("failed to create TLS server conn: {e}"))
        })?;
        Ok((conn, bundle.epoch))
    }

    pub fn accept_blocking(&self, mut stream: TcpStream) -> Result<AcceptedTlsStream> {
        let bundle = self.bundle();
        let mut conn = ServerConnection::new(Arc::clone(&bundle.server_config)).map_err(|e| {
            ZenonError::AuthFailed(format!("failed to create TLS server conn: {e}"))
        })?;

        while conn.is_handshaking() {
            conn.complete_io(&mut stream)
                .map_err(|e| ZenonError::AuthFailed(format!("TLS server handshake failed: {e}")))?;
        }
        while conn.wants_write() {
            conn.write_tls(&mut stream)
                .map_err(|e| ZenonError::AuthFailed(format!("TLS server flush failed: {e}")))?;
        }

        let alpn = conn.alpn_protocol().and_then(AlpnProtocol::from_bytes);
        let peer_cert = match conn.peer_certificates().and_then(|c| c.first()) {
            Some(leaf) => Some(parse_peer_cert_der(leaf.as_ref())?),
            None => None,
        };
        if let Some(ref pc) = peer_cert
            && self.is_serial_revoked(&pc.serial)
        {
            return Err(ZenonError::AuthFailed("certificate revoked".into()));
        }

        let (tls_stream, ktls_active) = if self.enable_ktls {
            match try_upgrade_server_to_ktls(stream, conn)? {
                KtlsUpgrade::Offloaded(tcp) => (TlsStream::Ktls(tcp), true),
                KtlsUpgrade::Fallback(tcp, c) => (
                    TlsStream::UserspaceServer(Box::new(StreamOwned::new(c, tcp))),
                    false,
                ),
            }
        } else {
            (
                TlsStream::UserspaceServer(Box::new(StreamOwned::new(conn, stream))),
                false,
            )
        };

        Ok(AcceptedTlsStream {
            stream: tls_stream,
            peer_cert,
            tls_epoch: bundle.epoch,
            alpn,
            ktls_active,
        })
    }

    pub fn connect_blocking(
        &self,
        mut stream: TcpStream,
        server_name: &str,
    ) -> Result<AcceptedTlsStream> {
        let bundle = self.bundle();
        let client_cfg = bundle.client_config.as_ref().ok_or_else(|| {
            ZenonError::InvalidArg("TLS client config not configured (missing peer_ca)".into())
        })?;
        let sni = ServerName::try_from(server_name.to_owned())
            .map_err(|e| ZenonError::InvalidArg(format!("invalid TLS server name: {e}")))?;
        let mut conn = ClientConnection::new(Arc::clone(client_cfg), sni).map_err(|e| {
            ZenonError::AuthFailed(format!("failed to create TLS client conn: {e}"))
        })?;

        while conn.is_handshaking() {
            conn.complete_io(&mut stream)
                .map_err(|e| ZenonError::AuthFailed(format!("TLS client handshake failed: {e}")))?;
        }
        while conn.wants_write() {
            conn.write_tls(&mut stream)
                .map_err(|e| ZenonError::AuthFailed(format!("TLS client flush failed: {e}")))?;
        }

        let alpn = conn.alpn_protocol().and_then(AlpnProtocol::from_bytes);
        let peer_cert = match conn.peer_certificates().and_then(|c| c.first()) {
            Some(leaf) => Some(parse_peer_cert_der(leaf.as_ref())?),
            None => None,
        };
        if let Some(ref pc) = peer_cert
            && self.is_serial_revoked(&pc.serial)
        {
            return Err(ZenonError::AuthFailed("peer certificate revoked".into()));
        }

        let (tls_stream, ktls_active) = if self.enable_ktls {
            match try_upgrade_client_to_ktls(stream, conn)? {
                KtlsUpgrade::Offloaded(tcp) => (TlsStream::Ktls(tcp), true),
                KtlsUpgrade::Fallback(tcp, c) => (
                    TlsStream::UserspaceClient(Box::new(StreamOwned::new(c, tcp))),
                    false,
                ),
            }
        } else {
            (
                TlsStream::UserspaceClient(Box::new(StreamOwned::new(conn, stream))),
                false,
            )
        };

        Ok(AcceptedTlsStream {
            stream: tls_stream,
            peer_cert,
            tls_epoch: bundle.epoch,
            alpn,
            ktls_active,
        })
    }
}
