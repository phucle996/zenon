use std::io::BufReader;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use zenon_core::{Result, ZenonError};

use crate::ktls::{KtlsUpgrade, try_upgrade_client_to_ktls, try_upgrade_server_to_ktls};
use crate::stream::{AcceptedTlsStream, TlsSessionMeta, TlsStream};
use crate::x509::{CertSerial, parse_peer_cert_der};

pub const ALPN_POSTGRESQL: &[u8] = b"postgresql";
pub const ALPN_ZENON_L4: &[u8] = b"zenon-l4/1";
pub const ALPN_ZENON_NATIVE: &[u8] = b"zenon-native/1";
pub const ALPN_ZENON_PEER: &[u8] = b"zenon-peer/1";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthMode {
    None,
    MtlsWithScram,
    MtlsCertIdentity,
}

#[derive(Debug, Clone)]
pub struct TlsFilePaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub client_ca_path: Option<PathBuf>,
    pub peer_ca_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct TlsPemBundle {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub client_ca_pem: Option<Vec<u8>>,
    pub peer_ca_pem: Option<Vec<u8>>,
}

#[derive(Debug)]
struct ZenonClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revoked: Arc<ArcSwap<Vec<CertSerial>>>,
}

impl ClientCertVerifier for ZenonClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let parsed = parse_peer_cert_der(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if self.revoked.load().binary_search(&parsed.serial).is_ok() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
pub struct TlsBundle {
    pub epoch: u64,
    pub server_config: Arc<ServerConfig>,
    pub client_config: Option<Arc<ClientConfig>>,
    pub client_auth_mode: ClientAuthMode,
}

#[inline(always)]
pub fn check_tls_epoch_fast(cached_epoch: u64, current_epoch: u64) -> bool {
    cached_epoch == current_epoch
}

#[inline(never)]
pub fn check_tls_epoch_asm(meta: &TlsSessionMeta, current_epoch: u64) -> bool {
    !meta.has_peer_cert || check_tls_epoch_fast(meta.cached_tls_epoch, current_epoch)
}

fn parse_cert_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ZenonError::InvalidArg(format!("invalid PEM certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(ZenonError::InvalidArg(
            "PEM bundle contains no certificates".into(),
        ));
    }
    Ok(certs)
}

fn parse_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(pem);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| ZenonError::InvalidArg(format!("invalid PEM private key: {e}")))?
        .ok_or_else(|| ZenonError::InvalidArg("PEM bundle contains no private key".into()))
}

fn parse_root_store(pem: &[u8]) -> Result<RootCertStore> {
    let certs = parse_cert_chain(pem)?;
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(ZenonError::InvalidArg(
            "CA PEM contains no valid root certificates".into(),
        ));
    }
    Ok(store)
}

pub fn build_client_config(
    ca_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = parse_root_store(ca_pem)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ZenonError::InvalidArg(format!("TLS 1.3 client builder error: {e}")))?
        .with_root_certificates(roots);
    let mut cfg = match client_identity {
        Some((cert_pem, key_pem)) => {
            let chain = parse_cert_chain(cert_pem)?;
            let key = parse_private_key(key_pem)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| ZenonError::InvalidArg(format!("invalid client auth cert: {e}")))?
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn;
    cfg.enable_secret_extraction = true;
    Ok(Arc::new(cfg))
}

fn compile_bundle(
    pem: &TlsPemBundle,
    client_auth_mode: ClientAuthMode,
    alpn: &[Vec<u8>],
    revoked: &Arc<ArcSwap<Vec<CertSerial>>>,
    epoch: u64,
) -> Result<TlsBundle> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_chain = parse_cert_chain(&pem.cert_pem)?;
    let server_key = parse_private_key(&pem.key_pem)?;

    let server_builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ZenonError::InvalidArg(format!("TLS 1.3 server builder error: {e}")))?;

    let mut server_cfg = match client_auth_mode {
        ClientAuthMode::None => server_builder
            .with_no_client_auth()
            .with_single_cert(server_chain, server_key)
            .map_err(|e| ZenonError::InvalidArg(format!("invalid server cert/key: {e}")))?,
        ClientAuthMode::MtlsWithScram | ClientAuthMode::MtlsCertIdentity => {
            let ca_pem = pem
                .client_ca_pem
                .as_deref()
                .ok_or_else(|| ZenonError::InvalidArg("mTLS mode requires client_ca_pem".into()))?;
            let roots = Arc::new(parse_root_store(ca_pem)?);
            let webpki = WebPkiClientVerifier::builder_with_provider(roots, Arc::clone(&provider))
                .build()
                .map_err(|e| ZenonError::InvalidArg(format!("client verifier build error: {e}")))?;
            let verifier = Arc::new(ZenonClientCertVerifier {
                inner: webpki,
                revoked: Arc::clone(revoked),
            });
            server_builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(server_chain, server_key)
                .map_err(|e| ZenonError::InvalidArg(format!("invalid server cert/key: {e}")))?
        }
    };
    server_cfg.alpn_protocols = alpn.to_vec();
    server_cfg.send_tls13_tickets = 0;
    server_cfg.enable_secret_extraction = true;

    let client_config = match pem.peer_ca_pem.as_deref() {
        Some(ca_pem) => Some(build_client_config(
            ca_pem,
            Some((&pem.cert_pem, &pem.key_pem)),
            alpn.to_vec(),
        )?),
        None => None,
    };

    Ok(TlsBundle {
        epoch,
        server_config: Arc::new(server_cfg),
        client_config,
        client_auth_mode,
    })
}

fn read_pem_files(paths: &TlsFilePaths) -> Result<TlsPemBundle> {
    let cert_pem = std::fs::read(&paths.cert_path)?;
    let key_pem = std::fs::read(&paths.key_path)?;
    let client_ca_pem = match &paths.client_ca_path {
        Some(p) => Some(std::fs::read(p)?),
        None => None,
    };
    let peer_ca_pem = match &paths.peer_ca_path {
        Some(p) => Some(std::fs::read(p)?),
        None => None,
    };
    Ok(TlsPemBundle {
        cert_pem,
        key_pem,
        client_ca_pem,
        peer_ca_pem,
    })
}

pub struct TlsEngine {
    bundle: ArcSwap<TlsBundle>,
    revoked: Arc<ArcSwap<Vec<CertSerial>>>,
    epoch: AtomicU64,
    paths: Option<TlsFilePaths>,
    alpn: Vec<Vec<u8>>,
    client_auth_mode: ClientAuthMode,
    enable_ktls: bool,
    reload_lock: Mutex<()>,
}

impl TlsEngine {
    pub fn from_pem(
        pem: &TlsPemBundle,
        client_auth_mode: ClientAuthMode,
        alpn: Vec<Vec<u8>>,
        enable_ktls: bool,
    ) -> Result<Self> {
        let revoked = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let initial_epoch = 1;
        let compiled = compile_bundle(pem, client_auth_mode, &alpn, &revoked, initial_epoch)?;
        Ok(Self {
            bundle: ArcSwap::from_pointee(compiled),
            revoked,
            epoch: AtomicU64::new(initial_epoch),
            paths: None,
            alpn,
            client_auth_mode,
            enable_ktls,
            reload_lock: Mutex::new(()),
        })
    }

    pub fn from_files(
        paths: TlsFilePaths,
        client_auth_mode: ClientAuthMode,
        alpn: Vec<Vec<u8>>,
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
            &self.alpn,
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
        let mut next = (**cur).clone();
        if let Err(pos) = next.binary_search(&serial) {
            next.insert(pos, serial);
        }
        self.revoked.store(Arc::new(next));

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

        let alpn = conn.alpn_protocol().map(|p| p.to_vec());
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

        let alpn = conn.alpn_protocol().map(|p| p.to_vec());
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
