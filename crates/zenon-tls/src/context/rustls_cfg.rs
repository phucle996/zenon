use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore,
    ServerConfig, SignatureScheme, SupportedProtocolVersion,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use zenon_core::{Result, ZenonError};

use crate::cert::{CertSerial, parse_peer_cert_der};

pub const ALPN_ZENON_NATIVE: &[u8] = b"zenon-native/1";
pub const ALPN_ZENON_PEER: &[u8] = b"zenon-peer/1";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlpnProtocol {
    Native = 1,
    Peer = 2,
}

const _: () = assert!(std::mem::size_of::<AlpnProtocol>() == 1);

impl AlpnProtocol {
    #[inline(always)]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Native => ALPN_ZENON_NATIVE,
            Self::Peer => ALPN_ZENON_PEER,
        }
    }

    #[inline(always)]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw == ALPN_ZENON_NATIVE {
            Some(Self::Native)
        } else if raw == ALPN_ZENON_PEER {
            Some(Self::Peer)
        } else {
            None
        }
    }
}

pub const SUPPORTED_TLS_VERSIONS: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS13_ONLY_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_ONLY_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVersionPolicy {
    #[default]
    Tls12And13,
    Tls13Only,
    Tls12Only,
}

impl TlsVersionPolicy {
    #[inline(always)]
    pub const fn as_rustls_versions(self) -> &'static [&'static SupportedProtocolVersion] {
        match self {
            Self::Tls12And13 => SUPPORTED_TLS_VERSIONS,
            Self::Tls13Only => TLS13_ONLY_VERSIONS,
            Self::Tls12Only => TLS12_ONLY_VERSIONS,
        }
    }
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
pub struct TlsBundle {
    pub epoch: u64,
    pub server_config: Arc<ServerConfig>,
    pub client_config: Option<Arc<ClientConfig>>,
    pub client_auth_mode: ClientAuthMode,
}

#[derive(Debug)]
struct ZenonClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revoked: Arc<ArcSwap<Box<[CertSerial]>>>,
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
    alpn: AlpnProtocol,
) -> Result<Arc<ClientConfig>> {
    build_client_config_with_policy(ca_pem, client_identity, alpn, TlsVersionPolicy::Tls12And13)
}

pub fn build_client_config_with_policy(
    ca_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
    alpn: AlpnProtocol,
    policy: TlsVersionPolicy,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = parse_root_store(ca_pem)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(policy.as_rustls_versions())
        .map_err(|e| ZenonError::InvalidArg(format!("TLS client builder error: {e}")))?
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
    cfg.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    cfg.enable_secret_extraction = true;
    Ok(Arc::new(cfg))
}

pub(crate) fn compile_bundle(
    pem: &TlsPemBundle,
    client_auth_mode: ClientAuthMode,
    alpn: AlpnProtocol,
    policy: TlsVersionPolicy,
    revoked: &Arc<ArcSwap<Box<[CertSerial]>>>,
    epoch: u64,
) -> Result<TlsBundle> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_chain = parse_cert_chain(&pem.cert_pem)?;
    let server_key = parse_private_key(&pem.key_pem)?;

    let server_builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(policy.as_rustls_versions())
        .map_err(|e| ZenonError::InvalidArg(format!("TLS server builder error: {e}")))?;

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
    server_cfg.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    server_cfg.send_tls13_tickets = 0;
    server_cfg.enable_secret_extraction = true;

    let client_config = match pem.peer_ca_pem.as_deref() {
        Some(ca_pem) => Some(build_client_config_with_policy(
            ca_pem,
            Some((&pem.cert_pem, &pem.key_pem)),
            alpn,
            policy,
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

pub(crate) fn read_pem_files(paths: &TlsFilePaths) -> Result<TlsPemBundle> {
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
