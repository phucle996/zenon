mod cert;
mod context;
mod handshake_limiter;
mod transport;
#[cfg(test)]
mod tests;

pub use cert::{CertSerial, MAX_CERT_IDENTITY_LEN, ParsedPeerCert, parse_peer_cert_der, pki_gen};
pub use context::{
    ALPN_ZENON_NATIVE, ALPN_ZENON_PEER, AlpnProtocol, ClientAuthMode, SUPPORTED_TLS_VERSIONS,
    TlsBundle, TlsEngine, TlsFilePaths, TlsPemBundle, TlsVersionPolicy, build_client_config,
    build_client_config_with_policy, check_tls_epoch_asm, check_tls_epoch_fast,
    install_sighup_flag,
};
pub use handshake_limiter::TlsHandshakeLimiter;
pub use transport::ktls::{
    KtlsUpgrade, SOL_TLS, TCP_ULP, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256,
    TLS_CIPHER_CHACHA20_POLY1305, TLS_RX, TLS_TX, Tls12CryptoInfoAesGcm128,
    Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChacha20Poly1305, TlsCryptoInfo,
    install_ktls_from_secrets, try_upgrade_client_to_ktls, try_upgrade_server_to_ktls,
    zeroize_bytes,
};
pub use transport::{AcceptedTlsStream, TlsSessionMeta, TlsStream};
