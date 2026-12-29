use std::mem::size_of;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{Ordering, compiler_fence};

use rustls::{ConnectionTrafficSecrets, ExtractedSecrets, ProtocolVersion, SupportedCipherSuite};
use zenon_core::{Result, ZenonError, bootstrap_probe};

pub const SOL_TLS: libc::c_int = 282;
pub const TCP_ULP: libc::c_int = 31;
pub const TLS_TX: libc::c_int = 1;
pub const TLS_RX: libc::c_int = 2;

pub const TLS_1_3_VERSION: u16 = 0x0304;
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TlsCryptoInfo {
    pub version: u16,
    pub cipher_type: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Tls12CryptoInfoAesGcm128 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Tls12CryptoInfoAesGcm256 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Tls12CryptoInfoChacha20Poly1305 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub rec_seq: [u8; 8],
}

const _: () = assert!(size_of::<TlsCryptoInfo>() == 4);
const _: () = assert!(size_of::<Tls12CryptoInfoAesGcm128>() == 40);
const _: () = assert!(size_of::<Tls12CryptoInfoAesGcm256>() == 56);
const _: () = assert!(size_of::<Tls12CryptoInfoChacha20Poly1305>() == 56);

pub enum KtlsUpgrade<C> {
    Offloaded(TcpStream),
    Fallback(TcpStream, C),
}

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` points to an initialized, aligned mutable byte within `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_struct<T: Copy>(val: &mut T) {
    // SAFETY: `val` is a plain `#[repr(C)] Copy` crypto struct with no drop glue or padding invariants violated by zeroing.
    let bytes =
        unsafe { std::slice::from_raw_parts_mut((val as *mut T).cast::<u8>(), size_of::<T>()) };
    zeroize_bytes(bytes);
}

fn attach_tcp_ulp(fd: RawFd) -> std::io::Result<()> {
    const ULP_TLS: &[u8; 4] = b"tls\0";
    // SAFETY: `fd` is a valid TCP socket descriptor and `ULP_TLS` is a NUL-terminated 4-byte buffer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_ULP,
            ULP_TLS.as_ptr().cast(),
            ULP_TLS.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(());
    }
    Err(err)
}

fn setsockopt_crypto<T: Copy>(fd: RawFd, direction: libc::c_int, info: &mut T) -> Result<()> {
    // SAFETY: `info` is a `#[repr(C)]` struct matching Linux `<linux/tls.h>` ABI of exact size `size_of::<T>()`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            SOL_TLS,
            direction,
            (info as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    let err = if rc == 0 {
        None
    } else {
        Some(std::io::Error::last_os_error())
    };
    zeroize_struct(info);
    match err {
        None => Ok(()),
        Some(e) => Err(ZenonError::Io(e)),
    }
}

fn install_direction(
    fd: RawFd,
    direction: libc::c_int,
    seq: u64,
    secrets: &ConnectionTrafficSecrets,
) -> Result<()> {
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let kb = key.as_ref();
            let ivb = iv.as_ref();
            if kb.len() != 16 || ivb.len() != 12 {
                return Err(ZenonError::InvalidArg("invalid AES-128-GCM key/IV".into()));
            }
            let mut info = Tls12CryptoInfoAesGcm128 {
                info: TlsCryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: [0u8; 8],
                key: [0u8; 16],
                salt: [0u8; 4],
                rec_seq: seq.to_be_bytes(),
            };
            info.salt.copy_from_slice(&ivb[..4]);
            info.iv.copy_from_slice(&ivb[4..12]);
            info.key.copy_from_slice(kb);
            setsockopt_crypto(fd, direction, &mut info)
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let kb = key.as_ref();
            let ivb = iv.as_ref();
            if kb.len() != 32 || ivb.len() != 12 {
                return Err(ZenonError::InvalidArg("invalid AES-256-GCM key/IV".into()));
            }
            let mut info = Tls12CryptoInfoAesGcm256 {
                info: TlsCryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: [0u8; 8],
                key: [0u8; 32],
                salt: [0u8; 4],
                rec_seq: seq.to_be_bytes(),
            };
            info.salt.copy_from_slice(&ivb[..4]);
            info.iv.copy_from_slice(&ivb[4..12]);
            info.key.copy_from_slice(kb);
            setsockopt_crypto(fd, direction, &mut info)
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let kb = key.as_ref();
            let ivb = iv.as_ref();
            if kb.len() != 32 || ivb.len() != 12 {
                return Err(ZenonError::InvalidArg(
                    "invalid ChaCha20-Poly1305 key/IV".into(),
                ));
            }
            let mut info = Tls12CryptoInfoChacha20Poly1305 {
                info: TlsCryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: [0u8; 12],
                key: [0u8; 32],
                rec_seq: seq.to_be_bytes(),
            };
            info.iv.copy_from_slice(ivb);
            info.key.copy_from_slice(kb);
            setsockopt_crypto(fd, direction, &mut info)
        }
        _ => Err(ZenonError::KernelUnsupported(
            "unsupported TLS 1.3 cipher suite for Linux kTLS".into(),
        )),
    }
}

fn install_keys(fd: RawFd, secrets: ExtractedSecrets) -> Result<()> {
    install_direction(fd, TLS_TX, secrets.tx.0, &secrets.tx.1)?;
    install_direction(fd, TLS_RX, secrets.rx.0, &secrets.rx.1)?;
    Ok(())
}

pub fn install_ktls_from_secrets(fd: RawFd, secrets: ExtractedSecrets) -> Result<()> {
    attach_tcp_ulp(fd)?;
    install_keys(fd, secrets)
}

fn is_ktls_cipher_supported(suite: Option<SupportedCipherSuite>) -> bool {
    let Some(SupportedCipherSuite::Tls13(s)) = suite else {
        return false;
    };
    matches!(
        s.common.suite,
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    )
}

fn kernel_ktls_ready() -> bool {
    bootstrap_probe()
        .map(|p| p.kernel.ktls_available)
        .unwrap_or(false)
}

pub fn try_upgrade_server_to_ktls(
    stream: TcpStream,
    mut conn: rustls::ServerConnection,
) -> Result<KtlsUpgrade<rustls::ServerConnection>> {
    if !kernel_ktls_ready()
        || conn.is_handshaking()
        || conn.wants_write()
        || conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !is_ktls_cipher_supported(conn.negotiated_cipher_suite())
    {
        return Ok(KtlsUpgrade::Fallback(stream, conn));
    }
    match conn.process_new_packets() {
        Ok(io) if io.plaintext_bytes_to_read() == 0 => {}
        _ => return Ok(KtlsUpgrade::Fallback(stream, conn)),
    }
    let fd = stream.as_raw_fd();
    // QUIRK: attach TCP_ULP before dangerous_extract_secrets() consumes `conn` so fallback preserves the session cleanly.
    if attach_tcp_ulp(fd).is_err() {
        return Ok(KtlsUpgrade::Fallback(stream, conn));
    }
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(|e| ZenonError::AuthFailed(format!("kTLS secret extraction failed: {e}")))?;
    install_keys(fd, secrets)?;
    Ok(KtlsUpgrade::Offloaded(stream))
}

pub fn try_upgrade_client_to_ktls(
    stream: TcpStream,
    mut conn: rustls::ClientConnection,
) -> Result<KtlsUpgrade<rustls::ClientConnection>> {
    if !kernel_ktls_ready()
        || conn.is_handshaking()
        || conn.wants_write()
        || conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !is_ktls_cipher_supported(conn.negotiated_cipher_suite())
    {
        return Ok(KtlsUpgrade::Fallback(stream, conn));
    }
    match conn.process_new_packets() {
        Ok(io) if io.plaintext_bytes_to_read() == 0 => {}
        _ => return Ok(KtlsUpgrade::Fallback(stream, conn)),
    }
    let fd = stream.as_raw_fd();
    // QUIRK: attach TCP_ULP before dangerous_extract_secrets() consumes `conn` so fallback preserves the session cleanly.
    if attach_tcp_ulp(fd).is_err() {
        return Ok(KtlsUpgrade::Fallback(stream, conn));
    }
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(|e| ZenonError::AuthFailed(format!("kTLS secret extraction failed: {e}")))?;
    install_keys(fd, secrets)?;
    Ok(KtlsUpgrade::Offloaded(stream))
}
