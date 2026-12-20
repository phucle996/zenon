use std::io::BufReader;
use std::sync::Arc;

use rustls::{ServerConfig, ServerConnection};
use rustls_pki_types::CertificateDer;
use zenon_core::{Result, ZenonError};

pub const PROTOCOL_V3_0: u32 = 196_608;
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;
pub const GSSENC_REQUEST_CODE: u32 = 80_877_104;
pub const MAX_STARTUP_PACKET_LEN: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupParams {
    pub user: String,
    pub database: String,
    pub application_name: String,
    pub extra: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CancelKey {
    pub process_id: i32,
    pub secret_key: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupPacket {
    SslRequest,
    GssEncRequest,
    CancelRequest(CancelKey),
    Startup(StartupParams),
}

#[inline(always)]
pub const fn ssl_response_byte(tls_enabled: bool) -> u8 {
    if tls_enabled { b'S' } else { b'N' }
}

#[inline(always)]
pub fn write_ssl_response(tls_enabled: bool, out: &mut Vec<u8>) {
    out.push(ssl_response_byte(tls_enabled));
}

pub fn decode_startup(buf: &[u8]) -> Result<Option<(StartupPacket, usize)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let raw_len = i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if raw_len < 8 || (raw_len as usize) > MAX_STARTUP_PACKET_LEN {
        return Err(ZenonError::WireProtocol(format!(
            "invalid startup packet length: {raw_len}"
        )));
    }
    let frame_len = raw_len as usize;
    if buf.len() < frame_len {
        return Ok(None);
    }

    let code = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    match code {
        SSL_REQUEST_CODE => {
            if frame_len != 8 {
                return Err(ZenonError::WireProtocol("malformed SSLRequest".into()));
            }
            Ok(Some((StartupPacket::SslRequest, 8)))
        }
        GSSENC_REQUEST_CODE => {
            if frame_len != 8 {
                return Err(ZenonError::WireProtocol("malformed GSSENCRequest".into()));
            }
            Ok(Some((StartupPacket::GssEncRequest, 8)))
        }
        CANCEL_REQUEST_CODE => {
            if frame_len != 16 {
                return Err(ZenonError::WireProtocol("malformed CancelRequest".into()));
            }
            let process_id = i32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
            let secret_key = i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            Ok(Some((
                StartupPacket::CancelRequest(CancelKey {
                    process_id,
                    secret_key,
                }),
                16,
            )))
        }
        PROTOCOL_V3_0 => {
            if frame_len == 8 || buf[frame_len - 1] != 0 {
                return Err(ZenonError::WireProtocol(
                    "unterminated StartupMessage".into(),
                ));
            }
            let mut pos = 8;
            let mut user = String::new();
            let mut database = String::new();
            let mut application_name = String::new();
            let mut extra = Vec::new();

            while pos < frame_len {
                if buf[pos] == 0 {
                    pos += 1;
                    break;
                }
                let key_end = buf[pos..frame_len]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|off| pos + off)
                    .ok_or_else(|| ZenonError::WireProtocol("unterminated startup key".into()))?;
                let key = std::str::from_utf8(&buf[pos..key_end])
                    .map_err(|_| ZenonError::WireProtocol("invalid utf8 in startup key".into()))?;
                pos = key_end + 1;

                let val_end = buf[pos..frame_len]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|off| pos + off)
                    .ok_or_else(|| ZenonError::WireProtocol("unterminated startup value".into()))?;
                let val = std::str::from_utf8(&buf[pos..val_end]).map_err(|_| {
                    ZenonError::WireProtocol("invalid utf8 in startup value".into())
                })?;
                pos = val_end + 1;

                match key {
                    "user" => user = val.to_owned(),
                    "database" => database = val.to_owned(),
                    "application_name" => application_name = val.to_owned(),
                    _ => extra.push((key.to_owned(), val.to_owned())),
                }
            }

            if pos != frame_len {
                return Err(ZenonError::WireProtocol(
                    "trailing bytes in StartupMessage".into(),
                ));
            }
            if user.is_empty() {
                return Err(ZenonError::WireProtocol(
                    "missing user in StartupMessage".into(),
                ));
            }
            if database.is_empty() {
                database = user.clone();
            }

            Ok(Some((
                StartupPacket::Startup(StartupParams {
                    user,
                    database,
                    application_name,
                    extra,
                }),
                frame_len,
            )))
        }
        other => Err(ZenonError::WireProtocol(format!(
            "unsupported protocol version: {other}"
        ))),
    }
}

pub fn load_tls_server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ZenonError::WireProtocol(format!("invalid TLS cert PEM: {e}")))?;
    if certs.is_empty() {
        return Err(ZenonError::WireProtocol("no TLS certificates found".into()));
    }

    let mut key_reader = BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| ZenonError::WireProtocol(format!("invalid TLS key PEM: {e}")))?
        .ok_or_else(|| ZenonError::WireProtocol("no TLS private key found".into()))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ZenonError::WireProtocol(format!("TLS protocol config error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ZenonError::WireProtocol(format!("TLS cert/key mismatch: {e}")))?;

    Ok(Arc::new(config))
}

pub fn new_tls_server_connection(config: Arc<ServerConfig>) -> Result<ServerConnection> {
    ServerConnection::new(config)
        .map_err(|e| ZenonError::WireProtocol(format!("TLS server connection init failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_packets() {
        let mut ssl = Vec::new();
        ssl.extend_from_slice(&8i32.to_be_bytes());
        ssl.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
        assert_eq!(decode_startup(&ssl[..4]).unwrap(), None);
        assert_eq!(
            decode_startup(&ssl).unwrap(),
            Some((StartupPacket::SslRequest, 8))
        );
        assert_eq!(ssl_response_byte(true), b'S');
        assert_eq!(ssl_response_byte(false), b'N');

        let mut cancel = Vec::new();
        cancel.extend_from_slice(&16i32.to_be_bytes());
        cancel.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
        cancel.extend_from_slice(&4242i32.to_be_bytes());
        cancel.extend_from_slice(&9999i32.to_be_bytes());
        assert_eq!(
            decode_startup(&cancel).unwrap(),
            Some((
                StartupPacket::CancelRequest(CancelKey {
                    process_id: 4242,
                    secret_key: 9999,
                }),
                16
            ))
        );

        let mut body = Vec::new();
        body.extend_from_slice(&PROTOCOL_V3_0.to_be_bytes());
        body.extend_from_slice(
            b"user\0alice\0database\0prod\0application_name\0psql\0client_encoding\0UTF8\0\0",
        );
        let mut startup = Vec::with_capacity(4 + body.len());
        startup.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
        startup.extend_from_slice(&body);

        let (pkt, consumed) = decode_startup(&startup).unwrap().unwrap();
        assert_eq!(consumed, startup.len());
        assert_eq!(
            pkt,
            StartupPacket::Startup(StartupParams {
                user: "alice".into(),
                database: "prod".into(),
                application_name: "psql".into(),
                extra: vec![("client_encoding".into(), "UTF8".into())],
            })
        );
    }
}
