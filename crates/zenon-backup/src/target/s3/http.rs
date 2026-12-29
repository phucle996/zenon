use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};
use zenon_core::{Result, ZenonError};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_S3_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

static SYSTEM_S3_TLS_CONFIG: OnceLock<std::result::Result<Arc<ClientConfig>, String>> =
    OnceLock::new();

pub(crate) struct ParsedEndpoint {
    pub(crate) connect_addr: String,
    pub(crate) host_header: String,
    pub(crate) sni_host: String,
}

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) enum HttpStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

pub(crate) fn parse_endpoint(endpoint: &str, use_tls: bool) -> Result<ParsedEndpoint> {
    let stripped = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint)
        .trim_end_matches('/');
    if stripped.is_empty() {
        return Err(ZenonError::InvalidArg("empty S3 endpoint".into()));
    }
    let default_port = if use_tls { 443 } else { 80 };
    let (host, connect_addr, host_header) = if let Some((h, p)) = stripped.rsplit_once(':') {
        if p.parse::<u16>().is_ok() {
            (h.to_string(), stripped.to_string(), stripped.to_string())
        } else {
            (
                stripped.to_string(),
                format!("{stripped}:{default_port}"),
                stripped.to_string(),
            )
        }
    } else {
        (
            stripped.to_string(),
            format!("{stripped}:{default_port}"),
            stripped.to_string(),
        )
    };
    Ok(ParsedEndpoint {
        connect_addr,
        host_header,
        sni_host: host,
    })
}

pub(crate) fn build_s3_tls_config(ca_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut reader = BufReader::new(ca_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ZenonError::InvalidArg(format!("invalid S3 CA PEM: {e}")))?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(ZenonError::InvalidArg(
            "S3 CA PEM contains no valid root certificates".into(),
        ));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| ZenonError::InvalidArg(format!("S3 TLS builder error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn cached_system_tls_config() -> Result<Arc<ClientConfig>> {
    let res = SYSTEM_S3_TLS_CONFIG.get_or_init(|| {
        for path in SYSTEM_CA_PATHS {
            if let Ok(bytes) = std::fs::read(path)
                && !bytes.is_empty()
            {
                return build_s3_tls_config(&bytes).map_err(|e| e.to_string());
            }
        }
        Err("no system CA bundle found for S3 TLS connection".to_string())
    });
    match res {
        Ok(cfg) => Ok(Arc::clone(cfg)),
        Err(msg) => Err(ZenonError::NotFound(msg.clone())),
    }
}

pub(crate) fn open_http_stream(
    ep: &ParsedEndpoint,
    use_tls: bool,
    custom_ca_pem: Option<&[u8]>,
) -> Result<HttpStream> {
    let tcp = TcpStream::connect(&ep.connect_addr)?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    if !use_tls {
        return Ok(HttpStream::Plain(tcp));
    }
    let cfg = match custom_ca_pem {
        Some(pem) => build_s3_tls_config(pem)?,
        None => cached_system_tls_config()?,
    };
    let server_name = ServerName::try_from(ep.sni_host.clone())
        .map_err(|_| ZenonError::InvalidArg("invalid TLS server name for S3 endpoint".into()))?;
    let conn = ClientConnection::new(cfg, server_name)
        .map_err(|e| ZenonError::AuthFailed(format!("S3 TLS init failed: {e}")))?;
    Ok(HttpStream::Tls(Box::new(StreamOwned::new(conn, tcp))))
}

pub(crate) fn read_http_response(stream: &mut HttpStream, is_head: bool) -> Result<HttpResponse> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(ZenonError::WireProtocol(
                "unexpected EOF reading S3 HTTP headers".into(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 64 * 1024 {
            return Err(ZenonError::WireProtocol(
                "S3 HTTP response headers exceed 64 KiB".into(),
            ));
        }
    }

    let head_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| ZenonError::WireProtocol("non-UTF8 S3 HTTP response headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ZenonError::WireProtocol("missing S3 HTTP status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            ZenonError::WireProtocol(format!("invalid S3 status line: {status_line}"))
        })?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    if is_head {
        return Ok(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    let mut body = raw[header_end..].to_vec();
    let is_chunked = find_header(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        read_bounded_to_end(stream, &mut body)?;
        let decoded = decode_chunked_body(&body)?;
        return Ok(HttpResponse {
            status,
            headers,
            body: decoded,
        });
    }

    if let Some(len_str) = find_header(&headers, "content-length") {
        let expected = len_str
            .trim()
            .parse::<usize>()
            .map_err(|_| ZenonError::WireProtocol("invalid S3 Content-Length".into()))?;
        if expected > MAX_S3_RESPONSE_BYTES {
            return Err(ZenonError::WireProtocol(format!(
                "S3 response Content-Length {expected} exceeds cap {MAX_S3_RESPONSE_BYTES}"
            )));
        }
        if body.len() < expected {
            let have = body.len();
            body.resize(expected, 0);
            stream.read_exact(&mut body[have..expected])?;
        } else if body.len() > expected {
            body.truncate(expected);
        }
    } else {
        read_bounded_to_end(stream, &mut body)?;
    }

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn read_bounded_to_end(stream: &mut HttpStream, out: &mut Vec<u8>) -> Result<()> {
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        if out.len().saturating_add(n) > MAX_S3_RESPONSE_BYTES {
            return Err(ZenonError::WireProtocol(format!(
                "S3 response body exceeds cap {MAX_S3_RESPONSE_BYTES}"
            )));
        }
        out.extend_from_slice(&tmp[..n]);
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = find_subslice(&raw[pos..], b"\r\n") else {
            return Err(ZenonError::WireProtocol(
                "truncated HTTP chunk header".into(),
            ));
        };
        let line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| ZenonError::WireProtocol("invalid HTTP chunk size line".into()))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ZenonError::WireProtocol("invalid HTTP chunk hex size".into()))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let Some(end) = pos.checked_add(chunk_len) else {
            return Err(ZenonError::WireProtocol("HTTP chunk size overflow".into()));
        };
        if end + 2 > raw.len() {
            return Err(ZenonError::WireProtocol("truncated HTTP chunk body".into()));
        }
        if out.len().saturating_add(chunk_len) > MAX_S3_RESPONSE_BYTES {
            return Err(ZenonError::WireProtocol(
                "decoded chunked S3 body exceeds cap".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
    Ok(out)
}

pub(crate) fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
