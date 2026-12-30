use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zenon_core::{Result, ZenonError};

use super::MetricsRegistry;

fn parse_http_request_line(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let line_end = buf.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(buf.len());
    let line = &buf[..line_end];
    let sp1 = line.iter().position(|&b| b == b' ')?;
    let method = &line[..sp1];
    let rest = &line[sp1 + 1..];
    let sp2 = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
    let target = &rest[..sp2];
    let path = match target.iter().position(|&b| b == b'?') {
        Some(q) => &target[..q],
        None => target,
    };
    Some((method, path))
}

pub fn spawn_metrics_http_server(
    addr: SocketAddr,
    registry: Arc<MetricsRegistry>,
    shutdown: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).map_err(ZenonError::Io)?;
    listener.set_nonblocking(true).map_err(ZenonError::Io)?;
    let bound = listener.local_addr().map_err(ZenonError::Io)?;

    let handle = thread::Builder::new()
        .name("zenon-metrics-http".into())
        .spawn(move || {
            let fd = listener.as_raw_fd();
            let mut req_buf = [0u8; 1024];
            let mut hdr_buf = Vec::with_capacity(256);
            while !shutdown.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` points to a valid stack-allocated `libc::pollfd`.
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc <= 0 || shutdown.load(Ordering::Acquire) {
                    continue;
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                let Ok(n) = stream.read(&mut req_buf) else {
                    continue;
                };
                if n == 0 {
                    continue;
                }

                let (status, content_type, body) = match parse_http_request_line(&req_buf[..n]) {
                    Some((b"GET", b"/metrics")) => (
                        "200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        registry.snapshot().format_prometheus(),
                    ),
                    Some((b"GET", b"/metrics.json")) => (
                        "200 OK",
                        "application/json",
                        registry.snapshot().to_json(),
                    ),
                    Some((b"GET", b"/health")) => {
                        ("200 OK", "application/json", "{\"status\":\"ok\"}".into())
                    }
                    _ => (
                        "404 Not Found",
                        "text/plain; charset=utf-8",
                        "not found\n".into(),
                    ),
                };

                hdr_buf.clear();
                let _ = write!(
                    hdr_buf,
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if stream.write_all(&hdr_buf).is_ok() {
                    let _ = stream.write_all(body.as_bytes());
                }
            }
        })
        .map_err(ZenonError::Io)?;

    Ok((bound, handle))
}
