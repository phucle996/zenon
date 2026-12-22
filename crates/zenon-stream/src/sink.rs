use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use zenon_core::{NamespaceId, Result, ZenonError, crc32c};
use zenon_wal::WalChangeRecord;

use crate::record_batch::{
    CdcRecordMeta, encode_kafka_produce_v3_multi, encode_record_batch_v2,
    encode_wal_change_json_into,
};
use crate::tap::CommitTapEvent;

const MAX_ACK_READ_BYTES: usize = 16 * 1024;
const MAX_INLINE_PARTITIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    Kafka,
    Nats,
    Webhook,
}

impl SinkKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "kafka" => Ok(Self::Kafka),
            "nats" => Ok(Self::Nats),
            "webhook" => Ok(Self::Webhook),
            other => Err(ZenonError::InvalidArg(format!(
                "unsupported stream sink kind '{other}' (expected kafka|nats|webhook)"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSinkSpec {
    pub name: String,
    pub kind: SinkKind,
    pub ns_id: NamespaceId,
    pub endpoint: SocketAddr,
    pub topic: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdcSinkConfigSpec {
    pub name: String,
    pub kind: SinkKind,
    pub endpoint: SocketAddr,
    pub topic: String,
    pub ack_protocol: bool,
}

pub struct CdcSinkTransport {
    spec: CdcSinkConfigSpec,
    host_header: String,
    stream: Option<TcpStream>,
    nats_connected: bool,
    frame_scratch: Vec<u8>,
    body_scratch: Vec<u8>,
    rec_scratch: Vec<u8>,
    part_bufs: [Vec<u8>; MAX_INLINE_PARTITIONS],
    ack_scratch: Vec<u8>,
    io_timeout: Duration,
    sent_events: u64,
    dropped_events: u64,
}

impl CdcSinkTransport {
    pub fn new(spec: CdcSinkConfigSpec) -> Self {
        let host_header = spec.endpoint.to_string();
        Self {
            spec,
            host_header,
            stream: None,
            nats_connected: false,
            frame_scratch: Vec::with_capacity(16 * 1024),
            body_scratch: Vec::with_capacity(1024),
            rec_scratch: Vec::with_capacity(1024),
            part_bufs: std::array::from_fn(|_| Vec::with_capacity(2048)),
            ack_scratch: vec![0u8; MAX_ACK_READ_BYTES],
            io_timeout: Duration::from_millis(500),
            sent_events: 0,
            dropped_events: 0,
        }
    }

    #[inline(always)]
    pub fn stats(&self) -> (u64, u64) {
        (self.sent_events, self.dropped_events)
    }

    pub fn send_wal_batch(&mut self, items: &[(&WalChangeRecord, CdcRecordMeta<'_>)]) -> usize {
        if items.is_empty() {
            return 0;
        }
        match self.spec.kind {
            SinkKind::Kafka => {
                if self.send_kafka_multi_batch(items) {
                    self.sent_events = self.sent_events.saturating_add(items.len() as u64);
                    items.len()
                } else {
                    self.dropped_events = self.dropped_events.saturating_add(items.len() as u64);
                    0
                }
            }
            SinkKind::Nats => {
                if self.send_nats_batch(items) {
                    self.sent_events = self.sent_events.saturating_add(items.len() as u64);
                    items.len()
                } else {
                    self.dropped_events = self.dropped_events.saturating_add(items.len() as u64);
                    0
                }
            }
            SinkKind::Webhook => {
                let mut sent = 0usize;
                for &(ev, meta) in items {
                    if self.send_webhook_single(ev, meta) {
                        self.sent_events = self.sent_events.saturating_add(1);
                        sent += 1;
                    } else {
                        self.dropped_events = self.dropped_events.saturating_add(1);
                        break;
                    }
                }
                sent
            }
        }
    }

    fn send_kafka_multi_batch(&mut self, items: &[(&WalChangeRecord, CdcRecordMeta<'_>)]) -> bool {
        let mut grouped: [Vec<(&WalChangeRecord, CdcRecordMeta<'_>)>; MAX_INLINE_PARTITIONS] =
            std::array::from_fn(|_| Vec::new());
        for &(ev, meta) in items {
            let p = (ev.bucket_id.0 as usize) % MAX_INLINE_PARTITIONS;
            grouped[p].push((ev, meta));
        }

        let mut active_parts: [usize; MAX_INLINE_PARTITIONS] = [0; MAX_INLINE_PARTITIONS];
        let mut active_count = 0usize;
        for (p, bucket_items) in grouped.iter().enumerate() {
            if bucket_items.is_empty() {
                continue;
            }
            self.part_bufs[p].clear();
            encode_record_batch_v2(
                bucket_items,
                &mut self.body_scratch,
                &mut self.rec_scratch,
                &mut self.part_bufs[p],
            );
            active_parts[active_count] = p;
            active_count += 1;
        }

        let mut part_slices: Vec<(i32, &[u8])> = Vec::with_capacity(active_count);
        for &p in &active_parts[..active_count] {
            part_slices.push((p as i32, self.part_bufs[p].as_slice()));
        }

        let corr_id = items[items.len() - 1].0.lsn.0 as i32;
        let client_id = items[0].0.producer_str();
        self.frame_scratch.clear();
        encode_kafka_produce_v3_multi(
            &self.spec.topic,
            client_id,
            corr_id,
            self.spec.ack_protocol,
            &part_slices,
            &mut self.frame_scratch,
        );

        if self.ensure_connected().is_err() {
            return false;
        }
        let Some(sock) = self.stream.as_mut() else {
            return false;
        };
        if sock.write_all(&self.frame_scratch).is_err() {
            self.reset_conn();
            return false;
        }
        if !self.spec.ack_protocol {
            return true;
        }
        if read_kafka_produce_v3_multi_ack(sock, corr_id, active_count, &mut self.ack_scratch) {
            true
        } else {
            self.reset_conn();
            false
        }
    }

    fn send_nats_batch(&mut self, items: &[(&WalChangeRecord, CdcRecordMeta<'_>)]) -> bool {
        self.frame_scratch.clear();
        for &(ev, meta) in items {
            encode_wal_nats_pub_into(
                &self.spec.topic,
                ev,
                meta,
                &mut self.body_scratch,
                &mut self.frame_scratch,
            );
        }
        if self.ensure_connected().is_err() {
            return false;
        }
        let Some(sock) = self.stream.as_mut() else {
            return false;
        };
        if sock.write_all(&self.frame_scratch).is_err() {
            self.reset_conn();
            return false;
        }
        if !self.spec.ack_protocol {
            return true;
        }
        if drain_nats_control(sock, &mut self.ack_scratch) {
            true
        } else {
            self.reset_conn();
            false
        }
    }

    fn send_webhook_single(&mut self, ev: &WalChangeRecord, meta: CdcRecordMeta<'_>) -> bool {
        self.frame_scratch.clear();
        encode_wal_http_webhook_into(
            &self.host_header,
            &self.spec.topic,
            ev,
            meta,
            &mut self.body_scratch,
            &mut self.frame_scratch,
        );
        if self.ensure_connected().is_err() {
            return false;
        }
        let Some(sock) = self.stream.as_mut() else {
            return false;
        };
        if sock.write_all(&self.frame_scratch).is_err() {
            self.reset_conn();
            return false;
        }
        if !self.spec.ack_protocol {
            return true;
        }
        if read_http_2xx_ack(sock, &mut self.ack_scratch) {
            true
        } else {
            self.reset_conn();
            false
        }
    }

    fn ensure_connected(&mut self) -> std::io::Result<()> {
        if self.stream.is_some() {
            return Ok(());
        }
        let mut sock = TcpStream::connect_timeout(&self.spec.endpoint, self.io_timeout)?;
        let _ = sock.set_nodelay(true);
        let _ = sock.set_write_timeout(Some(self.io_timeout));
        if !self.spec.ack_protocol {
            // QUIRK: Shut down the read half immediately in strict one-way mode so inbound
            // packets from external endpoints are dropped by the kernel and never parsed.
            let _ = sock.shutdown(Shutdown::Read);
        } else {
            let _ = sock.set_read_timeout(Some(self.io_timeout));
            if self.spec.kind == SinkKind::Nats && !self.nats_connected {
                let _ = sock.read(&mut self.ack_scratch);
                sock.write_all(b"CONNECT {\"verbose\":false,\"pedantic\":false}\r\n")?;
                self.nats_connected = true;
            }
        }
        self.stream = Some(sock);
        Ok(())
    }

    fn reset_conn(&mut self) {
        self.stream = None;
        self.nats_connected = false;
    }
}

struct ActiveOutboundSink {
    spec: OutboundSinkSpec,
    host_header: String,
    stream: Option<TcpStream>,
    sent_events: u64,
    dropped_events: u64,
}

pub struct OneWaySinkDispatcher {
    sinks: Vec<ActiveOutboundSink>,
    scratch: Vec<u8>,
    body_scratch: Vec<u8>,
    connect_timeout: Duration,
}

impl OneWaySinkDispatcher {
    pub fn new(specs: Vec<OutboundSinkSpec>) -> Self {
        let sinks = specs
            .into_iter()
            .map(|spec| {
                let host_header = spec.endpoint.to_string();
                ActiveOutboundSink {
                    spec,
                    host_header,
                    stream: None,
                    sent_events: 0,
                    dropped_events: 0,
                }
            })
            .collect();
        Self {
            sinks,
            scratch: Vec::with_capacity(4096),
            body_scratch: Vec::with_capacity(256),
            connect_timeout: Duration::from_millis(50),
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    pub fn dispatch_event(&mut self, ev: &CommitTapEvent) {
        if self.sinks.is_empty() {
            return;
        }
        for sink in &mut self.sinks {
            if sink.spec.ns_id != ev.ns_id {
                continue;
            }
            self.scratch.clear();
            match sink.spec.kind {
                SinkKind::Kafka => encode_kafka_produce_v3(&sink.spec.topic, ev, &mut self.scratch),
                SinkKind::Nats => encode_nats_pub_into(
                    &sink.spec.topic,
                    ev,
                    &mut self.body_scratch,
                    &mut self.scratch,
                ),
                SinkKind::Webhook => encode_http_webhook_into(
                    &sink.host_header,
                    &sink.spec.topic,
                    ev,
                    &mut self.body_scratch,
                    &mut self.scratch,
                ),
            }
            if write_one_way(
                &mut sink.stream,
                sink.spec.endpoint,
                self.connect_timeout,
                &self.scratch,
            ) {
                sink.sent_events = sink.sent_events.saturating_add(1);
            } else {
                sink.dropped_events = sink.dropped_events.saturating_add(1);
            }
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        let mut sent = 0u64;
        let mut dropped = 0u64;
        for s in &self.sinks {
            sent += s.sent_events;
            dropped += s.dropped_events;
        }
        (sent, dropped)
    }
}

fn write_one_way(
    slot: &mut Option<TcpStream>,
    addr: SocketAddr,
    timeout: Duration,
    bytes: &[u8],
) -> bool {
    if slot.is_none() {
        let Ok(sock) = TcpStream::connect_timeout(&addr, timeout) else {
            return false;
        };
        let _ = sock.set_nodelay(true);
        let _ = sock.set_write_timeout(Some(timeout));
        // QUIRK: Shut down the read half immediately so outbound sinks are strictly one-way egress;
        // inbound packets from external endpoints are dropped by the kernel and never read or parsed.
        let _ = sock.shutdown(Shutdown::Read);
        *slot = Some(sock);
    }
    let Some(sock) = slot.as_mut() else {
        return false;
    };
    if sock.write_all(bytes).is_ok() {
        return true;
    }
    *slot = None;
    false
}

fn read_kafka_produce_v3_multi_ack(
    sock: &mut TcpStream,
    expected_corr_id: i32,
    expected_parts: usize,
    buf: &mut [u8],
) -> bool {
    let mut hdr = [0u8; 4];
    if sock.read_exact(&mut hdr).is_err() {
        return false;
    }
    let frame_len = u32::from_be_bytes(hdr) as usize;
    if !(12..=buf.len()).contains(&frame_len) {
        return false;
    }
    if sock.read_exact(&mut buf[..frame_len]).is_err() {
        return false;
    }
    let corr_id = i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if corr_id != expected_corr_id {
        return false;
    }
    let topic_count = i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if topic_count < 1 || frame_len < 10 {
        return false;
    }
    let topic_len = i16::from_be_bytes([buf[8], buf[9]]);
    if topic_len < 0 {
        return false;
    }
    let mut cur = 10 + topic_len as usize;
    if cur + 4 > frame_len {
        return false;
    }
    let part_count = i32::from_be_bytes([buf[cur], buf[cur + 1], buf[cur + 2], buf[cur + 3]]);
    cur += 4;
    if part_count < expected_parts as i32 {
        return false;
    }
    for _ in 0..part_count {
        if cur + 22 > frame_len {
            return false;
        }
        let err_code = i16::from_be_bytes([buf[cur + 4], buf[cur + 5]]);
        if err_code != 0 {
            return false;
        }
        cur += 22;
    }
    true
}

fn read_http_2xx_ack(sock: &mut TcpStream, buf: &mut [u8]) -> bool {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Ok(n) = sock.read(&mut buf[filled..]) else {
            return false;
        };
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let line = &buf[..filled];
    line.starts_with(b"HTTP/1.") && line.len() >= 12 && line[9] == b'2'
}

fn drain_nats_control(sock: &mut TcpStream, buf: &mut [u8]) -> bool {
    let _ = sock.set_nonblocking(true);
    let ok = match sock.read(buf) {
        Ok(0) => false,
        Ok(n) => {
            if buf[..n].windows(6).any(|w| w == b"PING\r\n") {
                let _ = sock.set_nonblocking(false);
                return sock.write_all(b"PONG\r\n").is_ok();
            }
            !buf[..n].windows(4).any(|w| w == b"-ERR")
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
        Err(_) => false,
    };
    let _ = sock.set_nonblocking(false);
    ok
}

pub fn encode_wal_nats_pub_into(
    subject: &str,
    ev: &WalChangeRecord,
    meta: CdcRecordMeta<'_>,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_wal_change_json_into(ev, meta, body);
    let _ = write!(out, "PUB {subject} {}\r\n", body.len());
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
}

pub fn encode_wal_http_webhook_into(
    host: &str,
    path: &str,
    ev: &WalChangeRecord,
    meta: CdcRecordMeta<'_>,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_wal_change_json_into(ev, meta, body);
    let clean_path = if path.starts_with('/') { path } else { "/" };
    let _ = write!(
        out,
        "POST {clean_path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nX-Zenon-Namespace: {}\r\nX-Zenon-Table: {}\r\nX-Zenon-LSN: {}\r\nX-Zenon-Producer: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        meta.namespace,
        meta.table,
        ev.lsn.0,
        ev.producer_str(),
        body.len()
    );
    out.extend_from_slice(body);
}

pub fn encode_kafka_produce_v3(topic: &str, ev: &CommitTapEvent, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0i16.to_be_bytes());
    out.extend_from_slice(&3i16.to_be_bytes());
    out.extend_from_slice(&(ev.lsn.0 as i32).to_be_bytes());
    let client_id = ev.producer.as_bytes();
    out.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    out.extend_from_slice(client_id);
    out.extend_from_slice(&(-1i16).to_be_bytes());
    out.extend_from_slice(&0i16.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&1i32.to_be_bytes());
    out.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    out.extend_from_slice(topic.as_bytes());
    out.extend_from_slice(&1i32.to_be_bytes());
    out.extend_from_slice(&(ev.bucket_id.0 as i32).to_be_bytes());

    let mut rec_body = [0u8; 58];
    rec_body[0..4].copy_from_slice(&ev.ns_id.0.to_le_bytes());
    rec_body[4..8].copy_from_slice(&ev.table_id.0.to_le_bytes());
    rec_body[8..16].copy_from_slice(&ev.lsn.0.to_le_bytes());
    rec_body[16..24].copy_from_slice(&ev.hlc_ts.to_le_bytes());
    rec_body[24] = ev.op as u8;
    rec_body[25] = ev.pk_len;
    let pk = ev.pk_hint();
    rec_body[26..26 + pk.len()].copy_from_slice(pk);
    let body = &rec_body[..26 + pk.len()];
    let csum = crc32c(body);

    let batch_len = (4 + body.len()) as i32;
    out.extend_from_slice(&batch_len.to_be_bytes());
    out.extend_from_slice(&csum.to_be_bytes());
    out.extend_from_slice(body);

    let frame_len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&frame_len.to_be_bytes());
}

fn encode_event_json_into(ev: &CommitTapEvent, body: &mut Vec<u8>) {
    body.clear();
    let _ = write!(
        body,
        "{{\"ns\":{},\"table\":{},\"bucket\":{},\"lsn\":{},\"hlc\":{},\"op\":{},\"producer\":\"{}\"}}",
        ev.ns_id.0,
        ev.table_id.0,
        ev.bucket_id.0,
        ev.lsn.0,
        ev.hlc_ts,
        ev.op as u8,
        ev.producer.as_str()
    );
}

fn encode_nats_pub_into(subject: &str, ev: &CommitTapEvent, body: &mut Vec<u8>, out: &mut Vec<u8>) {
    encode_event_json_into(ev, body);
    let _ = write!(out, "PUB {subject} {}\r\n", body.len());
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
}

fn encode_http_webhook_into(
    host: &str,
    path: &str,
    ev: &CommitTapEvent,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_event_json_into(ev, body);
    let clean_path = if path.starts_with('/') { path } else { "/" };
    let _ = write!(
        out,
        "POST {clean_path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nX-Zenon-NS: {}\r\nX-Zenon-Producer: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        ev.ns_id.0,
        ev.producer.as_str(),
        body.len()
    );
    out.extend_from_slice(body);
}

pub fn encode_nats_pub(subject: &str, ev: &CommitTapEvent, out: &mut Vec<u8>) {
    let mut body = Vec::with_capacity(160);
    encode_nats_pub_into(subject, ev, &mut body, out);
}

pub fn encode_http_webhook(host: &str, path: &str, ev: &CommitTapEvent, out: &mut Vec<u8>) {
    let mut body = Vec::with_capacity(160);
    encode_http_webhook_into(host, path, ev, &mut body, out);
}
