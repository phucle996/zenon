use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use zenon_core::{
    NamespaceId, Result, TableSchema, Value, ZenonError, crc32c, decode_tuple, encode_ulid_26_asm,
    format_uuid_36_asm,
};
use zenon_wal::WalChangeRecord;

use crate::tap::CommitTapEvent;

const MAX_ACK_READ_BYTES: usize = 4096;
const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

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
    ack_scratch: [u8; MAX_ACK_READ_BYTES],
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
            frame_scratch: Vec::with_capacity(4096),
            body_scratch: Vec::with_capacity(512),
            ack_scratch: [0u8; MAX_ACK_READ_BYTES],
            io_timeout: Duration::from_millis(200),
            sent_events: 0,
            dropped_events: 0,
        }
    }

    #[inline(always)]
    pub fn stats(&self) -> (u64, u64) {
        (self.sent_events, self.dropped_events)
    }

    pub fn send_wal_change(&mut self, ev: &WalChangeRecord, schema: Option<&TableSchema>) -> bool {
        self.frame_scratch.clear();
        let corr_id = ev.lsn.0 as i32;
        match self.spec.kind {
            SinkKind::Kafka => encode_kafka_produce_v3_batch(
                &self.spec.topic,
                ev,
                schema,
                self.spec.ack_protocol,
                &mut self.body_scratch,
                &mut self.frame_scratch,
            ),
            SinkKind::Nats => encode_wal_nats_pub_into(
                &self.spec.topic,
                ev,
                schema,
                &mut self.body_scratch,
                &mut self.frame_scratch,
            ),
            SinkKind::Webhook => encode_wal_http_webhook_into(
                &self.host_header,
                &self.spec.topic,
                ev,
                schema,
                &mut self.body_scratch,
                &mut self.frame_scratch,
            ),
        }

        if self.ensure_connected().is_err() {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }

        let Some(sock) = self.stream.as_mut() else {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        };
        if sock.write_all(&self.frame_scratch).is_err() {
            self.reset_conn();
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }

        if !self.spec.ack_protocol {
            self.sent_events = self.sent_events.saturating_add(1);
            return true;
        }

        let ok = match self.spec.kind {
            SinkKind::Kafka => read_kafka_produce_v3_ack(sock, corr_id, &mut self.ack_scratch),
            SinkKind::Webhook => read_http_2xx_ack(sock, &mut self.ack_scratch),
            SinkKind::Nats => drain_nats_control(sock, &mut self.ack_scratch),
        };
        if ok {
            self.sent_events = self.sent_events.saturating_add(1);
            true
        } else {
            self.reset_conn();
            self.dropped_events = self.dropped_events.saturating_add(1);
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

fn read_kafka_produce_v3_ack(
    sock: &mut TcpStream,
    expected_corr_id: i32,
    buf: &mut [u8; MAX_ACK_READ_BYTES],
) -> bool {
    let mut hdr = [0u8; 4];
    if sock.read_exact(&mut hdr).is_err() {
        return false;
    }
    let frame_len = u32::from_be_bytes(hdr) as usize;
    if !(12..=MAX_ACK_READ_BYTES).contains(&frame_len) {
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
    if cur + 10 > frame_len {
        return false;
    }
    let part_count = i32::from_be_bytes([buf[cur], buf[cur + 1], buf[cur + 2], buf[cur + 3]]);
    cur += 4;
    if part_count < 1 || cur + 6 > frame_len {
        return false;
    }
    let err_code = i16::from_be_bytes([buf[cur + 4], buf[cur + 5]]);
    err_code == 0
}

fn read_http_2xx_ack(sock: &mut TcpStream, buf: &mut [u8; MAX_ACK_READ_BYTES]) -> bool {
    let mut filled = 0usize;
    while filled < MAX_ACK_READ_BYTES {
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

fn drain_nats_control(sock: &mut TcpStream, buf: &mut [u8; MAX_ACK_READ_BYTES]) -> bool {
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

fn push_hex(bytes: &[u8], out: &mut Vec<u8>) {
    for &b in bytes {
        out.push(HEX_LUT[(b >> 4) as usize]);
        out.push(HEX_LUT[(b & 0x0F) as usize]);
    }
}

fn push_json_escaped_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LUT[(b >> 4) as usize]);
                out.push(HEX_LUT[(b & 0x0F) as usize]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn push_json_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Int32(v) => {
            let _ = write!(out, "{v}");
        }
        Value::Int64(v) | Value::Timestamp(v) => {
            let _ = write!(out, "{v}");
        }
        Value::Float64(v) => {
            if v.is_finite() {
                let _ = write!(out, "{v}");
            } else {
                out.extend_from_slice(b"null");
            }
        }
        Value::Text(s) => push_json_escaped_str(s, out),
        Value::Bytes(b) | Value::Jsonb(b) => {
            out.push(b'"');
            push_hex(b, out);
            out.push(b'"');
        }
        Value::Uuid(u) => {
            let mut tmp = [0u8; 36];
            format_uuid_36_asm(u, &mut tmp);
            out.push(b'"');
            out.extend_from_slice(&tmp);
            out.push(b'"');
        }
        Value::Ulid(u) => {
            let mut tmp = [0u8; 26];
            encode_ulid_26_asm(u, &mut tmp);
            out.push(b'"');
            out.extend_from_slice(&tmp);
            out.push(b'"');
        }
    }
}

fn push_tuple_json(tuple_opt: Option<&[u8]>, schema: Option<&TableSchema>, out: &mut Vec<u8>) {
    let Some(raw) = tuple_opt else {
        out.extend_from_slice(b"null");
        return;
    };
    if let Some(sch) = schema
        && let Ok(vals) = decode_tuple(sch, raw)
    {
        out.push(b'{');
        for (i, (col, val)) in sch.cols.iter().zip(vals.iter()).enumerate() {
            if i > 0 {
                out.push(b',');
            }
            push_json_escaped_str(&col.name, out);
            out.push(b':');
            push_json_value(val, out);
        }
        out.push(b'}');
        return;
    }
    out.push(b'"');
    push_hex(raw, out);
    out.push(b'"');
}

pub fn encode_wal_change_json_into(
    ev: &WalChangeRecord,
    schema: Option<&TableSchema>,
    out: &mut Vec<u8>,
) {
    out.clear();
    let _ = write!(out, "{{\"ns\":{},\"table\":{},", ev.ns_id.0, ev.table_id.0);
    if let Some(sch) = schema {
        out.extend_from_slice(b"\"table_name\":");
        push_json_escaped_str(&sch.name, out);
        out.push(b',');
    }
    let _ = write!(
        out,
        "\"bucket\":{},\"lsn\":{},\"hlc\":{},\"op\":\"{}\",\"producer\":",
        ev.bucket_id.0,
        ev.lsn.0,
        ev.hlc_ts,
        ev.op.as_str()
    );
    push_json_escaped_str(ev.producer_str(), out);
    out.extend_from_slice(b",\"pk\":\"");
    push_hex(&ev.pk, out);
    out.extend_from_slice(b"\",\"before\":");
    push_tuple_json(ev.before.as_deref(), schema, out);
    out.extend_from_slice(b",\"after\":");
    push_tuple_json(ev.after.as_deref(), schema, out);
    out.push(b'}');
}

fn push_varint(val: i64, out: &mut Vec<u8>) {
    let mut zigzag = ((val << 1) ^ (val >> 63)) as u64;
    loop {
        if (zigzag & !0x7F) == 0 {
            out.push(zigzag as u8);
            break;
        }
        out.push(((zigzag & 0x7F) as u8) | 0x80);
        zigzag >>= 7;
    }
}

pub fn encode_kafka_produce_v3_batch(
    topic: &str,
    ev: &WalChangeRecord,
    schema: Option<&TableSchema>,
    require_ack: bool,
    body_scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_wal_change_json_into(ev, schema, body_scratch);

    let mut rec_body = Vec::with_capacity(32 + ev.pk.len() + body_scratch.len());
    rec_body.push(0u8);
    push_varint(0, &mut rec_body);
    push_varint(0, &mut rec_body);
    push_varint(ev.pk.len() as i64, &mut rec_body);
    rec_body.extend_from_slice(&ev.pk);
    push_varint(body_scratch.len() as i64, &mut rec_body);
    rec_body.extend_from_slice(body_scratch);
    push_varint(0, &mut rec_body);

    let mut rec_framed = Vec::with_capacity(10 + rec_body.len());
    push_varint(rec_body.len() as i64, &mut rec_framed);
    rec_framed.extend_from_slice(&rec_body);

    let ts_ms = (ev.hlc_ts / 1_000_000) as i64;
    let mut batch_tail = Vec::with_capacity(40 + rec_framed.len());
    batch_tail.extend_from_slice(&0i16.to_be_bytes());
    batch_tail.extend_from_slice(&0i32.to_be_bytes());
    batch_tail.extend_from_slice(&ts_ms.to_be_bytes());
    batch_tail.extend_from_slice(&ts_ms.to_be_bytes());
    batch_tail.extend_from_slice(&(-1i64).to_be_bytes());
    batch_tail.extend_from_slice(&(-1i16).to_be_bytes());
    batch_tail.extend_from_slice(&(-1i32).to_be_bytes());
    batch_tail.extend_from_slice(&1i32.to_be_bytes());
    batch_tail.extend_from_slice(&rec_framed);

    let batch_crc = crc32c(&batch_tail);
    let batch_len = (4 + 1 + 4 + batch_tail.len()) as i32;
    let total_record_batch_bytes = (8 + 4 + batch_len as usize) as i32;

    let start = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0i16.to_be_bytes());
    out.extend_from_slice(&3i16.to_be_bytes());
    out.extend_from_slice(&(ev.lsn.0 as i32).to_be_bytes());
    let client_id = ev.producer_str().as_bytes();
    out.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    out.extend_from_slice(client_id);
    out.extend_from_slice(&(-1i16).to_be_bytes());
    let acks: i16 = if require_ack { 1 } else { 0 };
    out.extend_from_slice(&acks.to_be_bytes());
    out.extend_from_slice(&5000i32.to_be_bytes());
    out.extend_from_slice(&1i32.to_be_bytes());
    out.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    out.extend_from_slice(topic.as_bytes());
    out.extend_from_slice(&1i32.to_be_bytes());
    out.extend_from_slice(&(ev.bucket_id.0 as i32).to_be_bytes());
    out.extend_from_slice(&total_record_batch_bytes.to_be_bytes());

    out.extend_from_slice(&0i64.to_be_bytes());
    out.extend_from_slice(&batch_len.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.push(2u8);
    out.extend_from_slice(&batch_crc.to_be_bytes());
    out.extend_from_slice(&batch_tail);

    let frame_len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&frame_len.to_be_bytes());
}

pub fn encode_wal_nats_pub_into(
    subject: &str,
    ev: &WalChangeRecord,
    schema: Option<&TableSchema>,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_wal_change_json_into(ev, schema, body);
    let _ = write!(out, "PUB {subject} {}\r\n", body.len());
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
}

pub fn encode_wal_http_webhook_into(
    host: &str,
    path: &str,
    ev: &WalChangeRecord,
    schema: Option<&TableSchema>,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_wal_change_json_into(ev, schema, body);
    let clean_path = if path.starts_with('/') { path } else { "/" };
    let _ = write!(
        out,
        "POST {clean_path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nX-Zenon-NS: {}\r\nX-Zenon-LSN: {}\r\nX-Zenon-Producer: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        ev.ns_id.0,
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
