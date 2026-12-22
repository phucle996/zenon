use std::io::Write as _;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use zenon_core::{NamespaceId, Result, ZenonError, crc32c};

use crate::tap::CommitTapEvent;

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
