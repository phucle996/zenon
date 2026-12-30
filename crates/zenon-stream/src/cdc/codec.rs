use std::io::Write as _;

use zenon_core::crc32c;
use zenon_wal::WalChangeRecord;

use super::record_batch::{
    CdcRecordMeta, encode_wal_change_json_into, push_json_escaped_str,
};
use crate::tap::CommitTapEvent;

#[inline]
fn push_sanitized_token(raw: &str, out: &mut Vec<u8>) {
    for &b in raw.as_bytes() {
        if !matches!(b, b'\r' | b'\n' | b'\0') {
            out.push(b);
        }
    }
}

pub fn encode_wal_nats_pub_into(
    subject: &str,
    ev: &WalChangeRecord,
    meta: CdcRecordMeta<'_>,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_wal_change_json_into(ev, meta, body);
    out.extend_from_slice(b"PUB ");
    push_sanitized_token(subject, out);
    let _ = write!(out, " {}\r\n", body.len());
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
    out.extend_from_slice(b"POST ");
    push_sanitized_token(clean_path, out);
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    push_sanitized_token(host, out);
    out.extend_from_slice(b"\r\nContent-Type: application/json\r\nX-Zenon-Namespace: ");
    push_sanitized_token(meta.namespace, out);
    out.extend_from_slice(b"\r\nX-Zenon-Table: ");
    push_sanitized_token(meta.table, out);
    let _ = write!(out, "\r\nX-Zenon-LSN: {}\r\nX-Zenon-Producer: ", ev.lsn.0);
    push_sanitized_token(ev.producer_str(), out);
    let _ = write!(
        out,
        "\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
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
        "{{\"ns\":{},\"table\":{},\"bucket\":{},\"lsn\":{},\"hlc\":{},\"op\":{},\"producer\":",
        ev.ns_id.0,
        ev.table_id.0,
        ev.bucket_id.0,
        ev.lsn.0,
        ev.hlc_ts,
        ev.op as u8
    );
    push_json_escaped_str(ev.producer.as_str(), body);
    body.push(b'}');
}

pub(super) fn encode_nats_pub_into(
    subject: &str,
    ev: &CommitTapEvent,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_event_json_into(ev, body);
    out.extend_from_slice(b"PUB ");
    push_sanitized_token(subject, out);
    let _ = write!(out, " {}\r\n", body.len());
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n");
}

pub(super) fn encode_http_webhook_into(
    host: &str,
    path: &str,
    ev: &CommitTapEvent,
    body: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    encode_event_json_into(ev, body);
    let clean_path = if path.starts_with('/') { path } else { "/" };
    out.extend_from_slice(b"POST ");
    push_sanitized_token(clean_path, out);
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    push_sanitized_token(host, out);
    let _ = write!(
        out,
        "\r\nContent-Type: application/json\r\nX-Zenon-NS: {}\r\nX-Zenon-Producer: ",
        ev.ns_id.0
    );
    push_sanitized_token(ev.producer.as_str(), out);
    let _ = write!(
        out,
        "\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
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
