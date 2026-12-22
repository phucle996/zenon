use std::collections::VecDeque;
use std::time::Duration;

use zenon_core::{Result, TableId, ZenonError};
use zenon_pool::PoolableResource;
use zenon_stream::{
    ClientNodeId, NotifyDeliveryMode, WatchDeliveryMode, WatchGranularity, WireListenOpen,
    WireNotifyPush, WireWatchAck, WireWatchEvent, WireWatchGap, WireWatchOpen,
};
use zenon_transport::{NativeFlags, NativeOp, OkAckPayload};

use crate::conn::{ZenonConn, map_server_error};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchOpenOptions {
    pub table: String,
    pub group: Option<String>,
    pub coalesced: bool,
    pub resume_from_lsn: Option<u64>,
}

impl WatchOpenOptions {
    pub fn table(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            group: None,
            coalesced: false,
            resume_from_lsn: None,
        }
    }

    pub fn table_group(table: impl Into<String>, group: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            group: Some(group.into()),
            coalesced: false,
            resume_from_lsn: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchOpenOutcome {
    Fresh,
    Resumed { replayed: u64 },
    ResumedWithGap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchFrame {
    Event(WireWatchEvent),
    Gap(WireWatchGap),
    Revoked,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyFrame {
    Push(WireNotifyPush),
    Revoked,
    Closed,
}

pub struct WatchStream {
    conn: ZenonConn,
    stream_id: u32,
    table_id: TableId,
    mode: WatchDeliveryMode,
    outcome: WatchOpenOutcome,
    pending: VecDeque<WatchFrame>,
    closed: bool,
}

impl WatchStream {
    pub(crate) fn open(mut conn: ZenonConn, opts: WatchOpenOptions) -> Result<Self> {
        let mode = match opts.group {
            Some(g) if !g.is_empty() => WatchDeliveryMode::Group(ClientNodeId::new(&g)?),
            _ => WatchDeliveryMode::Broadcast,
        };
        let granularity = if opts.coalesced {
            WatchGranularity::Coalesced
        } else {
            WatchGranularity::OrderedDelta
        };
        if opts.table.is_empty() || opts.table.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg("invalid watch table name".into()));
        }
        let req = WireWatchOpen {
            table_name: opts.table,
            mode,
            granularity,
            resume_from_lsn: opts.resume_from_lsn,
        };
        conn.payload_scratch.clear();
        req.encode_into(&mut conn.payload_scratch);
        let stream_id = conn.alloc_stream_id();
        conn.send_scratch(
            stream_id,
            conn.ns_id,
            NativeOp::WatchOpen,
            NativeFlags::EOS,
            0,
        )?;
        let (hdr, frame_len) = conn.recv_frame()?;
        let body = conn.rx_payload(frame_len);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for WatchOpen, got op {}",
                hdr.op
            )));
        }
        let ack = OkAckPayload::decode(body)?;
        let resolved_table_id = TableId(ack.tx_id as u32);
        let outcome = match ack.tag.as_str() {
            "WATCH RESUMED" => WatchOpenOutcome::Resumed {
                replayed: ack.rows_affected,
            },
            "WATCH GAP" => WatchOpenOutcome::ResumedWithGap,
            _ => WatchOpenOutcome::Fresh,
        };
        Ok(Self {
            conn,
            stream_id,
            table_id: resolved_table_id,
            mode,
            outcome,
            pending: VecDeque::new(),
            closed: false,
        })
    }

    #[inline]
    pub fn outcome(&self) -> WatchOpenOutcome {
        self.outcome
    }

    #[inline]
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn next_event(&mut self, timeout: Option<Duration>) -> Result<Option<WatchFrame>> {
        if let Some(ev) = self.pending.pop_front() {
            return Ok(Some(ev));
        }
        if self.closed {
            return Ok(Some(WatchFrame::Closed));
        }
        loop {
            let Some((hdr, frame_len)) = self.conn.try_recv_frame(timeout)? else {
                if !self.conn.is_healthy() {
                    self.closed = true;
                    return Ok(Some(WatchFrame::Closed));
                }
                return Ok(None);
            };
            let body = self.conn.rx_payload(frame_len);
            if hdr.op == NativeOp::WatchEvent as u8 {
                if (hdr.flags & NativeFlags::GAP) != 0 {
                    return Ok(Some(WatchFrame::Gap(WireWatchGap::decode(body)?)));
                }
                return Ok(Some(WatchFrame::Event(WireWatchEvent::decode(body)?)));
            }
            if hdr.op == NativeOp::WatchClose as u8 {
                self.closed = true;
                if (hdr.flags & NativeFlags::ERROR) != 0 {
                    return Ok(Some(WatchFrame::Revoked));
                }
                return Ok(Some(WatchFrame::Closed));
            }
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_server_error(body));
            }
        }
    }

    pub fn ack(&mut self, lsn: u64) -> Result<()> {
        if self.closed {
            return Err(ZenonError::InvalidArg("watch stream is closed".into()));
        }
        let req = WireWatchAck {
            table_id: self.table_id,
            mode: self.mode,
            lsn,
        };
        self.conn.payload_scratch.clear();
        req.encode_into(&mut self.conn.payload_scratch);
        self.conn.send_scratch(
            self.stream_id,
            self.conn.ns_id,
            NativeOp::WatchAck,
            NativeFlags::EOS,
            0,
        )?;
        self.conn.set_read_timeout(Some(Duration::from_secs(5)))?;
        loop {
            let (hdr, frame_len) = self.conn.recv_frame()?;
            let body = self.conn.rx_payload(frame_len);
            if hdr.op == NativeOp::OkAck as u8 {
                return Ok(());
            }
            if hdr.op == NativeOp::WatchEvent as u8 {
                if (hdr.flags & NativeFlags::GAP) != 0 {
                    self.pending
                        .push_back(WatchFrame::Gap(WireWatchGap::decode(body)?));
                } else {
                    self.pending
                        .push_back(WatchFrame::Event(WireWatchEvent::decode(body)?));
                }
                continue;
            }
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_server_error(body));
            }
            if hdr.op == NativeOp::WatchClose as u8 {
                self.closed = true;
                return Err(ZenonError::AuthFailed("watch stream revoked".into()));
            }
        }
    }

    pub fn close(mut self) {
        if !self.closed {
            let _ = self.conn.send_frame(
                self.stream_id,
                self.conn.ns_id,
                NativeOp::WatchClose,
                NativeFlags::EOS,
                0,
                &[],
            );
            self.closed = true;
        }
        self.conn.close();
    }
}

pub struct ListenStream {
    conn: ZenonConn,
    stream_id: u32,
    channel_hash: u64,
    closed: bool,
}

impl ListenStream {
    pub(crate) fn open(mut conn: ZenonConn, channel: &str, group: Option<&str>) -> Result<Self> {
        if channel.is_empty() || channel.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg("invalid listen channel".into()));
        }
        let mode = match group {
            Some(g) if !g.is_empty() => NotifyDeliveryMode::Group(ClientNodeId::new(g)?),
            _ => NotifyDeliveryMode::Broadcast,
        };
        let req = WireListenOpen {
            channel: channel.to_owned(),
            mode,
        };
        conn.payload_scratch.clear();
        req.encode_into(&mut conn.payload_scratch);
        let stream_id = conn.alloc_stream_id();
        conn.send_scratch(
            stream_id,
            conn.ns_id,
            NativeOp::ListenOpen,
            NativeFlags::EOS,
            0,
        )?;
        let (hdr, frame_len) = conn.recv_frame()?;
        let body = conn.rx_payload(frame_len);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for ListenOpen, got op {}",
                hdr.op
            )));
        }
        let ack = OkAckPayload::decode(body)?;
        Ok(Self {
            conn,
            stream_id,
            channel_hash: ack.rows_affected,
            closed: false,
        })
    }

    #[inline]
    pub fn channel_hash(&self) -> u64 {
        self.channel_hash
    }

    #[inline]
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn next_notify(&mut self, timeout: Option<Duration>) -> Result<Option<NotifyFrame>> {
        if self.closed {
            return Ok(Some(NotifyFrame::Closed));
        }
        loop {
            let Some((hdr, frame_len)) = self.conn.try_recv_frame(timeout)? else {
                if !self.conn.is_healthy() {
                    self.closed = true;
                    return Ok(Some(NotifyFrame::Closed));
                }
                return Ok(None);
            };
            let body = self.conn.rx_payload(frame_len);
            if hdr.op == NativeOp::NotifyPush as u8 {
                return Ok(Some(NotifyFrame::Push(WireNotifyPush::decode(body)?)));
            }
            if hdr.op == NativeOp::ListenClose as u8 {
                self.closed = true;
                if (hdr.flags & NativeFlags::ERROR) != 0 {
                    return Ok(Some(NotifyFrame::Revoked));
                }
                return Ok(Some(NotifyFrame::Closed));
            }
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_server_error(body));
            }
        }
    }

    pub fn close(mut self) {
        if !self.closed {
            let _ = self.conn.send_frame(
                self.stream_id,
                self.conn.ns_id,
                NativeOp::ListenClose,
                NativeFlags::EOS,
                0,
                &[],
            );
            self.closed = true;
        }
        self.conn.close();
    }
}
