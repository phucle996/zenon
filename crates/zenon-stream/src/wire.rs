use zenon_core::{BucketId, Lsn, Result, TableId, ZenonError};

use crate::identity::ProducerId;
use crate::notify::NotifyDeliveryMode;
use crate::tap::CommitOpKind;
use crate::watch::{WatchDeliveryMode, WatchGranularity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireWatchOpen {
    pub table_name: String,
    pub mode: WatchDeliveryMode,
    pub granularity: WatchGranularity,
    pub resume_from_lsn: Option<u64>,
}

impl WireWatchOpen {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let gran_byte = match self.granularity {
            WatchGranularity::Coalesced => 0u8,
            WatchGranularity::OrderedDelta => 1u8,
        };
        let has_resume = u8::from(self.resume_from_lsn.is_some());
        let (mode_byte, group_bytes): (u8, &[u8]) = match &self.mode {
            WatchDeliveryMode::Broadcast => (0, &[]),
            WatchDeliveryMode::Group(g) => (1, g.as_bytes()),
        };
        out.extend_from_slice(&(self.table_name.len() as u16).to_le_bytes());
        out.push(mode_byte);
        out.push(gran_byte);
        out.push(has_resume);
        out.push(group_bytes.len() as u8);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.resume_from_lsn.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(self.table_name.as_bytes());
        out.extend_from_slice(group_bytes);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 16 {
            return Err(ZenonError::WireProtocol(
                "truncated WatchOpen payload".into(),
            ));
        }
        let tlen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let mode_byte = buf[2];
        let granularity = match buf[3] {
            0 => WatchGranularity::Coalesced,
            1 => WatchGranularity::OrderedDelta,
            other => {
                return Err(ZenonError::WireProtocol(format!(
                    "invalid watch granularity {other}"
                )));
            }
        };
        let has_resume = buf[4] != 0;
        let glen = buf[5] as usize;
        if tlen == 0 || buf.len() != 16 + tlen + glen {
            return Err(ZenonError::WireProtocol("invalid WatchOpen length".into()));
        }
        let lsn_raw = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let table_name = std::str::from_utf8(&buf[16..16 + tlen])
            .map_err(|_| ZenonError::WireProtocol("invalid utf8 watch table_name".into()))?
            .to_owned();
        let mode = match mode_byte {
            0 => WatchDeliveryMode::Broadcast,
            1 => {
                let s = std::str::from_utf8(&buf[16 + tlen..16 + tlen + glen])
                    .map_err(|_| ZenonError::WireProtocol("invalid utf8 watch group".into()))?;
                WatchDeliveryMode::Group(ProducerId::new(s)?)
            }
            other => {
                return Err(ZenonError::WireProtocol(format!(
                    "invalid watch mode {other}"
                )));
            }
        };
        Ok(Self {
            table_name,
            mode,
            granularity,
            resume_from_lsn: has_resume.then_some(lsn_raw),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireWatchAck {
    pub table_id: TableId,
    pub mode: WatchDeliveryMode,
    pub lsn: u64,
}

impl WireWatchAck {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.table_id.0.to_le_bytes());
        let (mode_byte, g_bytes): (u8, &[u8]) = match &self.mode {
            WatchDeliveryMode::Broadcast => (0, &[]),
            WatchDeliveryMode::Group(g) => (1, g.as_bytes()),
        };
        out.push(mode_byte);
        out.push(g_bytes.len() as u8);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.lsn.to_le_bytes());
        out.extend_from_slice(g_bytes);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 16 {
            return Err(ZenonError::WireProtocol(
                "truncated WatchAck payload".into(),
            ));
        }
        let table_id = TableId(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
        let mode_byte = buf[4];
        let glen = buf[5] as usize;
        if buf.len() != 16 + glen {
            return Err(ZenonError::WireProtocol("invalid WatchAck length".into()));
        }
        let lsn = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let mode = match mode_byte {
            0 => WatchDeliveryMode::Broadcast,
            1 => {
                let s = std::str::from_utf8(&buf[16..16 + glen])
                    .map_err(|_| ZenonError::WireProtocol("invalid utf8 watch group".into()))?;
                WatchDeliveryMode::Group(ProducerId::new(s)?)
            }
            other => {
                return Err(ZenonError::WireProtocol(format!(
                    "invalid watch ack mode {other}"
                )));
            }
        };
        Ok(Self {
            table_id,
            mode,
            lsn,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireWatchEvent {
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub lsn: Lsn,
    pub hlc_ts: u64,
    pub op: CommitOpKind,
    pub coalesced_count: u32,
    pub producer: ProducerId,
}

impl WireWatchEvent {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let p_bytes = self.producer.as_bytes();
        out.reserve(28 + p_bytes.len());
        out.extend_from_slice(&self.table_id.0.to_le_bytes());
        out.extend_from_slice(&self.bucket_id.0.to_le_bytes());
        out.push(self.op as u8);
        out.push(p_bytes.len() as u8);
        out.extend_from_slice(&self.lsn.0.to_le_bytes());
        out.extend_from_slice(&self.hlc_ts.to_le_bytes());
        out.extend_from_slice(&self.coalesced_count.to_le_bytes());
        out.extend_from_slice(p_bytes);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 28 {
            return Err(ZenonError::WireProtocol(
                "truncated watch event payload".into(),
            ));
        }
        let table_id = TableId(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
        let bucket_id = BucketId(u16::from_le_bytes([buf[4], buf[5]]));
        let op = match buf[6] {
            1 => CommitOpKind::Insert,
            2 => CommitOpKind::Update,
            3 => CommitOpKind::Delete,
            other => {
                return Err(ZenonError::WireProtocol(format!(
                    "invalid watch op kind {other}"
                )));
            }
        };
        let plen = buf[7] as usize;
        if buf.len() != 28 + plen {
            return Err(ZenonError::WireProtocol(
                "invalid watch event length".into(),
            ));
        }
        let lsn = Lsn(u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]));
        let hlc_ts = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let coalesced_count = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let p_str = std::str::from_utf8(&buf[28..28 + plen])
            .map_err(|_| ZenonError::WireProtocol("invalid utf8 producer id".into()))?;
        let producer = ProducerId::new(p_str)?;
        Ok(Self {
            table_id,
            bucket_id,
            lsn,
            hlc_ts,
            op,
            coalesced_count,
            producer,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireWatchGap {
    pub table_id: TableId,
    pub missed_from_lsn: u64,
    pub resume_lsn: u64,
}

impl WireWatchGap {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.table_id.0.to_le_bytes());
        out.extend_from_slice(&self.missed_from_lsn.to_le_bytes());
        out.extend_from_slice(&self.resume_lsn.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != 20 {
            return Err(ZenonError::WireProtocol("invalid WatchGap length".into()));
        }
        Ok(Self {
            table_id: TableId(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])),
            missed_from_lsn: u64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
            resume_lsn: u64::from_le_bytes([
                buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
            ]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireListenOpen {
    pub channel: String,
    pub mode: NotifyDeliveryMode,
}

impl WireListenOpen {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let (mode_byte, g_bytes): (u8, &[u8]) = match &self.mode {
            NotifyDeliveryMode::Broadcast => (0, &[]),
            NotifyDeliveryMode::Group(g) => (1, g.as_bytes()),
        };
        out.push(mode_byte);
        out.push(g_bytes.len() as u8);
        out.extend_from_slice(&(self.channel.len() as u16).to_le_bytes());
        out.extend_from_slice(self.channel.as_bytes());
        out.extend_from_slice(g_bytes);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 4 {
            return Err(ZenonError::WireProtocol("truncated ListenOpen".into()));
        }
        let mode_byte = buf[0];
        let glen = buf[1] as usize;
        let clen = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        if buf.len() != 4 + clen + glen {
            return Err(ZenonError::WireProtocol("invalid ListenOpen length".into()));
        }
        let channel = std::str::from_utf8(&buf[4..4 + clen])
            .map_err(|_| ZenonError::WireProtocol("invalid utf8 channel".into()))?
            .to_owned();
        let mode = match mode_byte {
            0 => NotifyDeliveryMode::Broadcast,
            1 => {
                let s = std::str::from_utf8(&buf[4 + clen..4 + clen + glen])
                    .map_err(|_| ZenonError::WireProtocol("invalid utf8 notify group".into()))?;
                NotifyDeliveryMode::Group(ProducerId::new(s)?)
            }
            other => {
                return Err(ZenonError::WireProtocol(format!(
                    "invalid listen mode {other}"
                )));
            }
        };
        Ok(Self { channel, mode })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireNotifySend {
    pub channel: String,
    pub payload: Vec<u8>,
}

impl WireNotifySend {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.channel.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(self.channel.as_bytes());
        out.extend_from_slice(&self.payload);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 4 {
            return Err(ZenonError::WireProtocol("truncated NotifySend".into()));
        }
        let clen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let plen = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        if buf.len() != 4 + clen + plen {
            return Err(ZenonError::WireProtocol("invalid NotifySend length".into()));
        }
        let channel = std::str::from_utf8(&buf[4..4 + clen])
            .map_err(|_| ZenonError::WireProtocol("invalid utf8 channel".into()))?
            .to_owned();
        let payload = buf[4 + clen..4 + clen + plen].to_vec();
        Ok(Self { channel, payload })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireNotifyPush {
    pub channel_hash: u64,
    pub lsn: Lsn,
    pub hlc_ts: u64,
    pub producer: ProducerId,
    pub payload: Vec<u8>,
}

impl WireNotifyPush {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let p_bytes = self.producer.as_bytes();
        out.reserve(28 + p_bytes.len() + self.payload.len());
        out.extend_from_slice(&self.channel_hash.to_le_bytes());
        out.extend_from_slice(&self.lsn.0.to_le_bytes());
        out.extend_from_slice(&self.hlc_ts.to_le_bytes());
        out.push(p_bytes.len() as u8);
        out.push(0);
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(p_bytes);
        out.extend_from_slice(&self.payload);
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 28 {
            return Err(ZenonError::WireProtocol("truncated NotifyPush".into()));
        }
        let channel_hash = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let lsn = Lsn(u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]));
        let hlc_ts = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let prod_len = buf[24] as usize;
        let pay_len = u16::from_le_bytes([buf[26], buf[27]]) as usize;
        if buf.len() != 28 + prod_len + pay_len {
            return Err(ZenonError::WireProtocol("invalid NotifyPush length".into()));
        }
        let p_str = std::str::from_utf8(&buf[28..28 + prod_len])
            .map_err(|_| ZenonError::WireProtocol("invalid utf8 producer".into()))?;
        let producer = ProducerId::new(p_str)?;
        let payload = buf[28 + prod_len..28 + prod_len + pay_len].to_vec();
        Ok(Self {
            channel_hash,
            lsn,
            hlc_ts,
            producer,
            payload,
        })
    }
}
