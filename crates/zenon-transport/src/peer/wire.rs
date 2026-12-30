use zenon_core::{NodeId, Result, ZenonError, crc32c, crc32c_append};

pub const PEER_FRAME_MAGIC: u32 = 0x5A43_4C55;
pub const PEER_FRAME_VERSION: u8 = 1;
pub const PEER_FRAME_HEADER_SIZE: usize = 16;
pub const MAX_PEER_FRAME_PAYLOAD: usize = 64 * 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerLaneKind {
    Control = 0,
    Bulk = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PeerMsgType {
    AuthHello = 1,
    RaftMsg = 2,
    ColdPaxSnapshot = 3,
    TopologyPush = 4,
    SyncChunk = 5,
    SyncCredit = 6,
    RdmaExchange = 7,
}

impl PeerMsgType {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::AuthHello),
            2 => Some(Self::RaftMsg),
            3 => Some(Self::ColdPaxSnapshot),
            4 => Some(Self::TopologyPush),
            5 => Some(Self::SyncChunk),
            6 => Some(Self::SyncCredit),
            7 => Some(Self::RdmaExchange),
            _ => None,
        }
    }

    #[inline(always)]
    pub const fn lane_kind(self) -> PeerLaneKind {
        match self {
            Self::ColdPaxSnapshot | Self::SyncChunk => PeerLaneKind::Bulk,
            Self::AuthHello
            | Self::RaftMsg
            | Self::TopologyPush
            | Self::SyncCredit
            | Self::RdmaExchange => PeerLaneKind::Control,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerFrameHeader {
    pub version: u8,
    pub msg_type: PeerMsgType,
    pub from_node: NodeId,
    pub payload_len: u32,
    pub crc32c: u32,
}

pub fn encode_peer_frame(
    msg_type: PeerMsgType,
    from_node: NodeId,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if from_node.0 > u16::MAX as u32 {
        return Err(ZenonError::InvalidArg(
            "from_node exceeds u16 wire frame limit".into(),
        ));
    }
    if payload.len() > MAX_PEER_FRAME_PAYLOAD {
        return Err(ZenonError::InvalidArg(
            "peer frame payload exceeds limit".into(),
        ));
    }
    let mut hdr = [0u8; PEER_FRAME_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&PEER_FRAME_MAGIC.to_le_bytes());
    hdr[4] = PEER_FRAME_VERSION;
    hdr[5] = msg_type as u8;
    hdr[6..8].copy_from_slice(&(from_node.0 as u16).to_le_bytes());
    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let crc = crc32c_append(crc32c(&hdr[0..12]), payload);
    hdr[12..16].copy_from_slice(&crc.to_le_bytes());
    out.clear();
    out.reserve(PEER_FRAME_HEADER_SIZE + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(())
}

pub fn decode_peer_frame(buf: &[u8]) -> Result<(PeerFrameHeader, &[u8], usize)> {
    match try_decode_peer_frame(buf)? {
        Some(decoded) => Ok(decoded),
        None => Err(ZenonError::WireProtocol("truncated peer frame".into())),
    }
}

#[inline]
pub fn try_decode_peer_frame(buf: &[u8]) -> Result<Option<(PeerFrameHeader, &[u8], usize)>> {
    if buf.len() < PEER_FRAME_HEADER_SIZE {
        return Ok(None);
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != PEER_FRAME_MAGIC {
        return Err(ZenonError::Corruption("invalid peer frame magic".into()));
    }
    let version = buf[4];
    if version != PEER_FRAME_VERSION {
        return Err(ZenonError::WireProtocol(
            "unsupported peer frame version".into(),
        ));
    }
    let Some(msg_type) = PeerMsgType::from_u8(buf[5]) else {
        return Err(ZenonError::WireProtocol(
            "unknown peer frame msg_type".into(),
        ));
    };
    let from_raw = u16::from_le_bytes([buf[6], buf[7]]);
    let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    if payload_len > MAX_PEER_FRAME_PAYLOAD {
        return Err(ZenonError::WireProtocol(
            "peer frame payload exceeds maximum".into(),
        ));
    }
    let stored_crc = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let total_len = PEER_FRAME_HEADER_SIZE + payload_len;
    if buf.len() < total_len {
        return Ok(None);
    }
    let payload = &buf[PEER_FRAME_HEADER_SIZE..total_len];
    let calc_crc = crc32c_append(crc32c(&buf[0..12]), payload);
    if calc_crc != stored_crc {
        return Err(ZenonError::Corruption("peer frame crc32c mismatch".into()));
    }
    let hdr = PeerFrameHeader {
        version,
        msg_type,
        from_node: NodeId(from_raw as u32),
        payload_len: payload_len as u32,
        crc32c: stored_crc,
    };
    Ok(Some((hdr, payload, total_len)))
}
