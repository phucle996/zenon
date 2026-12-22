use std::io::{Read, Write};

use zenon_core::{Result, ZenonError, crc32c, crc32c_append};

pub const UDS_CTL_MAGIC: u32 = 0x5A43_544C;
pub const UDS_CTL_HEADER_SIZE: usize = 16;
pub const UDS_CTL_MAX_PAYLOAD: usize = 4 * 1024 * 1024;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtlOp {
    Ping = 1,
    Status = 2,
    Hardware = 3,
    Metrics = 4,
    Topology = 5,
    IdentityEpoch = 6,
    Seal = 7,
    Snapshot = 8,
    TransferLeader = 9,
    TlsReload = 10,
    TlsRevoke = 11,
    WalStats = 12,
    Shutdown = 13,
    Namespaces = 14,
    Backup = 15,
    BackupVerify = 16,
    NamespaceSnapshot = 17,
    RestoreNamespace = 18,
    SlowLog = 19,
}

impl CtlOp {
    #[inline(always)]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Ping),
            2 => Some(Self::Status),
            3 => Some(Self::Hardware),
            4 => Some(Self::Metrics),
            5 => Some(Self::Topology),
            6 => Some(Self::IdentityEpoch),
            7 => Some(Self::Seal),
            8 => Some(Self::Snapshot),
            9 => Some(Self::TransferLeader),
            10 => Some(Self::TlsReload),
            11 => Some(Self::TlsRevoke),
            12 => Some(Self::WalStats),
            13 => Some(Self::Shutdown),
            14 => Some(Self::Namespaces),
            15 => Some(Self::Backup),
            16 => Some(Self::BackupVerify),
            17 => Some(Self::NamespaceSnapshot),
            18 => Some(Self::RestoreNamespace),
            19 => Some(Self::SlowLog),
            _ => None,
        }
    }

    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Status => "status",
            Self::Hardware => "hardware",
            Self::Metrics => "metrics",
            Self::Topology => "topology",
            Self::IdentityEpoch => "identity-epoch",
            Self::Seal => "seal",
            Self::Snapshot => "snapshot",
            Self::TransferLeader => "transfer-leader",
            Self::TlsReload => "tls-reload",
            Self::TlsRevoke => "tls-revoke",
            Self::WalStats => "wal-stats",
            Self::Shutdown => "shutdown",
            Self::Namespaces => "namespaces",
            Self::Backup => "backup",
            Self::BackupVerify => "backup-verify",
            Self::NamespaceSnapshot => "namespace-snapshot",
            Self::RestoreNamespace => "restore-namespace",
            Self::SlowLog => "slowlog",
        }
    }
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtlStatus {
    Ok = 0,
    InvalidArg = 1,
    Unauthorized = 2,
    NotFound = 3,
    InternalError = 4,
    Unsupported = 5,
}

impl CtlStatus {
    #[inline(always)]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidArg),
            2 => Some(Self::Unauthorized),
            3 => Some(Self::NotFound),
            4 => Some(Self::InternalError),
            5 => Some(Self::Unsupported),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtlFrameHeader {
    pub op: CtlOp,
    pub status: CtlStatus,
    pub payload_len: u32,
    pub crc32c: u32,
}

#[inline(never)]
pub fn encode_ctl_frame(
    op: CtlOp,
    status: CtlStatus,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if payload.len() > UDS_CTL_MAX_PAYLOAD {
        return Err(ZenonError::InvalidArg(format!(
            "uds ctl payload {} exceeds max {}",
            payload.len(),
            UDS_CTL_MAX_PAYLOAD
        )));
    }
    let mut hdr = [0u8; UDS_CTL_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&UDS_CTL_MAGIC.to_le_bytes());
    hdr[4..6].copy_from_slice(&(op as u16).to_le_bytes());
    hdr[6..8].copy_from_slice(&(status as u16).to_le_bytes());
    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let csum = crc32c_append(crc32c(&hdr[0..12]), payload);
    hdr[12..16].copy_from_slice(&csum.to_le_bytes());

    out.clear();
    out.reserve(UDS_CTL_HEADER_SIZE + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(())
}

#[inline(never)]
pub fn decode_ctl_frame(buf: &[u8]) -> Result<(CtlFrameHeader, &[u8])> {
    if buf.len() < UDS_CTL_HEADER_SIZE {
        return Err(ZenonError::Corruption(format!(
            "truncated uds ctl header: {} bytes",
            buf.len()
        )));
    }
    let (hdr, expected_crc) = parse_ctl_header(&buf[..UDS_CTL_HEADER_SIZE])?;
    let frame_len = UDS_CTL_HEADER_SIZE + hdr.payload_len as usize;
    if buf.len() < frame_len {
        return Err(ZenonError::Corruption(format!(
            "truncated uds ctl payload: need {frame_len}, got {}",
            buf.len()
        )));
    }
    let payload = &buf[UDS_CTL_HEADER_SIZE..frame_len];
    let actual_crc = crc32c_append(crc32c(&buf[0..12]), payload);
    if actual_crc != expected_crc {
        return Err(ZenonError::Corruption(format!(
            "uds ctl crc32c mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}"
        )));
    }
    Ok((hdr, payload))
}

pub fn write_ctl_frame<W: Write>(
    w: &mut W,
    op: CtlOp,
    status: CtlStatus,
    payload: &[u8],
    scratch: &mut Vec<u8>,
) -> Result<()> {
    encode_ctl_frame(op, status, payload, scratch)?;
    w.write_all(scratch)?;
    w.flush()?;
    Ok(())
}

pub fn read_ctl_frame<R: Read>(r: &mut R, out_payload: &mut Vec<u8>) -> Result<CtlFrameHeader> {
    let mut raw_hdr = [0u8; UDS_CTL_HEADER_SIZE];
    r.read_exact(&mut raw_hdr)?;
    let (hdr, expected_crc) = parse_ctl_header(&raw_hdr)?;

    out_payload.clear();
    let payload_len = hdr.payload_len as usize;
    if payload_len > 0 {
        out_payload.resize(payload_len, 0);
        r.read_exact(out_payload)?;
    }

    let actual_crc = crc32c_append(crc32c(&raw_hdr[0..12]), out_payload);
    if actual_crc != expected_crc {
        out_payload.clear();
        return Err(ZenonError::Corruption(format!(
            "uds ctl crc32c mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}"
        )));
    }
    Ok(hdr)
}

#[inline]
fn parse_ctl_header(raw: &[u8]) -> Result<(CtlFrameHeader, u32)> {
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if magic != UDS_CTL_MAGIC {
        return Err(ZenonError::Corruption(format!(
            "invalid uds ctl magic: 0x{magic:08X}"
        )));
    }
    let op_raw = u16::from_le_bytes([raw[4], raw[5]]);
    let op = CtlOp::from_u16(op_raw)
        .ok_or_else(|| ZenonError::Corruption(format!("invalid uds ctl op: {op_raw}")))?;
    let status_raw = u16::from_le_bytes([raw[6], raw[7]]);
    let status = CtlStatus::from_u16(status_raw)
        .ok_or_else(|| ZenonError::Corruption(format!("invalid uds ctl status: {status_raw}")))?;
    let payload_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if (payload_len as usize) > UDS_CTL_MAX_PAYLOAD {
        return Err(ZenonError::Corruption(format!(
            "uds ctl payload_len {payload_len} exceeds max {UDS_CTL_MAX_PAYLOAD}"
        )));
    }
    let crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    Ok((
        CtlFrameHeader {
            op,
            status,
            payload_len,
            crc32c: crc,
        },
        crc,
    ))
}
