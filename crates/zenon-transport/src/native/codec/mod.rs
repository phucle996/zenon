mod box_wire;
mod lock;
mod meta;
mod session;

use zenon_core::{Result, ZenonError};

pub use box_wire::{
    BoxAckReq, BoxEventPayload, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq,
};
pub use lock::{
    LockAcquireReq, LockCancelReq, LockEventPayload, LockEventStatus, LockReleaseReq,
};
pub use meta::{
    FetchMetadataReq, MetaBoxRoute, MetaNodeInfo, MetaShardInfo, MetaTableRoute,
    MetadataRespPayload,
};
pub use session::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    ErrorRespPayload, ExecPreparedReq, HELLO_CAP_PRODUCER_ID, HelloAck, HelloReq, OkAckPayload,
    PrepareAck, PrepareReq, TopologyHintPayload, decode_l4_auth_payload, encode_l4_auth_payload,
};

pub(super) fn encode_u16_str(s: &str, field: &str, out: &mut Vec<u8>) -> Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| ZenonError::InvalidArg(format!("{field} exceeds u16::MAX")))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

pub(super) fn decode_u16_str(buf: &[u8], cursor: &mut usize, field: &str) -> Result<String> {
    if *cursor + 2 > buf.len() {
        return Err(ZenonError::Corruption(format!("truncated {field} length")));
    }
    let len = u16::from_le_bytes([buf[*cursor], buf[*cursor + 1]]) as usize;
    *cursor += 2;
    if *cursor + len > buf.len() {
        return Err(ZenonError::Corruption(format!("truncated {field} bytes")));
    }
    let s = std::str::from_utf8(&buf[*cursor..*cursor + len])
        .map_err(|_| ZenonError::Corruption(format!("invalid UTF-8 in {field}")))?
        .to_owned();
    *cursor += len;
    Ok(s)
}

#[inline(always)]
pub(super) fn append_slices(out: &mut Vec<u8>, parts: &[&[u8]]) {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total == 0 {
        return;
    }
    out.reserve(total);
    let old_len = out.len();
    // SAFETY: `out.reserve(total)` guarantees `capacity - old_len >= total` (> 0) and a non-null
    // buffer pointer; `&mut Vec<u8>` guarantees `out` does not alias any slice in `parts`.
    unsafe {
        let mut dst = out.as_mut_ptr().add(old_len);
        for &p in parts {
            std::ptr::copy_nonoverlapping(p.as_ptr(), dst, p.len());
            dst = dst.add(p.len());
        }
        out.set_len(old_len + total);
    }
}
