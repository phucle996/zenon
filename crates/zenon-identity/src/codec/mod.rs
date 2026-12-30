mod op;
mod snapshot;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use zenon_core::{Result, ZenonError, crc32c, fsync_dir};

use crate::auth::ScramCredentialRecord;
use crate::store::IdentitySnapshot;

pub use op::{IdentityOp, decode_identity_op, encode_identity_op};
pub use snapshot::{decode_snapshot_bin, encode_snapshot_bin};

pub const IDENTITY_MAGIC: [u8; 4] = *b"ZID1";
pub const IDENTITY_FORMAT_VERSION: u8 = 4;

pub(super) const SCRAM_BIN_LEN: usize = 16 + 4 + 32 + 32;

pub(super) struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline(always)]
    pub(super) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub(super) fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ZenonError::Corruption("identity binary offset overflow".into()))?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(ZenonError::Corruption("truncated identity binary".into()));
        };
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    pub(super) fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(super) fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(super) fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(super) fn read_opt_u32(&mut self) -> Result<Option<u32>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            _ => Err(ZenonError::Corruption(
                "invalid optional u32 discriminator".into(),
            )),
        }
    }

    pub(super) fn read_string(&mut self) -> Result<String> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| ZenonError::Corruption("invalid utf-8 in identity string".into()))
    }

    pub(super) fn read_scram(&mut self) -> Result<ScramCredentialRecord> {
        let salt_b = self.read_bytes(16)?;
        let iterations = self.read_u32()?;
        let stored_b = self.read_bytes(32)?;
        let server_b = self.read_bytes(32)?;
        let mut salt = [0u8; 16];
        let mut stored_key = [0u8; 32];
        let mut server_key = [0u8; 32];
        salt.copy_from_slice(salt_b);
        stored_key.copy_from_slice(stored_b);
        server_key.copy_from_slice(server_b);
        Ok(ScramCredentialRecord {
            salt,
            iterations,
            stored_key,
            server_key,
        })
    }

    pub(super) fn finish(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in identity binary".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn push_string(out: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&s.as_bytes()[..len as usize]);
}

pub(super) fn push_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        None => out.push(0),
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

pub(super) fn push_scram(out: &mut Vec<u8>, scram: &ScramCredentialRecord) {
    out.extend_from_slice(&scram.salt);
    out.extend_from_slice(&scram.iterations.to_le_bytes());
    out.extend_from_slice(&scram.stored_key);
    out.extend_from_slice(&scram.server_key);
}

pub(super) fn verify_and_strip_crc(bytes: &[u8], min_len: usize) -> Result<&[u8]> {
    if bytes.len() < min_len {
        return Err(ZenonError::Corruption("truncated identity payload".into()));
    }
    let split = bytes.len() - 4;
    let payload = &bytes[..split];
    let Some(crc_bytes) = bytes.last_chunk::<4>() else {
        return Err(ZenonError::Corruption("truncated identity checksum".into()));
    };
    let expected = u32::from_le_bytes(*crc_bytes);
    let actual = crc32c(payload);
    if actual != expected {
        return Err(ZenonError::Corruption(format!(
            "identity checksum mismatch: expected 0x{expected:08x}, got 0x{actual:08x}"
        )));
    }
    Ok(payload)
}

pub fn save_identity_file(path: &Path, snap: &IdentitySnapshot) -> Result<()> {
    let encoded = encode_snapshot_bin(snap);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = path.with_extension("bin.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
    }

    std::fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fsync_dir(parent)?;
    }
    Ok(())
}

pub fn load_identity_file(path: &Path) -> Result<IdentitySnapshot> {
    let raw = std::fs::read(path)?;
    decode_snapshot_bin(&raw)
}
