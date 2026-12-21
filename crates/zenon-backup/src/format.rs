use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{Context as Sha256Context, SHA256};
use zenon_core::{AlignedBuf, Result, SECTOR_SIZE, ZenonError, align_up, crc32c};

pub const ZBK_MAGIC: [u8; 4] = *b"ZBK1";
pub const ZBK_END_MAGIC: [u8; 8] = *b"ZBK1_END";
pub const ZBK_VERSION: u8 = 1;
pub const ZBK_HEADER_LEN: usize = 48;
pub const ZBK_FOOTER_LEN: usize = 64;

pub const ZBK_FLAG_ZSTD: u8 = 1 << 0;
pub const ZBK_FLAG_AES256GCM: u8 = 1 << 1;
pub const ZBK_FLAG_INCREMENTAL: u8 = 1 << 2;

const CHUNK_FRAME_MAGIC: [u8; 4] = *b"ZCHK";
const CHUNK_FRAME_HEADER_LEN: usize = 16;
const CHUNK_FRAME_CRC_LEN: usize = 4;
const INDEX_MAGIC: [u8; 4] = *b"ZIDX";
const INDEX_VERSION: u8 = 1;
const INDEX_HEADER_LEN: usize = 12;
const INDEX_CRC_LEN: usize = 4;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupChunkKind {
    Registry = 1,
    Identity = 2,
    ConfigLkg = 3,
    PaxManifest = 4,
    PaxSegment = 5,
    WalArchive = 6,
    BackupProfile = 7,
}

impl BackupChunkKind {
    #[inline]
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Registry),
            2 => Ok(Self::Identity),
            3 => Ok(Self::ConfigLkg),
            4 => Ok(Self::PaxManifest),
            5 => Ok(Self::PaxSegment),
            6 => Ok(Self::WalArchive),
            7 => Ok(Self::BackupProfile),
            _ => Err(ZenonError::Corruption("invalid backup chunk kind".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZbkHeader {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub backup_id: u64,
    pub base_backup_id: u64,
    pub created_at_ms: u64,
    pub checkpoint_lsn: u64,
    pub source_cores: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkIndexEntry {
    pub chunk_id: u32,
    pub ns_id: u32,
    pub kind: BackupChunkKind,
    pub part_index: u32,
    pub part_count: u32,
    pub file_offset: u64,
    pub frame_len: u32,
    pub raw_len: u32,
    pub zstd_len: u32,
    pub cipher_len: u32,
    pub raw_sha256: [u8; 32],
    pub nonce: [u8; 12],
    pub rel_path: String,
    pub reused_from_base: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZbkFooter {
    pub index_offset: u64,
    pub index_len: u64,
    pub chunk_count: u32,
    pub master_sha256: [u8; 32],
    pub footer_crc32c: u32,
}

pub struct AlignedChunkSlab {
    buf: AlignedBuf,
}

impl AlignedChunkSlab {
    pub fn new(min_bytes: usize) -> Self {
        let cap = align_up(min_bytes.max(SECTOR_SIZE), SECTOR_SIZE);
        Self {
            buf: AlignedBuf::new_zeroed(cap, SECTOR_SIZE),
        }
    }

    pub fn ensure_capacity(&mut self, needed: usize) {
        let required = align_up(needed.max(SECTOR_SIZE), SECTOR_SIZE);
        if required > self.buf.len() {
            self.buf = AlignedBuf::new_zeroed(required, SECTOR_SIZE);
        }
    }

    pub fn stage(&mut self, src: &[u8]) -> &[u8] {
        if src.is_empty() {
            return &[];
        }
        self.ensure_capacity(src.len());
        let written = nt_stage_backup_chunk_asm(&mut self.buf, src);
        &self.buf[..written]
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn stream_chunk_nt_avx2(dst: *mut u8, src: *const u8, len: usize) {
    use std::arch::x86_64::{__m256i, _mm_sfence, _mm256_loadu_si256, _mm256_stream_si256};

    let mut offset = 0usize;
    while offset + 128 <= len {
        // SAFETY: offset + 128 <= len and dst is 64-byte aligned.
        unsafe {
            let v0 = _mm256_loadu_si256(src.add(offset).cast::<__m256i>());
            let v1 = _mm256_loadu_si256(src.add(offset + 32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(src.add(offset + 64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(src.add(offset + 96).cast::<__m256i>());
            _mm256_stream_si256(dst.add(offset).cast::<__m256i>(), v0);
            _mm256_stream_si256(dst.add(offset + 32).cast::<__m256i>(), v1);
            _mm256_stream_si256(dst.add(offset + 64).cast::<__m256i>(), v2);
            _mm256_stream_si256(dst.add(offset + 96).cast::<__m256i>(), v3);
        }
        offset += 128;
    }
    while offset + 32 <= len {
        // SAFETY: offset + 32 <= len and dst + offset is 32-byte aligned.
        unsafe {
            let v = _mm256_loadu_si256(src.add(offset).cast::<__m256i>());
            _mm256_stream_si256(dst.add(offset).cast::<__m256i>(), v);
        }
        offset += 32;
    }
    if offset < len {
        // SAFETY: remaining tail < 32 bytes fits within both src and dst slices.
        unsafe {
            std::ptr::copy_nonoverlapping(src.add(offset), dst.add(offset), len - offset);
        }
    }
    _mm_sfence();
}

#[inline(never)]
pub fn nt_stage_backup_chunk_asm(dst_64b_aligned: &mut [u8], src: &[u8]) -> usize {
    if src.is_empty() {
        return 0;
    }
    assert!(dst_64b_aligned.len() >= src.len());
    assert!((dst_64b_aligned.as_ptr() as usize).is_multiple_of(64));

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: dst_64b_aligned covers src.len(), is 64B-aligned, AVX2 is enabled at compile time.
        unsafe {
            stream_chunk_nt_avx2(dst_64b_aligned.as_mut_ptr(), src.as_ptr(), src.len());
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: dst_64b_aligned covers src.len(), is 64B-aligned, runtime check confirmed AVX2.
            unsafe {
                stream_chunk_nt_avx2(dst_64b_aligned.as_mut_ptr(), src.as_ptr(), src.len());
            }
        } else {
            dst_64b_aligned[..src.len()].copy_from_slice(src);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        dst_64b_aligned[..src.len()].copy_from_slice(src);
    }
    src.len()
}

#[inline(never)]
pub fn zbk_parse_footer_asm(footer: &[u8; ZBK_FOOTER_LEN]) -> Option<(u64, u64, u32)> {
    if footer[0..8] != ZBK_END_MAGIC {
        return None;
    }
    let stored_crc = u32::from_le_bytes([footer[60], footer[61], footer[62], footer[63]]);
    if crc32c(&footer[0..60]) != stored_crc {
        return None;
    }
    let index_offset = u64::from_le_bytes([
        footer[8], footer[9], footer[10], footer[11], footer[12], footer[13], footer[14],
        footer[15],
    ]);
    let index_len = u64::from_le_bytes([
        footer[16], footer[17], footer[18], footer[19], footer[20], footer[21], footer[22],
        footer[23],
    ]);
    let chunk_count = u32::from_le_bytes([footer[24], footer[25], footer[26], footer[27]]);
    Some((index_offset, index_len, chunk_count))
}

#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(data);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn encode_header(header: &ZbkHeader) -> [u8; ZBK_HEADER_LEN] {
    let mut out = [0u8; ZBK_HEADER_LEN];
    out[0..4].copy_from_slice(&header.magic);
    out[4] = header.version;
    out[5] = header.flags;
    out[6..8].copy_from_slice(&header.source_cores.to_le_bytes());
    out[8..16].copy_from_slice(&header.backup_id.to_le_bytes());
    out[16..24].copy_from_slice(&header.base_backup_id.to_le_bytes());
    out[24..32].copy_from_slice(&header.created_at_ms.to_le_bytes());
    out[32..40].copy_from_slice(&header.checkpoint_lsn.to_le_bytes());
    let crc = crc32c(&out[0..40]);
    out[40..44].copy_from_slice(&crc.to_le_bytes());
    out[44..48].copy_from_slice(&0u32.to_le_bytes());
    out
}

pub fn decode_header(bytes: &[u8]) -> Result<ZbkHeader> {
    if bytes.len() < ZBK_HEADER_LEN {
        return Err(ZenonError::Corruption("truncated ZBK1 header".into()));
    }
    if bytes[0..4] != ZBK_MAGIC {
        return Err(ZenonError::Corruption("invalid ZBK1 magic".into()));
    }
    if bytes[4] != ZBK_VERSION {
        return Err(ZenonError::Corruption("unsupported ZBK1 version".into()));
    }
    let reserved = u32::from_le_bytes(bytes[44..48].try_into().unwrap());
    if reserved != 0 {
        return Err(ZenonError::Corruption(
            "non-zero ZBK1 header reserved field".into(),
        ));
    }
    let stored_crc = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
    if crc32c(&bytes[0..40]) != stored_crc {
        return Err(ZenonError::Corruption("ZBK1 header crc32c mismatch".into()));
    }
    Ok(ZbkHeader {
        magic: ZBK_MAGIC,
        version: bytes[4],
        flags: bytes[5],
        source_cores: u16::from_le_bytes(bytes[6..8].try_into().unwrap()),
        backup_id: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        base_backup_id: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        created_at_ms: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        checkpoint_lsn: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
    })
}

pub fn compute_master_sha256(header_bytes: &[u8; ZBK_HEADER_LEN], index_bytes: &[u8]) -> [u8; 32] {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(header_bytes);
    ctx.update(index_bytes);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn encode_footer(
    index_offset: u64,
    index_len: u64,
    chunk_count: u32,
    master_sha256: [u8; 32],
) -> ([u8; ZBK_FOOTER_LEN], ZbkFooter) {
    let mut out = [0u8; ZBK_FOOTER_LEN];
    out[0..8].copy_from_slice(&ZBK_END_MAGIC);
    out[8..16].copy_from_slice(&index_offset.to_le_bytes());
    out[16..24].copy_from_slice(&index_len.to_le_bytes());
    out[24..28].copy_from_slice(&chunk_count.to_le_bytes());
    out[28..60].copy_from_slice(&master_sha256);
    let footer_crc32c = crc32c(&out[0..60]);
    out[60..64].copy_from_slice(&footer_crc32c.to_le_bytes());
    (
        out,
        ZbkFooter {
            index_offset,
            index_len,
            chunk_count,
            master_sha256,
            footer_crc32c,
        },
    )
}

pub fn decode_footer(bytes: &[u8]) -> Result<ZbkFooter> {
    if bytes.len() != ZBK_FOOTER_LEN {
        return Err(ZenonError::Corruption("invalid ZBK1 footer length".into()));
    }
    let arr: &[u8; ZBK_FOOTER_LEN] = bytes.try_into().unwrap();
    let Some((index_offset, index_len, chunk_count)) = zbk_parse_footer_asm(arr) else {
        return Err(ZenonError::Corruption(
            "invalid ZBK1 footer magic or crc32c".into(),
        ));
    };
    let mut master_sha256 = [0u8; 32];
    master_sha256.copy_from_slice(&arr[28..60]);
    let footer_crc32c = u32::from_le_bytes(arr[60..64].try_into().unwrap());
    Ok(ZbkFooter {
        index_offset,
        index_len,
        chunk_count,
        master_sha256,
        footer_crc32c,
    })
}

pub fn encode_chunk_index(entries: &[ChunkIndexEntry]) -> Result<Vec<u8>> {
    let count = u32::try_from(entries.len())
        .map_err(|_| ZenonError::InvalidArg("chunk index count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(INDEX_HEADER_LEN + entries.len() * 128 + INDEX_CRC_LEN);
    out.extend_from_slice(&INDEX_MAGIC);
    out.push(INDEX_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&count.to_le_bytes());

    for entry in entries {
        let path_len = u16::try_from(entry.rel_path.len())
            .map_err(|_| ZenonError::InvalidArg("chunk rel_path exceeds u16::MAX".into()))?;
        out.extend_from_slice(&entry.chunk_id.to_le_bytes());
        out.extend_from_slice(&entry.ns_id.to_le_bytes());
        out.push(entry.kind as u8);
        out.push(u8::from(entry.reused_from_base));
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(&entry.part_index.to_le_bytes());
        out.extend_from_slice(&entry.part_count.to_le_bytes());
        out.extend_from_slice(&entry.file_offset.to_le_bytes());
        out.extend_from_slice(&entry.frame_len.to_le_bytes());
        out.extend_from_slice(&entry.raw_len.to_le_bytes());
        out.extend_from_slice(&entry.zstd_len.to_le_bytes());
        out.extend_from_slice(&entry.cipher_len.to_le_bytes());
        out.extend_from_slice(&entry.raw_sha256);
        out.extend_from_slice(&entry.nonce);
        out.extend_from_slice(entry.rel_path.as_bytes());
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

pub fn decode_chunk_index(bytes: &[u8]) -> Result<Vec<ChunkIndexEntry>> {
    if bytes.len() < INDEX_HEADER_LEN + INDEX_CRC_LEN {
        return Err(ZenonError::Corruption("truncated ZBK1 chunk index".into()));
    }
    if bytes[0..4] != INDEX_MAGIC {
        return Err(ZenonError::Corruption(
            "invalid ZBK1 chunk index magic".into(),
        ));
    }
    if bytes[4] != INDEX_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported ZBK1 chunk index version".into(),
        ));
    }
    if bytes[5..8] != [0u8; 3] {
        return Err(ZenonError::Corruption(
            "non-zero ZBK1 chunk index reserved bytes".into(),
        ));
    }
    let body_end = bytes.len() - INDEX_CRC_LEN;
    let stored_crc = u32::from_le_bytes(bytes[body_end..].try_into().unwrap());
    if crc32c(&bytes[..body_end]) != stored_crc {
        return Err(ZenonError::Corruption(
            "ZBK1 chunk index crc32c mismatch".into(),
        ));
    }

    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let body = &bytes[..body_end];
    let mut pos = INDEX_HEADER_LEN;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let fixed = take(body, &mut pos, 88)?;
        let chunk_id = u32::from_le_bytes(fixed[0..4].try_into().unwrap());
        let ns_id = u32::from_le_bytes(fixed[4..8].try_into().unwrap());
        let kind = BackupChunkKind::from_u8(fixed[8])?;
        let reused_from_base = match fixed[9] {
            0 => false,
            1 => true,
            _ => {
                return Err(ZenonError::Corruption(
                    "invalid reused_from_base flag in chunk index".into(),
                ));
            }
        };
        let path_len = u16::from_le_bytes(fixed[10..12].try_into().unwrap()) as usize;
        let part_index = u32::from_le_bytes(fixed[12..16].try_into().unwrap());
        let part_count = u32::from_le_bytes(fixed[16..20].try_into().unwrap());
        let file_offset = u64::from_le_bytes(fixed[20..28].try_into().unwrap());
        let frame_len = u32::from_le_bytes(fixed[28..32].try_into().unwrap());
        let raw_len = u32::from_le_bytes(fixed[32..36].try_into().unwrap());
        let zstd_len = u32::from_le_bytes(fixed[36..40].try_into().unwrap());
        let cipher_len = u32::from_le_bytes(fixed[40..44].try_into().unwrap());
        let mut raw_sha256 = [0u8; 32];
        raw_sha256.copy_from_slice(&fixed[44..76]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&fixed[76..88]);

        let path_bytes = take(body, &mut pos, path_len)?;
        let rel_path = String::from_utf8(path_bytes.to_vec())
            .map_err(|_| ZenonError::Corruption("invalid UTF-8 in chunk rel_path".into()))?;

        entries.push(ChunkIndexEntry {
            chunk_id,
            ns_id,
            kind,
            part_index,
            part_count,
            file_offset,
            frame_len,
            raw_len,
            zstd_len,
            cipher_len,
            raw_sha256,
            nonce,
            rel_path,
            reused_from_base,
        });
    }

    if pos != body.len() {
        return Err(ZenonError::Corruption(
            "trailing bytes in ZBK1 chunk index".into(),
        ));
    }
    Ok(entries)
}

#[inline]
fn derive_chunk_nonce(backup_id: u64, chunk_id: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&backup_id.to_le_bytes());
    nonce[8..12].copy_from_slice(&chunk_id.to_le_bytes());
    nonce
}

#[inline]
fn build_chunk_aad(
    backup_id: u64,
    chunk_id: u32,
    ns_id: u32,
    kind: BackupChunkKind,
    raw_len: u32,
) -> [u8; 21] {
    let mut aad = [0u8; 21];
    aad[0..8].copy_from_slice(&backup_id.to_le_bytes());
    aad[8..12].copy_from_slice(&chunk_id.to_le_bytes());
    aad[12..16].copy_from_slice(&ns_id.to_le_bytes());
    aad[16] = kind as u8;
    aad[17..21].copy_from_slice(&raw_len.to_le_bytes());
    aad
}

pub struct ChunkFrameSpec {
    pub chunk_id: u32,
    pub ns_id: u32,
    pub kind: BackupChunkKind,
    pub part_index: u32,
    pub part_count: u32,
    pub rel_path: String,
    pub zstd_level: i32,
    pub aead_key: Option<[u8; 32]>,
    pub backup_id: u64,
}

pub fn encode_chunk_frame(
    spec: ChunkFrameSpec,
    raw: &[u8],
    staging_slab: &mut AlignedChunkSlab,
) -> Result<(ChunkIndexEntry, Vec<u8>)> {
    let ChunkFrameSpec {
        chunk_id,
        ns_id,
        kind,
        part_index,
        part_count,
        rel_path,
        zstd_level,
        aead_key,
        backup_id,
    } = spec;
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| ZenonError::InvalidArg("chunk raw_len exceeds u32".into()))?;
    let raw_sha256 = sha256_bytes(raw);
    let mut payload = zstd::bulk::compress(raw, zstd_level)
        .map_err(|e| ZenonError::Io(std::io::Error::other(format!("zstd compress: {e}"))))?;
    let zstd_len = u32::try_from(payload.len())
        .map_err(|_| ZenonError::InvalidArg("chunk zstd_len exceeds u32".into()))?;

    let nonce = derive_chunk_nonce(backup_id, chunk_id);
    let mut flags = ZBK_FLAG_ZSTD;
    if let Some(key_bytes) = aead_key {
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| ZenonError::InvalidArg("invalid AES-256-GCM key".into()))?;
        let key = LessSafeKey::new(unbound);
        let aad = build_chunk_aad(backup_id, chunk_id, ns_id, kind, raw_len);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut payload,
        )
        .map_err(|_| ZenonError::Corruption("AES-256-GCM seal failed".into()))?;
        flags |= ZBK_FLAG_AES256GCM;
    }

    let cipher_len = u32::try_from(payload.len())
        .map_err(|_| ZenonError::InvalidArg("chunk cipher_len exceeds u32".into()))?;
    let frame_len_usize = CHUNK_FRAME_HEADER_LEN + payload.len() + CHUNK_FRAME_CRC_LEN;
    let frame_len = u32::try_from(frame_len_usize)
        .map_err(|_| ZenonError::InvalidArg("chunk frame_len exceeds u32".into()))?;

    let mut scratch = Vec::with_capacity(frame_len_usize);
    scratch.extend_from_slice(&CHUNK_FRAME_MAGIC);
    scratch.extend_from_slice(&chunk_id.to_le_bytes());
    scratch.extend_from_slice(&ns_id.to_le_bytes());
    scratch.push(kind as u8);
    scratch.push(flags);
    scratch.extend_from_slice(&0u16.to_le_bytes());
    scratch.extend_from_slice(&payload);
    let crc = crc32c(&scratch);
    scratch.extend_from_slice(&crc.to_le_bytes());

    let staged = staging_slab.stage(&scratch);
    let framed = staged.to_vec();

    let entry = ChunkIndexEntry {
        chunk_id,
        ns_id,
        kind,
        part_index,
        part_count,
        file_offset: 0,
        frame_len,
        raw_len,
        zstd_len,
        cipher_len,
        raw_sha256,
        nonce,
        rel_path,
        reused_from_base: false,
    };
    Ok((entry, framed))
}

pub fn decode_chunk_frame(
    frame_bytes: &[u8],
    entry: &ChunkIndexEntry,
    backup_id: u64,
    aead_key: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    if frame_bytes.len() != entry.frame_len as usize
        || frame_bytes.len() < CHUNK_FRAME_HEADER_LEN + CHUNK_FRAME_CRC_LEN
    {
        return Err(ZenonError::Corruption("invalid chunk frame length".into()));
    }
    if frame_bytes[0..4] != CHUNK_FRAME_MAGIC {
        return Err(ZenonError::Corruption("invalid chunk frame magic".into()));
    }
    let chunk_id = u32::from_le_bytes(frame_bytes[4..8].try_into().unwrap());
    let ns_id = u32::from_le_bytes(frame_bytes[8..12].try_into().unwrap());
    let kind = BackupChunkKind::from_u8(frame_bytes[12])?;
    let flags = frame_bytes[13];
    let reserved = u16::from_le_bytes(frame_bytes[14..16].try_into().unwrap());
    if reserved != 0 || chunk_id != entry.chunk_id || ns_id != entry.ns_id || kind != entry.kind {
        return Err(ZenonError::Corruption(
            "chunk frame header metadata mismatch".into(),
        ));
    }

    let crc_off = frame_bytes.len() - CHUNK_FRAME_CRC_LEN;
    let stored_crc = u32::from_le_bytes(frame_bytes[crc_off..].try_into().unwrap());
    if crc32c(&frame_bytes[..crc_off]) != stored_crc {
        return Err(ZenonError::Corruption("chunk frame crc32c mismatch".into()));
    }

    let payload_slice = &frame_bytes[CHUNK_FRAME_HEADER_LEN..crc_off];
    if payload_slice.len() != entry.cipher_len as usize {
        return Err(ZenonError::Corruption(
            "chunk frame payload length mismatch".into(),
        ));
    }

    let is_encrypted = (flags & ZBK_FLAG_AES256GCM) != 0;
    let mut work = payload_slice.to_vec();
    let zstd_slice: &[u8] = match (is_encrypted, aead_key) {
        (true, Some(key_bytes)) => {
            let expected_nonce = derive_chunk_nonce(backup_id, entry.chunk_id);
            if entry.nonce != expected_nonce {
                return Err(ZenonError::Corruption("chunk nonce mismatch".into()));
            }
            let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
                .map_err(|_| ZenonError::InvalidArg("invalid AES-256-GCM key".into()))?;
            let key = LessSafeKey::new(unbound);
            let aad = build_chunk_aad(
                backup_id,
                entry.chunk_id,
                entry.ns_id,
                entry.kind,
                entry.raw_len,
            );
            key.open_in_place(
                Nonce::assume_unique_for_key(entry.nonce),
                Aad::from(&aad),
                &mut work,
            )
            .map_err(|_| ZenonError::Corruption("chunk AEAD authentication failed".into()))?
        }
        (true, None) => {
            return Err(ZenonError::AuthFailed(
                "encrypted backup requires aead_key".into(),
            ));
        }
        (false, Some(_)) => {
            return Err(ZenonError::Corruption(
                "unexpected plaintext chunk when aead_key was required".into(),
            ));
        }
        (false, None) => &work,
    };

    if zstd_slice.len() != entry.zstd_len as usize {
        return Err(ZenonError::Corruption(
            "chunk zstd payload length mismatch".into(),
        ));
    }
    if (flags & ZBK_FLAG_ZSTD) == 0 {
        return Err(ZenonError::Corruption(
            "missing zstd flag in chunk frame".into(),
        ));
    }

    let raw = zstd::bulk::decompress(zstd_slice, (entry.raw_len as usize).max(1))
        .map_err(|e| ZenonError::Corruption(format!("chunk zstd decompress failed: {e}")))?;
    if raw.len() != entry.raw_len as usize {
        return Err(ZenonError::Corruption(
            "decompressed chunk raw_len mismatch".into(),
        ));
    }
    if sha256_bytes(&raw) != entry.raw_sha256 {
        return Err(ZenonError::Corruption("chunk raw SHA-256 mismatch".into()));
    }
    Ok(raw)
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let Some(end) = pos.checked_add(n) else {
        return Err(ZenonError::Corruption("index offset overflow".into()));
    };
    if end > buf.len() {
        return Err(ZenonError::Corruption("truncated ZBK1 chunk index".into()));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}
