use std::ffi::CString;
use std::io::{ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use hashbrown::HashSet;
use zenon_core::{
    AlignedBuf, Lsn, PageId, Result, SECTOR_SIZE, TableId, TabletId, TxId, ZenonError, align_up,
    crc32c,
};

use crate::pax::{
    ColdPaxPage, ColdPaxTablet, PaxColumn, read_bloom, read_pre_agg, read_zone_map, write_bloom,
    write_pre_agg, write_zone_map,
};

pub const PAX_FILE_MAGIC: u32 = 0x5A50_5831;
pub const PAX_FILE_VERSION: u8 = 1;

pub const MANIFEST_MAGIC: u32 = 0x5A4D_4E31;
pub const MANIFEST_VERSION: u8 = 1;

const PAX_HEADER_BYTES: usize = 28;
const MANIFEST_HEADER_BYTES: usize = 32;
const MANIFEST_ENTRY_BYTES: usize = 40;
const CRC_BYTES: usize = 4;
const ZONE_MAP_BYTES: usize = 75;
const BLOOM_BYTES: usize = 64;
const PRE_AGG_BYTES: usize = 74;

const MANIFEST_A_NAME: &str = "manifest_a.bin";
const MANIFEST_B_NAME: &str = "manifest_b.bin";
const PAX_FILE_PREFIX: &str = "pax_";
const PAX_FILE_SUFFIX: &str = ".pax";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaxManifestEntry {
    pub table_id: TableId,
    pub tablet_id: TabletId,
    pub pax_file_id: u64,
    pub file_bytes: u64,
    pub row_count: u64,
    pub file_crc32c: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaxManifest {
    pub manifest_gen: u64,
    pub checkpoint_lsn: Lsn,
    pub entries: Vec<PaxManifestEntry>,
}

pub fn encode_cold_pax_tablet(tablet: &ColdPaxTablet, table_id: TableId) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(estimate_tablet_bytes(tablet));
    out.extend_from_slice(&PAX_FILE_MAGIC.to_le_bytes());
    out.push(PAX_FILE_VERSION);
    out.push(u8::from(tablet.all_visible));
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(&table_id.0.to_le_bytes());
    out.extend_from_slice(&tablet.tablet_id.0.to_le_bytes());
    out.extend_from_slice(&(tablet.total_rows as u64).to_le_bytes());

    write_len_bytes(&mut out, &tablet.min_key)?;
    write_len_bytes(&mut out, &tablet.max_key)?;

    write_u32_len(&mut out, tablet.tablet_zone_maps.len())?;
    for zm in &tablet.tablet_zone_maps {
        write_zone_map(&mut out, zm);
    }

    write_u32_len(&mut out, tablet.tablet_pre_aggregates.len())?;
    for agg in &tablet.tablet_pre_aggregates {
        write_pre_agg(&mut out, agg);
    }

    write_u32_len(&mut out, tablet.pages.len())?;
    for page in &tablet.pages {
        out.extend_from_slice(&page.page_id.0.to_le_bytes());
        write_u32_len(&mut out, page.row_count)?;
        out.push(u8::from(page.all_visible));
        write_len_bytes(&mut out, &page.min_pk)?;
        write_len_bytes(&mut out, &page.max_pk)?;

        write_u32_len(&mut out, page.pk_keys.len())?;
        for k in &page.pk_keys {
            write_len_bytes(&mut out, k)?;
        }

        write_u32_len(&mut out, page.row_tx_ids.len())?;
        for tx in &page.row_tx_ids {
            out.extend_from_slice(&tx.0.to_le_bytes());
        }

        write_bloom(&mut out, &page.pk_bloom);

        write_u32_len(&mut out, page.columns.len())?;
        for col in &page.columns {
            col.encode_into(&mut out);
        }

        write_u32_len(&mut out, page.zone_maps.len())?;
        for zm in &page.zone_maps {
            write_zone_map(&mut out, zm);
        }

        write_u32_len(&mut out, page.bloom_filters.len())?;
        for bf in &page.bloom_filters {
            write_bloom(&mut out, bf);
        }

        write_u32_len(&mut out, page.pre_aggregates.len())?;
        for agg in &page.pre_aggregates {
            write_pre_agg(&mut out, agg);
        }
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

pub fn decode_cold_pax_tablet(bytes: &[u8]) -> Result<(TableId, ColdPaxTablet)> {
    if bytes.len() < PAX_HEADER_BYTES + CRC_BYTES {
        return Err(ZenonError::Corruption("truncated pax tablet file".into()));
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic != PAX_FILE_MAGIC {
        return Err(ZenonError::Corruption("invalid pax file magic".into()));
    }
    if bytes[4] != PAX_FILE_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported pax file version".into(),
        ));
    }

    let payload_end = bytes.len() - CRC_BYTES;
    let payload = &bytes[..payload_end];
    let stored_crc = u32::from_le_bytes(bytes[payload_end..].try_into().unwrap());
    if crc32c(payload) != stored_crc {
        return Err(ZenonError::Corruption("pax file crc32c mismatch".into()));
    }

    let all_visible = decode_bool(payload[5])?;
    if payload[6] != 0 || payload[7] != 0 {
        return Err(ZenonError::Corruption(
            "non-zero reserved pax header bytes".into(),
        ));
    }
    let table_id = TableId(u32::from_le_bytes(payload[8..12].try_into().unwrap()));
    let tablet_id = TabletId(u64::from_le_bytes(payload[12..20].try_into().unwrap()));
    let total_rows_u64 = u64::from_le_bytes(payload[20..28].try_into().unwrap());
    let total_rows = usize::try_from(total_rows_u64)
        .map_err(|_| ZenonError::Corruption("pax total_rows overflow".into()))?;

    let mut pos = PAX_HEADER_BYTES;
    let min_key = read_len_bytes(payload, &mut pos)?.to_vec();
    let max_key = read_len_bytes(payload, &mut pos)?.to_vec();

    let zm_count = read_checked_count(payload, &mut pos, ZONE_MAP_BYTES)?;
    let mut tablet_zone_maps = Vec::with_capacity(zm_count);
    for _ in 0..zm_count {
        tablet_zone_maps.push(read_zone_map(payload, &mut pos)?);
    }

    let agg_count = read_checked_count(payload, &mut pos, PRE_AGG_BYTES)?;
    let mut tablet_pre_aggregates = Vec::with_capacity(agg_count);
    for _ in 0..agg_count {
        tablet_pre_aggregates.push(read_pre_agg(payload, &mut pos)?);
    }

    let page_count = read_checked_count(payload, &mut pos, 8 + 4 + 1 + BLOOM_BYTES)?;
    let mut pages = Vec::with_capacity(page_count);
    for _ in 0..page_count {
        let page_id = PageId(read_u64(payload, &mut pos)?);
        let row_count = read_u32(payload, &mut pos)? as usize;
        let page_all_visible = decode_bool(read_u8(payload, &mut pos)?)?;
        let min_pk = read_len_bytes(payload, &mut pos)?.to_vec();
        let max_pk = read_len_bytes(payload, &mut pos)?.to_vec();

        let pk_count = read_checked_count(payload, &mut pos, 4)?;
        let mut pk_keys = Vec::with_capacity(pk_count);
        for _ in 0..pk_count {
            pk_keys.push(read_len_bytes(payload, &mut pos)?.to_vec());
        }

        let tx_count = read_checked_count(payload, &mut pos, 8)?;
        let tx_raw = read_slice(payload, &mut pos, tx_count * 8)?;
        let mut row_tx_ids = Vec::with_capacity(tx_count);
        for &chunk in tx_raw.as_chunks::<8>().0 {
            row_tx_ids.push(TxId(u64::from_le_bytes(chunk)));
        }

        let pk_bloom = read_bloom(payload, &mut pos)?;

        let col_count = read_checked_count(payload, &mut pos, 9)?;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(PaxColumn::decode_from(payload, &mut pos)?);
        }

        let page_zm_count = read_checked_count(payload, &mut pos, ZONE_MAP_BYTES)?;
        let mut zone_maps = Vec::with_capacity(page_zm_count);
        for _ in 0..page_zm_count {
            zone_maps.push(read_zone_map(payload, &mut pos)?);
        }

        let page_bf_count = read_checked_count(payload, &mut pos, BLOOM_BYTES)?;
        let mut bloom_filters = Vec::with_capacity(page_bf_count);
        for _ in 0..page_bf_count {
            bloom_filters.push(read_bloom(payload, &mut pos)?);
        }

        let page_agg_count = read_checked_count(payload, &mut pos, PRE_AGG_BYTES)?;
        let mut pre_aggregates = Vec::with_capacity(page_agg_count);
        for _ in 0..page_agg_count {
            pre_aggregates.push(read_pre_agg(payload, &mut pos)?);
        }

        pages.push(ColdPaxPage {
            page_id,
            row_count,
            all_visible: page_all_visible,
            min_pk,
            max_pk,
            pk_keys,
            row_tx_ids,
            pk_bloom,
            columns,
            zone_maps,
            bloom_filters,
            pre_aggregates,
        });
    }

    if pos != payload.len() {
        return Err(ZenonError::Corruption("trailing bytes in pax file".into()));
    }

    Ok((
        table_id,
        ColdPaxTablet {
            tablet_id,
            min_key,
            max_key,
            total_rows,
            all_visible,
            pages,
            tablet_zone_maps,
            tablet_pre_aggregates,
        },
    ))
}

pub fn encode_manifest(m: &PaxManifest) -> Vec<u8> {
    let entry_count = u32::try_from(m.entries.len()).expect("manifest entry count exceeds u32");
    let total_len = MANIFEST_HEADER_BYTES + m.entries.len() * MANIFEST_ENTRY_BYTES + CRC_BYTES;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&MANIFEST_MAGIC.to_le_bytes());
    out.push(MANIFEST_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&m.manifest_gen.to_le_bytes());
    out.extend_from_slice(&m.checkpoint_lsn.0.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);

    for entry in &m.entries {
        out.extend_from_slice(&entry.table_id.0.to_le_bytes());
        out.extend_from_slice(&entry.file_crc32c.to_le_bytes());
        out.extend_from_slice(&entry.tablet_id.0.to_le_bytes());
        out.extend_from_slice(&entry.pax_file_id.to_le_bytes());
        out.extend_from_slice(&entry.file_bytes.to_le_bytes());
        out.extend_from_slice(&entry.row_count.to_le_bytes());
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

pub fn decode_manifest(bytes: &[u8]) -> Result<PaxManifest> {
    if bytes.len() < MANIFEST_HEADER_BYTES + CRC_BYTES {
        return Err(ZenonError::Corruption("truncated pax manifest".into()));
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic != MANIFEST_MAGIC {
        return Err(ZenonError::Corruption("invalid pax manifest magic".into()));
    }
    if bytes[4] != MANIFEST_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported pax manifest version".into(),
        ));
    }

    let payload_end = bytes.len() - CRC_BYTES;
    let payload = &bytes[..payload_end];
    let stored_crc = u32::from_le_bytes(bytes[payload_end..].try_into().unwrap());
    if crc32c(payload) != stored_crc {
        return Err(ZenonError::Corruption(
            "pax manifest crc32c mismatch".into(),
        ));
    }

    if payload[5..8].iter().any(|&b| b != 0) || payload[28..32].iter().any(|&b| b != 0) {
        return Err(ZenonError::Corruption(
            "non-zero reserved pax manifest header bytes".into(),
        ));
    }

    let manifest_gen = u64::from_le_bytes(payload[8..16].try_into().unwrap());
    let checkpoint_lsn = Lsn(u64::from_le_bytes(payload[16..24].try_into().unwrap()));
    let entry_count = u32::from_le_bytes(payload[24..28].try_into().unwrap()) as usize;
    let expected_payload = entry_count
        .checked_mul(MANIFEST_ENTRY_BYTES)
        .and_then(|n| n.checked_add(MANIFEST_HEADER_BYTES))
        .ok_or_else(|| ZenonError::Corruption("pax manifest length overflow".into()))?;
    if payload.len() != expected_payload {
        return Err(ZenonError::Corruption(
            "pax manifest payload length mismatch".into(),
        ));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut off = MANIFEST_HEADER_BYTES;
    for _ in 0..entry_count {
        let table_id = TableId(u32::from_le_bytes(
            payload[off..off + 4].try_into().unwrap(),
        ));
        let file_crc32c = u32::from_le_bytes(payload[off + 4..off + 8].try_into().unwrap());
        let tablet_id = TabletId(u64::from_le_bytes(
            payload[off + 8..off + 16].try_into().unwrap(),
        ));
        let pax_file_id = u64::from_le_bytes(payload[off + 16..off + 24].try_into().unwrap());
        let file_bytes = u64::from_le_bytes(payload[off + 24..off + 32].try_into().unwrap());
        let row_count = u64::from_le_bytes(payload[off + 32..off + 40].try_into().unwrap());
        entries.push(PaxManifestEntry {
            table_id,
            tablet_id,
            pax_file_id,
            file_bytes,
            row_count,
            file_crc32c,
        });
        off += MANIFEST_ENTRY_BYTES;
    }

    Ok(PaxManifest {
        manifest_gen,
        checkpoint_lsn,
        entries,
    })
}

pub struct PaxDiskStore {
    dir: PathBuf,
    active_manifest: PaxManifest,
    next_pax_file_id: u64,
}

impl PaxDiskStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        let slot_a = read_manifest_slot(&dir.join(MANIFEST_A_NAME))?;
        let slot_b = read_manifest_slot(&dir.join(MANIFEST_B_NAME))?;

        let active_manifest = match (slot_a, slot_b) {
            (Some(Ok(a)), Some(Ok(b))) => {
                if a.manifest_gen >= b.manifest_gen {
                    a
                } else {
                    b
                }
            }
            (Some(Ok(a)), _) => a,
            (_, Some(Ok(b))) => b,
            (Some(Err(_)), Some(Err(_))) => {
                return Err(ZenonError::Corruption(
                    "both pax manifest slots are corrupted".into(),
                ));
            }
            _ => PaxManifest {
                manifest_gen: 0,
                checkpoint_lsn: Lsn(0),
                entries: Vec::new(),
            },
        };

        let mut referenced: HashSet<u64> = HashSet::with_capacity(active_manifest.entries.len());
        let mut max_file_id = 0u64;
        for entry in &active_manifest.entries {
            referenced.insert(entry.pax_file_id);
            if entry.pax_file_id > max_file_id {
                max_file_id = entry.pax_file_id;
            }
        }

        for dir_entry in std::fs::read_dir(&dir)? {
            let dir_entry = dir_entry?;
            let file_name = dir_entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(file_id) = parse_pax_file_id(name_str) else {
                continue;
            };
            if file_id > max_file_id {
                max_file_id = file_id;
            }
            if !referenced.contains(&file_id) {
                let _ = std::fs::remove_file(dir_entry.path());
            }
        }

        let next_pax_file_id = max_file_id
            .checked_add(1)
            .ok_or_else(|| ZenonError::Full("pax file id overflow".into()))?;

        Ok(Self {
            dir,
            active_manifest,
            next_pax_file_id,
        })
    }

    pub fn commit_checkpoint(
        &mut self,
        tablets: &[(TableId, &ColdPaxTablet)],
        checkpoint_lsn: Lsn,
    ) -> Result<PaxManifest> {
        let next_gen = self
            .active_manifest
            .manifest_gen
            .checked_add(1)
            .ok_or_else(|| ZenonError::Full("pax manifest generation overflow".into()))?;

        let old_file_ids: Vec<u64> = self
            .active_manifest
            .entries
            .iter()
            .map(|e| e.pax_file_id)
            .collect();

        let mut entries = Vec::with_capacity(tablets.len());
        let mut written_ids = Vec::with_capacity(tablets.len());
        let mut io_buf = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);

        for &(table_id, tablet) in tablets {
            let encoded = match encode_cold_pax_tablet(tablet, table_id) {
                Ok(buf) => buf,
                Err(err) => {
                    cleanup_files(&self.dir, &written_ids);
                    return Err(err);
                }
            };
            let file_bytes = encoded.len() as u64;
            let file_crc32c = crc32c(&encoded);
            let pax_file_id = self.next_pax_file_id;
            self.next_pax_file_id = self
                .next_pax_file_id
                .checked_add(1)
                .ok_or_else(|| ZenonError::Full("pax file id overflow".into()))?;

            let path = pax_file_path(&self.dir, pax_file_id);
            if let Err(err) = write_pax_file_direct(&path, &encoded, &mut io_buf) {
                let _ = std::fs::remove_file(&path);
                cleanup_files(&self.dir, &written_ids);
                return Err(err);
            }
            written_ids.push(pax_file_id);
            entries.push(PaxManifestEntry {
                table_id,
                tablet_id: tablet.tablet_id,
                pax_file_id,
                file_bytes,
                row_count: tablet.total_rows as u64,
                file_crc32c,
            });
        }

        if let Err(err) = fsync_dir(&self.dir) {
            cleanup_files(&self.dir, &written_ids);
            return Err(err);
        }

        let new_manifest = PaxManifest {
            manifest_gen: next_gen,
            checkpoint_lsn,
            entries,
        };
        let manifest_bytes = encode_manifest(&new_manifest);
        let manifest_path = manifest_slot_path(&self.dir, next_gen);
        if let Err(err) = write_manifest_file(&manifest_path, &manifest_bytes) {
            cleanup_files(&self.dir, &written_ids);
            return Err(err);
        }
        fsync_dir(&self.dir)?;

        self.active_manifest = new_manifest.clone();
        cleanup_files(&self.dir, &old_file_ids);
        Ok(new_manifest)
    }

    pub fn load_all_tablets(&self) -> Result<(Lsn, Vec<(TableId, ColdPaxTablet)>)> {
        let mut tablets = Vec::with_capacity(self.active_manifest.entries.len());
        let mut raw_buf = Vec::new();

        for entry in &self.active_manifest.entries {
            let path = pax_file_path(&self.dir, entry.pax_file_id);
            let mut file = std::fs::File::open(&path)?;
            let disk_len = file.metadata()?.len();
            if disk_len < entry.file_bytes {
                return Err(ZenonError::Corruption(format!(
                    "truncated pax file {}: {} < {}",
                    entry.pax_file_id, disk_len, entry.file_bytes
                )));
            }
            let exact_len = usize::try_from(entry.file_bytes)
                .map_err(|_| ZenonError::Corruption("pax file length overflow".into()))?;
            raw_buf.resize(exact_len, 0);
            file.read_exact(&mut raw_buf)?;

            if crc32c(&raw_buf) != entry.file_crc32c {
                return Err(ZenonError::Corruption(format!(
                    "pax file {} manifest crc32c mismatch",
                    entry.pax_file_id
                )));
            }

            let (table_id, tablet) = decode_cold_pax_tablet(&raw_buf)?;
            if table_id != entry.table_id
                || tablet.tablet_id != entry.tablet_id
                || tablet.total_rows as u64 != entry.row_count
            {
                return Err(ZenonError::Corruption(format!(
                    "pax file {} metadata mismatch against manifest",
                    entry.pax_file_id
                )));
            }
            tablets.push((table_id, tablet));
        }

        Ok((self.active_manifest.checkpoint_lsn, tablets))
    }

    #[inline(always)]
    pub fn active_manifest(&self) -> &PaxManifest {
        &self.active_manifest
    }

    #[inline(always)]
    pub fn checkpoint_lsn(&self) -> Lsn {
        self.active_manifest.checkpoint_lsn
    }
}

fn read_manifest_slot(path: &Path) -> Result<Option<Result<PaxManifest>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(decode_manifest(&bytes))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ZenonError::Io(err)),
    }
}

pub(crate) fn manifest_slot_path(dir: &Path, manifest_gen: u64) -> PathBuf {
    if manifest_gen.is_multiple_of(2) {
        dir.join(MANIFEST_A_NAME)
    } else {
        dir.join(MANIFEST_B_NAME)
    }
}

pub(crate) fn pax_file_path(dir: &Path, pax_file_id: u64) -> PathBuf {
    dir.join(format!(
        "{PAX_FILE_PREFIX}{pax_file_id:016x}{PAX_FILE_SUFFIX}"
    ))
}

pub(crate) fn parse_pax_file_id(name: &str) -> Option<u64> {
    let hex = name
        .strip_prefix(PAX_FILE_PREFIX)?
        .strip_suffix(PAX_FILE_SUFFIX)?;
    if hex.len() != 16 {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn cleanup_files(dir: &Path, file_ids: &[u64]) {
    for &id in file_ids {
        let _ = std::fs::remove_file(pax_file_path(dir, id));
    }
}

fn write_pax_file_direct(path: &Path, encoded: &[u8], io_buf: &mut AlignedBuf) -> Result<()> {
    let aligned_len = align_up(encoded.len().max(1), SECTOR_SIZE);
    if io_buf.len() < aligned_len {
        *io_buf = AlignedBuf::new_zeroed(aligned_len, SECTOR_SIZE);
    }
    io_buf[..encoded.len()].copy_from_slice(encoded);
    io_buf[encoded.len()..aligned_len].fill(0);

    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in pax path".into()))?;
    // SAFETY: c_path is NUL-terminated; O_DIRECT bypasses OS page cache with 4 KiB-aligned io_buf.
    let mut fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_DIRECT | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        // QUIRK: tmpfs and overlayfs reject O_DIRECT with EINVAL/EOPNOTSUPP; fall back to buffered write + fdatasync while preserving 4 KiB-padded on-disk layout.
        if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
            // SAFETY: c_path is NUL-terminated.
            fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }
        } else {
            return Err(ZenonError::Io(err));
        }
    }
    // SAFETY: fd is a freshly opened, uniquely owned file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    pwrite_all_and_fdatasync(&owned, &io_buf[..aligned_len])
}

fn write_manifest_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in manifest path".into()))?;
    // SAFETY: c_path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: fd is a freshly opened, uniquely owned file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    pwrite_all_and_fdatasync(&owned, bytes)
}

fn pwrite_all_and_fdatasync(fd: &OwnedFd, buf: &[u8]) -> Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        // SAFETY: fd is open and buf[off..] is valid for buf.len() - off bytes.
        let n = unsafe {
            libc::pwrite(
                fd.as_raw_fd(),
                buf.as_ptr().add(off).cast::<libc::c_void>(),
                buf.len() - off,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(ZenonError::Io(err));
        }
        if n == 0 {
            return Err(ZenonError::Io(std::io::Error::new(
                ErrorKind::WriteZero,
                "short write to pax store file",
            )));
        }
        off += n as usize;
    }

    loop {
        // SAFETY: fd is an open file descriptor owned by this call.
        if unsafe { libc::fdatasync(fd.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(ZenonError::Io(err));
        }
    }
}

pub(crate) fn fsync_dir(dir: &Path) -> Result<()> {
    let c_path = CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in pax dir path".into()))?;
    // SAFETY: c_path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: fd is a freshly opened, uniquely owned directory descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    loop {
        // SAFETY: owned holds a valid open directory fd.
        if unsafe { libc::fsync(owned.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(ZenonError::Io(err));
        }
    }
}

fn estimate_tablet_bytes(tablet: &ColdPaxTablet) -> usize {
    let mut cap = PAX_HEADER_BYTES
        + CRC_BYTES
        + 20
        + tablet.min_key.len()
        + tablet.max_key.len()
        + tablet.tablet_zone_maps.len() * ZONE_MAP_BYTES
        + tablet.tablet_pre_aggregates.len() * PRE_AGG_BYTES;
    for page in &tablet.pages {
        cap += 108
            + page.min_pk.len()
            + page.max_pk.len()
            + page.row_tx_ids.len() * 8
            + page.zone_maps.len() * ZONE_MAP_BYTES
            + page.bloom_filters.len() * BLOOM_BYTES
            + page.pre_aggregates.len() * PRE_AGG_BYTES;
        for k in &page.pk_keys {
            cap += 4 + k.len();
        }
        for col in &page.columns {
            cap += match col {
                PaxColumn::Bool { values, nulls } => 9 + values.len() + nulls.len() * 8,
                PaxColumn::I32 { values, nulls } => 9 + values.len() * 4 + nulls.len() * 8,
                PaxColumn::I64 { values, nulls } => 9 + values.len() * 8 + nulls.len() * 8,
                PaxColumn::F64 { values, nulls } => 9 + values.len() * 8 + nulls.len() * 8,
                PaxColumn::Fixed16 { values, nulls } => 9 + values.len() * 16 + nulls.len() * 8,
                PaxColumn::Bytes {
                    offsets,
                    data,
                    nulls,
                } => 13 + offsets.len() * 4 + data.len() + nulls.len() * 8,
            };
        }
    }
    cap
}

#[inline]
fn write_u32_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    let v =
        u32::try_from(len).map_err(|_| ZenonError::Full("pax field length exceeds u32".into()))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

#[inline]
fn write_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    write_u32_len(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

#[inline]
fn decode_bool(v: u8) -> Result<bool> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ZenonError::Corruption(
            "invalid boolean byte in pax file".into(),
        )),
    }
}

#[inline]
fn read_slice<'a>(src: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| ZenonError::Corruption("pax decode length overflow".into()))?;
    if end > src.len() {
        return Err(ZenonError::Corruption("truncated pax file payload".into()));
    }
    let slice = &src[*pos..end];
    *pos = end;
    Ok(slice)
}

#[inline]
fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(read_slice(src, pos, 1)?[0])
}

#[inline]
fn read_u32(src: &[u8], pos: &mut usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        read_slice(src, pos, 4)?.try_into().unwrap(),
    ))
}

#[inline]
fn read_u64(src: &[u8], pos: &mut usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        read_slice(src, pos, 8)?.try_into().unwrap(),
    ))
}

#[inline]
fn read_len_bytes<'a>(src: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32(src, pos)? as usize;
    read_slice(src, pos, len)
}

#[inline]
fn read_checked_count(src: &[u8], pos: &mut usize, min_item_bytes: usize) -> Result<usize> {
    let count = read_u32(src, pos)? as usize;
    let remaining = src.len() - *pos;
    if min_item_bytes > 0 && count > remaining / min_item_bytes {
        return Err(ZenonError::Corruption(
            "pax element count exceeds remaining payload".into(),
        ));
    }
    Ok(count)
}
