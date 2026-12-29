use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use hashbrown::HashSet;
use zenon_core::{Result, ZenonError};

use super::lifecycle::{ActiveNamespaceSlot, NamespaceLifecycleManager};
use super::namespace_dir;
use super::registry::NamespaceState;
use crate::pax::disk_store::{
    PaxDiskStore, decode_manifest, encode_manifest, fsync_dir, manifest_slot_path,
    parse_pax_file_id, pax_file_path,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSnapshotInfo {
    pub name: String,
    pub manifest_gen: u64,
    pub pax_file_count: usize,
    pub total_bytes: u64,
}

fn validate_snap_name(snap_name: &str) -> Result<()> {
    if snap_name.is_empty()
        || snap_name == "."
        || snap_name == ".."
        || snap_name.bytes().any(|b| b == b'/' || b == b'\\' || b == 0)
    {
        return Err(ZenonError::InvalidArg("invalid snapshot name".into()));
    }
    Ok(())
}

impl NamespaceLifecycleManager {
    pub fn create_hardlink_snapshot(
        &mut self,
        ns_id: u32,
        snap_name: &str,
        now_ms: u64,
    ) -> Result<PathBuf> {
        validate_snap_name(snap_name)?;

        let manifest = self
            .activate_lazy(ns_id, now_ms)?
            .pax_store
            .active_manifest()
            .clone();
        let ns_dir = namespace_dir(&self.base_dir, ns_id);
        let pax_dir = ns_dir.join("pax");
        let snapshots_root = ns_dir.join("snapshots");
        let snap_dir = snapshots_root.join(snap_name);

        if snap_dir.exists() {
            return Err(ZenonError::DuplicateKey(format!(
                "snapshot '{snap_name}' already exists"
            )));
        }
        std::fs::create_dir_all(&snap_dir)?;

        let dst_manifest = snap_dir.join("manifest.bin");
        let res: Result<()> = (|| {
            if manifest.manifest_gen > 0 {
                let src_manifest = manifest_slot_path(&pax_dir, manifest.manifest_gen);
                std::fs::copy(&src_manifest, &dst_manifest)?;
                std::fs::File::open(&dst_manifest)?.sync_all()?;
            } else {
                let encoded = encode_manifest(&manifest);
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&dst_manifest)?;
                f.write_all(&encoded)?;
                f.sync_all()?;
            }
            for entry in &manifest.entries {
                let src = pax_file_path(&pax_dir, entry.pax_file_id);
                let dst = pax_file_path(&snap_dir, entry.pax_file_id);
                std::fs::hard_link(&src, &dst)?;
            }
            fsync_dir(&snap_dir)?;
            fsync_dir(&snapshots_root)?;
            Ok(())
        })();

        if let Err(err) = res {
            let _ = std::fs::remove_dir_all(&snap_dir);
            return Err(err);
        }

        Ok(snap_dir)
    }

    pub fn list_snapshots(&self, ns_id: u32) -> Result<Vec<LocalSnapshotInfo>> {
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        let snapshots_root = namespace_dir(&self.base_dir, ns_id).join("snapshots");
        let read_dir = match std::fs::read_dir(&snapshots_root) {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(ZenonError::Io(err)),
        };

        let mut out = Vec::new();
        for dir_entry in read_dir {
            let dir_entry = dir_entry?;
            if !dir_entry.file_type()?.is_dir() {
                continue;
            }
            let file_name = dir_entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let snap_dir = dir_entry.path();
            let Ok(manifest_bytes) = std::fs::read(snap_dir.join("manifest.bin")) else {
                continue;
            };
            let Ok(manifest) = decode_manifest(&manifest_bytes) else {
                continue;
            };
            let mut valid = true;
            let mut total_bytes = 0u64;
            for entry in &manifest.entries {
                let pax_path = pax_file_path(&snap_dir, entry.pax_file_id);
                match std::fs::metadata(&pax_path) {
                    Ok(meta) if meta.len() >= entry.file_bytes => {
                        total_bytes = total_bytes.saturating_add(entry.file_bytes);
                    }
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                continue;
            }
            out.push(LocalSnapshotInfo {
                name: name.to_owned(),
                manifest_gen: manifest.manifest_gen,
                pax_file_count: manifest.entries.len(),
                total_bytes,
            });
        }

        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn rollback_to_snapshot(
        &mut self,
        ns_id: u32,
        snap_name: &str,
        now_ms: u64,
    ) -> Result<u64> {
        validate_snap_name(snap_name)?;
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        let ns_dir = namespace_dir(&self.base_dir, ns_id);
        let snap_dir = ns_dir.join("snapshots").join(snap_name);
        let manifest_bytes = match std::fs::read(snap_dir.join("manifest.bin")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(ZenonError::NotFound(format!(
                    "snapshot '{snap_name}' not found"
                )));
            }
            Err(err) => return Err(ZenonError::Io(err)),
        };
        let manifest = decode_manifest(&manifest_bytes)?;

        let mut required_ids: HashSet<u64> = HashSet::with_capacity(manifest.entries.len());
        for entry in &manifest.entries {
            let src = pax_file_path(&snap_dir, entry.pax_file_id);
            let meta = std::fs::metadata(&src).map_err(|err| {
                ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' missing pax file {}: {err}",
                    entry.pax_file_id
                ))
            })?;
            if meta.len() < entry.file_bytes {
                return Err(ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' truncated pax file {}",
                    entry.pax_file_id
                )));
            }
            required_ids.insert(entry.pax_file_id);
        }

        self.active.remove(&ns_id);
        self.registry
            .set_state(ns_id, NamespaceState::Dormant, now_ms);

        let pax_dir = ns_dir.join("pax");
        std::fs::create_dir_all(&pax_dir)?;

        for entry in &manifest.entries {
            let src = pax_file_path(&snap_dir, entry.pax_file_id);
            let dst = pax_file_path(&pax_dir, entry.pax_file_id);
            if let Ok(dst_meta) = std::fs::metadata(&dst) {
                let src_meta = std::fs::metadata(&src)?;
                if dst_meta.ino() == src_meta.ino() && dst_meta.dev() == src_meta.dev() {
                    continue;
                }
                std::fs::remove_file(&dst)?;
            }
            std::fs::hard_link(&src, &dst)?;
        }
        fsync_dir(&pax_dir)?;

        let target_slot = manifest_slot_path(&pax_dir, manifest.manifest_gen);
        let other_slot = manifest_slot_path(&pax_dir, manifest.manifest_gen.wrapping_add(1));
        let tmp_slot = pax_dir.join("manifest.rollback.tmp");

        let write_res: Result<()> = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_slot)?;
            f.write_all(&manifest_bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_slot);
            return Err(err);
        }
        match std::fs::remove_file(&other_slot) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_slot);
                return Err(ZenonError::Io(err));
            }
        }
        std::fs::rename(&tmp_slot, &target_slot)?;
        fsync_dir(&pax_dir)?;

        for dir_entry in std::fs::read_dir(&pax_dir)? {
            let dir_entry = dir_entry?;
            let file_name = dir_entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(file_id) = parse_pax_file_id(name_str) else {
                continue;
            };
            if !required_ids.contains(&file_id) {
                let _ = std::fs::remove_file(dir_entry.path());
            }
        }
        fsync_dir(&pax_dir)?;

        let pax_store = PaxDiskStore::open(&pax_dir)?;
        let restored_gen = pax_store.active_manifest().manifest_gen;
        let disk_bytes: u64 = pax_store
            .active_manifest()
            .entries
            .iter()
            .map(|e| e.file_bytes)
            .sum();

        self.registry.update_disk_bytes(ns_id, disk_bytes)?;
        self.active.insert(
            ns_id,
            ActiveNamespaceSlot {
                ns_id,
                pax_store,
                ram_bytes: 0,
                disk_bytes,
                active_conns: 0,
                last_active_ms: now_ms,
            },
        );
        self.registry
            .set_state(ns_id, NamespaceState::Active, now_ms);
        Ok(restored_gen)
    }

    pub fn clone_from_snapshot(
        &mut self,
        src_ns_id: u32,
        snap_name: &str,
        new_ns_name: &str,
        now_ms: u64,
    ) -> Result<u32> {
        validate_snap_name(snap_name)?;
        let src_quota = self
            .registry
            .get_by_id(src_ns_id)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {src_ns_id} not found")))?
            .quota;

        let src_snap_dir = namespace_dir(&self.base_dir, src_ns_id)
            .join("snapshots")
            .join(snap_name);
        let manifest_bytes = match std::fs::read(src_snap_dir.join("manifest.bin")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(ZenonError::NotFound(format!(
                    "snapshot '{snap_name}' not found"
                )));
            }
            Err(err) => return Err(ZenonError::Io(err)),
        };
        let manifest = decode_manifest(&manifest_bytes)?;
        for entry in &manifest.entries {
            let src = pax_file_path(&src_snap_dir, entry.pax_file_id);
            let meta = std::fs::metadata(&src).map_err(|err| {
                ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' missing pax file {}: {err}",
                    entry.pax_file_id
                ))
            })?;
            if meta.len() < entry.file_bytes {
                return Err(ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' truncated pax file {}",
                    entry.pax_file_id
                )));
            }
        }

        let dst_meta = self
            .registry
            .create_namespace(new_ns_name, None, src_quota, now_ms)?;
        let dst_ns_id = dst_meta.ns_id;

        let setup_res: Result<u64> = (|| {
            let dst_pax_dir = namespace_dir(&self.base_dir, dst_ns_id).join("pax");
            std::fs::create_dir_all(&dst_pax_dir)?;
            let mut total_bytes = 0u64;
            for entry in &manifest.entries {
                let src = pax_file_path(&src_snap_dir, entry.pax_file_id);
                let dst = pax_file_path(&dst_pax_dir, entry.pax_file_id);
                std::fs::hard_link(&src, &dst)?;
                total_bytes = total_bytes.saturating_add(entry.file_bytes);
            }
            let dst_manifest = manifest_slot_path(&dst_pax_dir, manifest.manifest_gen);
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&dst_manifest)?;
            f.write_all(&manifest_bytes)?;
            f.sync_all()?;
            fsync_dir(&dst_pax_dir)?;
            Ok(total_bytes)
        })();

        let disk_bytes = match setup_res {
            Ok(b) => b,
            Err(err) => {
                let _ = self.registry.drop_namespace(new_ns_name);
                return Err(err);
            }
        };
        if let Err(err) = self.registry.update_disk_bytes(dst_ns_id, disk_bytes) {
            let _ = self.registry.drop_namespace(new_ns_name);
            return Err(err);
        }

        Ok(dst_ns_id)
    }

    pub fn drop_snapshot(&self, ns_id: u32, snap_name: &str) -> Result<()> {
        validate_snap_name(snap_name)?;
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        let snapshots_root = namespace_dir(&self.base_dir, ns_id).join("snapshots");
        let snap_dir = snapshots_root.join(snap_name);
        if !snap_dir.exists() {
            return Err(ZenonError::NotFound(format!(
                "snapshot '{snap_name}' not found"
            )));
        }
        std::fs::remove_dir_all(&snap_dir)?;
        fsync_dir(&snapshots_root)?;
        Ok(())
    }
}
