use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use hashbrown::HashMap;
use zenon_core::{Result, ZenonError, crc32c};

use crate::auth::ScramCredentialRecord;
use crate::store::{IdentitySnapshot, RoleSlot, TablePermEntry, UserSlot};
use crate::types::{NsOwnerEntry, PermMask, RoleId, UserId};

pub const IDENTITY_MAGIC: [u8; 4] = *b"ZID1";
pub const IDENTITY_FORMAT_VERSION: u8 = 4;

const OP_CREATE_ROLE: u8 = 1;
const OP_DROP_ROLE: u8 = 2;
const OP_GRANT_PERM: u8 = 3;
const OP_REVOKE_PERM: u8 = 4;
const OP_CREATE_USER: u8 = 5;
const OP_DROP_USER: u8 = 6;
const OP_RESET_PASSWORD: u8 = 7;
const OP_TRANSFER_NAMESPACE_OWNER: u8 = 8;
const OP_PURGE_NAMESPACE: u8 = 9;
const OP_REASSIGN_NAMESPACE_OWNER: u8 = 10;
const OP_SET_NAMESPACE_SUSPENDED: u8 = 11;
const OP_GRANT_OWNER_PERM: u8 = 12;
const OP_REVOKE_OWNER_PERM: u8 = 13;

const SNAPSHOT_HEADER_LEN: usize = 36;
const SCRAM_BIN_LEN: usize = 16 + 4 + 32 + 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityOp {
    CreateRole {
        role_id: RoleId,
        tenant_id: u32,
        role_level: u16,
        base_mask: PermMask,
        role_name: String,
    },
    DropRole {
        role_id: RoleId,
        tenant_id: u32,
    },
    GrantPerm {
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    },
    RevokePerm {
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    },
    CreateUser {
        user_id: UserId,
        tenant_id: u32,
        role_id: RoleId,
        username: String,
        scram: ScramCredentialRecord,
    },
    DropUser {
        user_id: UserId,
    },
    ResetPassword {
        user_id: UserId,
        scram: ScramCredentialRecord,
    },
    TransferNamespaceOwner {
        user_id: UserId,
        old_role_id: RoleId,
        target_ns_id: u32,
        new_role_id: RoleId,
        role_level: u16,
        base_mask: PermMask,
        role_name: String,
    },
    PurgeNamespace {
        ns_id: u32,
    },
    ReassignNamespaceOwner {
        ns_id: u32,
        old_owner_user_id: UserId,
        old_owner_role_id: RoleId,
        new_owner_user_id: UserId,
        old_staging_role_id: RoleId,
        new_role_id: RoleId,
        role_level: u16,
        base_mask: PermMask,
        role_name: String,
    },
    SetNamespaceSuspended {
        ns_id: u32,
        suspended: bool,
    },
    GrantOwnerPerm {
        ns_id: u32,
        mask: PermMask,
    },
    RevokeOwnerPerm {
        ns_id: u32,
        mask: PermMask,
    },
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ZenonError::Corruption("identity binary offset overflow".into()))?;
        if end > self.buf.len() {
            return Err(ZenonError::Corruption("truncated identity binary".into()));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_opt_u32(&mut self) -> Result<Option<u32>> {
        let present = self.read_u8()?;
        match present {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            _ => Err(ZenonError::Corruption(
                "invalid optional u32 discriminator".into(),
            )),
        }
    }

    fn read_string(&mut self) -> Result<String> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| ZenonError::Corruption("invalid utf-8 in identity string".into()))
    }

    fn read_scram(&mut self) -> Result<ScramCredentialRecord> {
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

    fn finish(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in identity binary".into(),
            ));
        }
        Ok(())
    }
}

fn push_string(out: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&s.as_bytes()[..len as usize]);
}

fn push_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        None => out.push(0),
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn push_scram(out: &mut Vec<u8>, scram: &ScramCredentialRecord) {
    out.extend_from_slice(&scram.salt);
    out.extend_from_slice(&scram.iterations.to_le_bytes());
    out.extend_from_slice(&scram.stored_key);
    out.extend_from_slice(&scram.server_key);
}

fn verify_and_strip_crc(bytes: &[u8], min_len: usize) -> Result<&[u8]> {
    if bytes.len() < min_len {
        return Err(ZenonError::Corruption("truncated identity payload".into()));
    }
    let split = bytes.len() - 4;
    let payload = &bytes[..split];
    let expected = u32::from_le_bytes([
        bytes[split],
        bytes[split + 1],
        bytes[split + 2],
        bytes[split + 3],
    ]);
    let actual = crc32c(payload);
    if actual != expected {
        return Err(ZenonError::Corruption(format!(
            "identity checksum mismatch: expected 0x{expected:08x}, got 0x{actual:08x}"
        )));
    }
    Ok(payload)
}

pub fn encode_identity_op(op: &IdentityOp) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&IDENTITY_MAGIC);
    out.push(IDENTITY_FORMAT_VERSION);

    match op {
        IdentityOp::CreateRole {
            role_id,
            tenant_id,
            role_level,
            base_mask,
            role_name,
        } => {
            out.push(OP_CREATE_ROLE);
            out.extend_from_slice(&role_id.0.to_le_bytes());
            out.extend_from_slice(&tenant_id.to_le_bytes());
            out.extend_from_slice(&role_level.to_le_bytes());
            out.extend_from_slice(&base_mask.0.to_le_bytes());
            push_string(&mut out, role_name);
        }
        IdentityOp::DropRole { role_id, tenant_id } => {
            out.push(OP_DROP_ROLE);
            out.extend_from_slice(&role_id.0.to_le_bytes());
            out.extend_from_slice(&tenant_id.to_le_bytes());
        }
        IdentityOp::GrantPerm {
            role_id,
            tenant_id,
            table_id,
            mask,
        } => {
            out.push(OP_GRANT_PERM);
            out.extend_from_slice(&role_id.0.to_le_bytes());
            out.extend_from_slice(&tenant_id.to_le_bytes());
            push_opt_u32(&mut out, *table_id);
            out.extend_from_slice(&mask.0.to_le_bytes());
        }
        IdentityOp::RevokePerm {
            role_id,
            tenant_id,
            table_id,
            mask,
        } => {
            out.push(OP_REVOKE_PERM);
            out.extend_from_slice(&role_id.0.to_le_bytes());
            out.extend_from_slice(&tenant_id.to_le_bytes());
            push_opt_u32(&mut out, *table_id);
            out.extend_from_slice(&mask.0.to_le_bytes());
        }
        IdentityOp::CreateUser {
            user_id,
            tenant_id,
            role_id,
            username,
            scram,
        } => {
            out.push(OP_CREATE_USER);
            out.extend_from_slice(&user_id.0.to_le_bytes());
            out.extend_from_slice(&tenant_id.to_le_bytes());
            out.extend_from_slice(&role_id.0.to_le_bytes());
            push_string(&mut out, username);
            push_scram(&mut out, scram);
        }
        IdentityOp::DropUser { user_id } => {
            out.push(OP_DROP_USER);
            out.extend_from_slice(&user_id.0.to_le_bytes());
        }
        IdentityOp::ResetPassword { user_id, scram } => {
            out.push(OP_RESET_PASSWORD);
            out.extend_from_slice(&user_id.0.to_le_bytes());
            push_scram(&mut out, scram);
        }
        IdentityOp::TransferNamespaceOwner {
            user_id,
            old_role_id,
            target_ns_id,
            new_role_id,
            role_level,
            base_mask,
            role_name,
        } => {
            out.push(OP_TRANSFER_NAMESPACE_OWNER);
            out.extend_from_slice(&user_id.0.to_le_bytes());
            out.extend_from_slice(&old_role_id.0.to_le_bytes());
            out.extend_from_slice(&target_ns_id.to_le_bytes());
            out.extend_from_slice(&new_role_id.0.to_le_bytes());
            out.extend_from_slice(&role_level.to_le_bytes());
            out.extend_from_slice(&base_mask.0.to_le_bytes());
            push_string(&mut out, role_name);
        }
        IdentityOp::PurgeNamespace { ns_id } => {
            out.push(OP_PURGE_NAMESPACE);
            out.extend_from_slice(&ns_id.to_le_bytes());
        }
        IdentityOp::ReassignNamespaceOwner {
            ns_id,
            old_owner_user_id,
            old_owner_role_id,
            new_owner_user_id,
            old_staging_role_id,
            new_role_id,
            role_level,
            base_mask,
            role_name,
        } => {
            out.push(OP_REASSIGN_NAMESPACE_OWNER);
            out.extend_from_slice(&ns_id.to_le_bytes());
            out.extend_from_slice(&old_owner_user_id.0.to_le_bytes());
            out.extend_from_slice(&old_owner_role_id.0.to_le_bytes());
            out.extend_from_slice(&new_owner_user_id.0.to_le_bytes());
            out.extend_from_slice(&old_staging_role_id.0.to_le_bytes());
            out.extend_from_slice(&new_role_id.0.to_le_bytes());
            out.extend_from_slice(&role_level.to_le_bytes());
            out.extend_from_slice(&base_mask.0.to_le_bytes());
            push_string(&mut out, role_name);
        }
        IdentityOp::SetNamespaceSuspended { ns_id, suspended } => {
            out.push(OP_SET_NAMESPACE_SUSPENDED);
            out.extend_from_slice(&ns_id.to_le_bytes());
            out.push(u8::from(*suspended));
        }
        IdentityOp::GrantOwnerPerm { ns_id, mask } => {
            out.push(OP_GRANT_OWNER_PERM);
            out.extend_from_slice(&ns_id.to_le_bytes());
            out.extend_from_slice(&mask.0.to_le_bytes());
        }
        IdentityOp::RevokeOwnerPerm { ns_id, mask } => {
            out.push(OP_REVOKE_OWNER_PERM);
            out.extend_from_slice(&ns_id.to_le_bytes());
            out.extend_from_slice(&mask.0.to_le_bytes());
        }
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

pub fn decode_identity_op(bytes: &[u8]) -> Result<IdentityOp> {
    let payload = verify_and_strip_crc(bytes, 10)?;
    let mut r = BinReader::new(payload);
    if r.read_bytes(4)? != IDENTITY_MAGIC {
        return Err(ZenonError::Corruption("invalid identity op magic".into()));
    }
    let version = r.read_u8()?;
    if version != IDENTITY_FORMAT_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported identity op version".into(),
        ));
    }
    let tag = r.read_u8()?;
    let op = match tag {
        OP_CREATE_ROLE => {
            let role_id = RoleId(r.read_u16()?);
            let tenant_id = r.read_u32()?;
            let role_level = r.read_u16()?;
            let base_mask = PermMask(r.read_u64()?);
            let role_name = r.read_string()?;
            IdentityOp::CreateRole {
                role_id,
                tenant_id,
                role_level,
                base_mask,
                role_name,
            }
        }
        OP_DROP_ROLE => {
            let role_id = RoleId(r.read_u16()?);
            let tenant_id = r.read_u32()?;
            IdentityOp::DropRole { role_id, tenant_id }
        }
        OP_GRANT_PERM => {
            let role_id = RoleId(r.read_u16()?);
            let tenant_id = r.read_u32()?;
            let table_id = r.read_opt_u32()?;
            let mask = PermMask(r.read_u64()?);
            IdentityOp::GrantPerm {
                role_id,
                tenant_id,
                table_id,
                mask,
            }
        }
        OP_REVOKE_PERM => {
            let role_id = RoleId(r.read_u16()?);
            let tenant_id = r.read_u32()?;
            let table_id = r.read_opt_u32()?;
            let mask = PermMask(r.read_u64()?);
            IdentityOp::RevokePerm {
                role_id,
                tenant_id,
                table_id,
                mask,
            }
        }
        OP_CREATE_USER => {
            let user_id = UserId(r.read_u32()?);
            let tenant_id = r.read_u32()?;
            let role_id = RoleId(r.read_u16()?);
            let username = r.read_string()?;
            let scram = r.read_scram()?;
            IdentityOp::CreateUser {
                user_id,
                tenant_id,
                role_id,
                username,
                scram,
            }
        }
        OP_DROP_USER => {
            let user_id = UserId(r.read_u32()?);
            IdentityOp::DropUser { user_id }
        }
        OP_RESET_PASSWORD => {
            let user_id = UserId(r.read_u32()?);
            let scram = r.read_scram()?;
            IdentityOp::ResetPassword { user_id, scram }
        }
        OP_TRANSFER_NAMESPACE_OWNER => {
            let user_id = UserId(r.read_u32()?);
            let old_role_id = RoleId(r.read_u16()?);
            let target_ns_id = r.read_u32()?;
            let new_role_id = RoleId(r.read_u16()?);
            let role_level = r.read_u16()?;
            let base_mask = PermMask(r.read_u64()?);
            let role_name = r.read_string()?;
            IdentityOp::TransferNamespaceOwner {
                user_id,
                old_role_id,
                target_ns_id,
                new_role_id,
                role_level,
                base_mask,
                role_name,
            }
        }
        OP_PURGE_NAMESPACE => {
            let ns_id = r.read_u32()?;
            IdentityOp::PurgeNamespace { ns_id }
        }
        OP_REASSIGN_NAMESPACE_OWNER => {
            let ns_id = r.read_u32()?;
            let old_owner_user_id = UserId(r.read_u32()?);
            let old_owner_role_id = RoleId(r.read_u16()?);
            let new_owner_user_id = UserId(r.read_u32()?);
            let old_staging_role_id = RoleId(r.read_u16()?);
            let new_role_id = RoleId(r.read_u16()?);
            let role_level = r.read_u16()?;
            let base_mask = PermMask(r.read_u64()?);
            let role_name = r.read_string()?;
            IdentityOp::ReassignNamespaceOwner {
                ns_id,
                old_owner_user_id,
                old_owner_role_id,
                new_owner_user_id,
                old_staging_role_id,
                new_role_id,
                role_level,
                base_mask,
                role_name,
            }
        }
        OP_SET_NAMESPACE_SUSPENDED => {
            let ns_id = r.read_u32()?;
            let suspended = r.read_u8()? != 0;
            IdentityOp::SetNamespaceSuspended { ns_id, suspended }
        }
        OP_GRANT_OWNER_PERM => {
            let ns_id = r.read_u32()?;
            let mask = PermMask(r.read_u64()?);
            IdentityOp::GrantOwnerPerm { ns_id, mask }
        }
        OP_REVOKE_OWNER_PERM => {
            let ns_id = r.read_u32()?;
            let mask = PermMask(r.read_u64()?);
            IdentityOp::RevokeOwnerPerm { ns_id, mask }
        }
        _ => {
            return Err(ZenonError::Corruption(format!(
                "unknown identity op tag: {tag}"
            )));
        }
    };
    r.finish()?;
    Ok(op)
}

pub fn encode_snapshot_bin(snap: &IdentitySnapshot) -> Vec<u8> {
    let mut roles: Vec<(RoleSlot, &str)> = Vec::new();
    let mut ns_ids: Vec<u32> = snap.roles.keys().copied().collect();
    ns_ids.sort_unstable();
    for tid in ns_ids {
        let slots = &snap.roles[&tid];
        let names = snap.role_id_to_name.get(&tid);
        for (idx, slot_opt) in slots.iter().enumerate() {
            if let Some(slot) = slot_opt {
                let name = names
                    .and_then(|v| v.get(idx))
                    .and_then(|s| s.as_deref())
                    .unwrap_or("");
                roles.push((*slot, name));
            }
        }
    }

    let users: Vec<&UserSlot> = snap.users.iter().filter_map(|u| u.as_ref()).collect();

    let mut counters: Vec<(u32, u16)> = snap.next_role_idx.iter().map(|(&k, &v)| (k, v)).collect();
    counters.sort_unstable_by_key(|&(tid, _)| tid);

    let mut owners: Vec<(u32, NsOwnerEntry)> =
        snap.ns_owners.iter().map(|(&k, &v)| (k, v)).collect();
    owners.sort_unstable_by_key(|&(tid, _)| tid);

    let est_size = SNAPSHOT_HEADER_LEN
        + roles.len() * 32
        + snap.table_perms.len() * 18
        + users.len() * (SCRAM_BIN_LEN + 32)
        + counters.len() * 6
        + 4
        + owners.len() * 21
        + 4;
    let mut out = Vec::with_capacity(est_size);

    out.extend_from_slice(&IDENTITY_MAGIC);
    out.push(IDENTITY_FORMAT_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&snap.epoch.to_le_bytes());
    out.extend_from_slice(&snap.next_user_id.to_le_bytes());
    out.extend_from_slice(&(roles.len() as u32).to_le_bytes());
    out.extend_from_slice(&(snap.table_perms.len() as u32).to_le_bytes());
    out.extend_from_slice(&(users.len() as u32).to_le_bytes());
    out.extend_from_slice(&(counters.len() as u32).to_le_bytes());

    for (slot, name) in roles {
        out.extend_from_slice(&slot.role_id.0.to_le_bytes());
        out.extend_from_slice(&slot.role_level.to_le_bytes());
        out.extend_from_slice(&slot.tenant_id.to_le_bytes());
        out.extend_from_slice(&slot.base_mask.0.to_le_bytes());
        out.push(slot.active);
        push_string(&mut out, name);
    }

    for entry in &snap.table_perms {
        out.extend_from_slice(&entry.role_id.0.to_le_bytes());
        out.extend_from_slice(&entry.tenant_id.to_le_bytes());
        out.extend_from_slice(&entry.table_id.to_le_bytes());
        out.extend_from_slice(&entry.table_mask.0.to_le_bytes());
    }

    for user in users {
        out.extend_from_slice(&user.user_id.0.to_le_bytes());
        out.extend_from_slice(&user.tenant_id.to_le_bytes());
        out.extend_from_slice(&user.role_id.0.to_le_bytes());
        out.push(user.active);
        push_scram(&mut out, &user.scram);
        push_string(&mut out, &user.username);
    }

    for (tid, next_idx) in counters {
        out.extend_from_slice(&tid.to_le_bytes());
        out.extend_from_slice(&next_idx.to_le_bytes());
    }

    out.extend_from_slice(&(owners.len() as u32).to_le_bytes());
    for (tid, entry) in owners {
        out.extend_from_slice(&tid.to_le_bytes());
        out.extend_from_slice(&entry.owner_user_id.0.to_le_bytes());
        out.extend_from_slice(&entry.owner_role_id.0.to_le_bytes());
        out.extend_from_slice(&entry.owner_level.to_le_bytes());
        out.push(entry.suspended);
        out.extend_from_slice(&entry.owner_mask.0.to_le_bytes());
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

pub fn decode_snapshot_bin(bytes: &[u8]) -> Result<IdentitySnapshot> {
    let payload = verify_and_strip_crc(bytes, SNAPSHOT_HEADER_LEN + 4)?;
    let mut r = BinReader::new(payload);

    if r.read_bytes(4)? != IDENTITY_MAGIC {
        return Err(ZenonError::Corruption(
            "invalid identity snapshot magic".into(),
        ));
    }
    let version = r.read_u8()?;
    if version != IDENTITY_FORMAT_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported identity snapshot version".into(),
        ));
    }
    let _reserved = r.read_bytes(3)?;
    let epoch = r.read_u64()?;
    let next_user_id = r.read_u32()?;
    let role_count = r.read_u32()? as usize;
    let table_perm_count = r.read_u32()? as usize;
    let user_count = r.read_u32()? as usize;
    let counter_count = r.read_u32()? as usize;

    let mut roles: HashMap<u32, Vec<Option<RoleSlot>>> = HashMap::new();
    let mut role_names: HashMap<(u32, String), RoleId> = HashMap::new();
    let mut role_id_to_name: HashMap<u32, Vec<Option<String>>> = HashMap::new();

    for _ in 0..role_count {
        let role_id = RoleId(r.read_u16()?);
        let role_level = r.read_u16()?;
        let tenant_id = r.read_u32()?;
        let base_mask = PermMask(r.read_u64()?);
        let active = r.read_u8()?;
        let role_name = r.read_string()?;

        let slot = RoleSlot {
            role_id,
            role_level,
            tenant_id,
            base_mask,
            active,
        };
        let idx = role_id.slot_index();
        let slots = roles.entry(tenant_id).or_default();
        let names = role_id_to_name.entry(tenant_id).or_default();
        if slots.len() <= idx {
            slots.resize(idx + 1, None);
            names.resize(idx + 1, None);
        }
        slots[idx] = Some(slot);
        if active != 0 && !role_name.is_empty() {
            role_names.insert((tenant_id, role_name.clone()), role_id);
        }
        names[idx] = Some(role_name);
    }

    let mut table_perms = Vec::with_capacity(table_perm_count);
    for _ in 0..table_perm_count {
        let role_id = RoleId(r.read_u16()?);
        let tenant_id = r.read_u32()?;
        let table_id = r.read_u32()?;
        let table_mask = PermMask(r.read_u64()?);
        table_perms.push(TablePermEntry {
            role_id,
            tenant_id,
            table_id,
            table_mask,
        });
    }
    table_perms.sort_unstable_by_key(|e| (e.role_id.0, e.tenant_id, e.table_id));

    let mut users: Vec<Option<UserSlot>> = Vec::new();
    let mut username_to_id: HashMap<(u32, String), UserId> = HashMap::new();
    for _ in 0..user_count {
        let user_id = UserId(r.read_u32()?);
        let tenant_id = r.read_u32()?;
        let role_id = RoleId(r.read_u16()?);
        let active = r.read_u8()?;
        let scram = r.read_scram()?;
        let username = r.read_string()?;

        let idx = user_id.0 as usize;
        if users.len() <= idx {
            users.resize(idx + 1, None);
        }
        if active != 0 && !username.is_empty() {
            username_to_id.insert((tenant_id, username.clone()), user_id);
        }
        users[idx] = Some(UserSlot {
            user_id,
            tenant_id,
            role_id,
            active,
            username,
            scram,
        });
    }

    let mut next_role_idx: HashMap<u32, u16> = HashMap::with_capacity(counter_count);
    for _ in 0..counter_count {
        let tid = r.read_u32()?;
        let next_idx = r.read_u16()?;
        next_role_idx.insert(tid, next_idx);
    }

    let owner_count = r.read_u32()? as usize;
    let mut ns_owners: HashMap<u32, NsOwnerEntry> = HashMap::with_capacity(owner_count);
    for _ in 0..owner_count {
        let tid = r.read_u32()?;
        let owner_user_id = UserId(r.read_u32()?);
        let owner_role_id = RoleId(r.read_u16()?);
        let owner_level = r.read_u16()?;
        let suspended = r.read_u8()?;
        let owner_mask = PermMask(r.read_u64()?);
        ns_owners.insert(
            tid,
            NsOwnerEntry {
                owner_user_id,
                owner_role_id,
                owner_level,
                suspended,
                _pad: [0; 7],
                owner_mask,
            },
        );
    }

    r.finish()?;

    Ok(IdentitySnapshot {
        epoch,
        roles,
        table_perms,
        users,
        username_to_id,
        role_names,
        role_id_to_name,
        next_role_idx,
        ns_owners,
        next_user_id,
    })
}

pub fn save_identity_file(path: &Path, snap: &IdentitySnapshot) -> Result<()> {
    let encoded = encode_snapshot_bin(snap);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = path.with_extension("bin.tmp");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp_path)?;
    f.write_all(&encoded)?;
    f.sync_all()?;
    drop(f);

    std::fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn load_identity_file(path: &Path) -> Result<IdentitySnapshot> {
    let raw = std::fs::read(path)?;
    decode_snapshot_bin(&raw)
}
