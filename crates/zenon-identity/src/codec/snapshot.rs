use hashbrown::HashMap;
use zenon_core::{Result, ZenonError, crc32c};

use crate::context::NsOwnerEntry;
use crate::perm::{PermMask, RoleId, UserId};
use crate::store::{
    IdentitySnapshot, NamespaceIdentity, NsNameKey, RoleSlot, TablePermEntry, UserSlot,
};

use super::{
    BinReader, IDENTITY_FORMAT_VERSION, IDENTITY_MAGIC, SCRAM_BIN_LEN, push_scram, push_string,
    verify_and_strip_crc,
};

const SNAPSHOT_HEADER_LEN: usize = 36;
const MIN_ROLE_RECORD_LEN: usize = 19;
const TABLE_PERM_RECORD_LEN: usize = 18;
const MIN_USER_RECORD_LEN: usize = 11 + SCRAM_BIN_LEN + 2;
const COUNTER_RECORD_LEN: usize = 6;
const OWNER_RECORD_LEN: usize = 21;
const MAX_DECODE_USER_SLOTS: usize = 1 << 20;

pub fn encode_snapshot_bin(snap: &IdentitySnapshot) -> Vec<u8> {
    let mut ns_ids: Vec<u32> = snap.namespaces.keys().copied().collect();
    ns_ids.sort_unstable();

    let mut roles: Vec<(RoleSlot, &str)> = Vec::new();
    let mut counters: Vec<(u32, u16)> = Vec::new();
    let mut owners: Vec<(u32, NsOwnerEntry)> = Vec::new();

    for tid in ns_ids {
        let Some(ns) = snap.namespaces.get(&tid) else {
            continue;
        };
        if ns.next_role_idx > 0 || !ns.roles.is_empty() {
            counters.push((tid, ns.next_role_idx));
        }
        if let Some(owner) = ns.owner {
            owners.push((tid, owner));
        }
        for (idx, slot_opt) in ns.roles.iter().enumerate() {
            if let Some(slot) = slot_opt {
                let name = ns
                    .role_names_by_id
                    .get(idx)
                    .and_then(|s| s.as_deref())
                    .unwrap_or("");
                roles.push((*slot, name));
            }
        }
    }

    let users: Vec<&UserSlot> = snap.users.iter().filter_map(|u| u.as_ref()).collect();

    let est_size = SNAPSHOT_HEADER_LEN
        + roles.len() * 32
        + snap.table_perms.len() * TABLE_PERM_RECORD_LEN
        + users.len() * (SCRAM_BIN_LEN + 32)
        + counters.len() * COUNTER_RECORD_LEN
        + 4
        + owners.len() * OWNER_RECORD_LEN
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
    if r.read_u8()? != IDENTITY_FORMAT_VERSION {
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

    let min_body_bytes = role_count
        .checked_mul(MIN_ROLE_RECORD_LEN)
        .and_then(|v| v.checked_add(table_perm_count.checked_mul(TABLE_PERM_RECORD_LEN)?))
        .and_then(|v| v.checked_add(user_count.checked_mul(MIN_USER_RECORD_LEN)?))
        .and_then(|v| v.checked_add(counter_count.checked_mul(COUNTER_RECORD_LEN)?))
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| ZenonError::Corruption("identity snapshot count overflow".into()))?;
    if min_body_bytes > r.remaining() {
        return Err(ZenonError::Corruption(
            "identity snapshot counts exceed payload length".into(),
        ));
    }

    let mut namespaces: HashMap<u32, NamespaceIdentity> = HashMap::new();
    let mut role_names: HashMap<NsNameKey, RoleId> = HashMap::with_capacity(role_count);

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
        let ns = namespaces.entry(tenant_id).or_default();
        if ns.roles.len() <= idx {
            ns.roles.resize(idx + 1, None);
            ns.role_names_by_id.resize(idx + 1, None);
        }
        ns.roles[idx] = Some(slot);
        if active != 0 && !role_name.is_empty() {
            role_names.insert(NsNameKey(tenant_id, role_name.clone()), role_id);
        }
        ns.role_names_by_id[idx] = Some(role_name);
    }

    let mut table_perms = Vec::with_capacity(table_perm_count);
    for _ in 0..table_perm_count {
        let role_id = RoleId(r.read_u16()?);
        let tenant_id = r.read_u32()?;
        let table_id = r.read_u32()?;
        let table_mask = PermMask(r.read_u64()?);
        table_perms.push(TablePermEntry {
            table_mask,
            tenant_id,
            table_id,
            role_id,
        });
    }
    table_perms.sort_unstable_by_key(|e| (e.role_id.0, e.tenant_id, e.table_id));

    let max_user_slot = user_count.saturating_add(4096).min(MAX_DECODE_USER_SLOTS);
    let mut users: Vec<Option<UserSlot>> = Vec::with_capacity(user_count);
    let mut username_to_id: HashMap<NsNameKey, UserId> = HashMap::with_capacity(user_count);
    for _ in 0..user_count {
        let user_id = UserId(r.read_u32()?);
        let tenant_id = r.read_u32()?;
        let role_id = RoleId(r.read_u16()?);
        let active = r.read_u8()?;
        let scram = r.read_scram()?;
        let username = r.read_string()?;

        let idx = user_id.0 as usize;
        if idx >= max_user_slot {
            return Err(ZenonError::Corruption(
                "identity snapshot user_id exceeds safe slot bound".into(),
            ));
        }
        if users.len() <= idx {
            users.resize(idx + 1, None);
        }
        if active != 0 && !username.is_empty() {
            username_to_id.insert(NsNameKey(tenant_id, username.clone()), user_id);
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

    for _ in 0..counter_count {
        let tid = r.read_u32()?;
        let next_idx = r.read_u16()?;
        namespaces.entry(tid).or_default().next_role_idx = next_idx;
    }

    let owner_count = r.read_u32()? as usize;
    if owner_count
        .checked_mul(OWNER_RECORD_LEN)
        .is_none_or(|need| need > r.remaining())
    {
        return Err(ZenonError::Corruption(
            "identity snapshot owner count exceeds payload length".into(),
        ));
    }
    for _ in 0..owner_count {
        let tid = r.read_u32()?;
        let owner_user_id = UserId(r.read_u32()?);
        let owner_role_id = RoleId(r.read_u16()?);
        let owner_level = r.read_u16()?;
        let suspended = r.read_u8()?;
        let owner_mask = PermMask(r.read_u64()?);
        namespaces.entry(tid).or_default().owner = Some(NsOwnerEntry {
            owner_user_id,
            owner_role_id,
            owner_level,
            suspended,
            _pad: [0; 7],
            owner_mask,
        });
    }

    r.finish()?;

    Ok(IdentitySnapshot {
        epoch,
        namespaces,
        table_perms,
        users,
        username_to_id,
        role_names,
        next_user_id,
    })
}
