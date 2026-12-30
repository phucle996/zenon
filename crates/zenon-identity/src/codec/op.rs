use zenon_core::{Result, ZenonError, crc32c};

use crate::auth::ScramCredentialRecord;
use crate::perm::{PermMask, RoleId, UserId};

use super::{
    BinReader, IDENTITY_FORMAT_VERSION, IDENTITY_MAGIC, push_opt_u32, push_scram, push_string,
    verify_and_strip_crc,
};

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
    if r.read_u8()? != IDENTITY_FORMAT_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported identity op version".into(),
        ));
    }
    let tag = r.read_u8()?;
    let op = match tag {
        OP_CREATE_ROLE => IdentityOp::CreateRole {
            role_id: RoleId(r.read_u16()?),
            tenant_id: r.read_u32()?,
            role_level: r.read_u16()?,
            base_mask: PermMask(r.read_u64()?),
            role_name: r.read_string()?,
        },
        OP_DROP_ROLE => IdentityOp::DropRole {
            role_id: RoleId(r.read_u16()?),
            tenant_id: r.read_u32()?,
        },
        OP_GRANT_PERM => IdentityOp::GrantPerm {
            role_id: RoleId(r.read_u16()?),
            tenant_id: r.read_u32()?,
            table_id: r.read_opt_u32()?,
            mask: PermMask(r.read_u64()?),
        },
        OP_REVOKE_PERM => IdentityOp::RevokePerm {
            role_id: RoleId(r.read_u16()?),
            tenant_id: r.read_u32()?,
            table_id: r.read_opt_u32()?,
            mask: PermMask(r.read_u64()?),
        },
        OP_CREATE_USER => IdentityOp::CreateUser {
            user_id: UserId(r.read_u32()?),
            tenant_id: r.read_u32()?,
            role_id: RoleId(r.read_u16()?),
            username: r.read_string()?,
            scram: r.read_scram()?,
        },
        OP_DROP_USER => IdentityOp::DropUser {
            user_id: UserId(r.read_u32()?),
        },
        OP_RESET_PASSWORD => IdentityOp::ResetPassword {
            user_id: UserId(r.read_u32()?),
            scram: r.read_scram()?,
        },
        OP_TRANSFER_NAMESPACE_OWNER => IdentityOp::TransferNamespaceOwner {
            user_id: UserId(r.read_u32()?),
            old_role_id: RoleId(r.read_u16()?),
            target_ns_id: r.read_u32()?,
            new_role_id: RoleId(r.read_u16()?),
            role_level: r.read_u16()?,
            base_mask: PermMask(r.read_u64()?),
            role_name: r.read_string()?,
        },
        OP_PURGE_NAMESPACE => IdentityOp::PurgeNamespace {
            ns_id: r.read_u32()?,
        },
        OP_REASSIGN_NAMESPACE_OWNER => IdentityOp::ReassignNamespaceOwner {
            ns_id: r.read_u32()?,
            old_owner_user_id: UserId(r.read_u32()?),
            old_owner_role_id: RoleId(r.read_u16()?),
            new_owner_user_id: UserId(r.read_u32()?),
            old_staging_role_id: RoleId(r.read_u16()?),
            new_role_id: RoleId(r.read_u16()?),
            role_level: r.read_u16()?,
            base_mask: PermMask(r.read_u64()?),
            role_name: r.read_string()?,
        },
        OP_SET_NAMESPACE_SUSPENDED => IdentityOp::SetNamespaceSuspended {
            ns_id: r.read_u32()?,
            suspended: r.read_u8()? != 0,
        },
        OP_GRANT_OWNER_PERM => IdentityOp::GrantOwnerPerm {
            ns_id: r.read_u32()?,
            mask: PermMask(r.read_u64()?),
        },
        OP_REVOKE_OWNER_PERM => IdentityOp::RevokeOwnerPerm {
            ns_id: r.read_u32()?,
            mask: PermMask(r.read_u64()?),
        },
        _ => {
            return Err(ZenonError::Corruption(format!(
                "unknown identity op tag: {tag}"
            )));
        }
    };
    r.finish()?;
    Ok(op)
}
