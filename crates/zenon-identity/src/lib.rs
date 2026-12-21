pub mod auth;
pub mod codec;
pub mod scram;
pub mod store;
pub mod types;

pub use auth::{
    AuthRateLimiter, DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, ct_eq_32,
    derive_scram_record, derive_scram_record_with_salt, encode_salt_base64, verify_password_direct,
};
pub use codec::{
    IDENTITY_FORMAT_VERSION, IDENTITY_MAGIC, IdentityOp, decode_identity_op, decode_snapshot_bin,
    encode_identity_op, encode_snapshot_bin, load_identity_file, save_identity_file,
};
pub use scram::{SCRAM_MECHANISM, ScramClient, ScramCredentials, ScramServer};
pub use store::{
    IdentityEngine, IdentitySnapshot, RoleSlot, TablePermEntry, UserSlot, VisibleRoleSummary,
    VisibleUserSummary, check_base_perm_asm, check_base_perm_fast, check_perm_asm, check_perm_fast,
    resolve_ns_binding_binary_search_asm,
};
pub use types::{
    ActorContext, INDEX_MASK, NS_SCOPE_BIT, PermMask, ROOT_LEVEL, ROOT_ROLE_ID, ROOT_USER_ID,
    RoleId, SessionIdentityCache, TENANT_SCOPE_BIT, UserId, UserNsBinding,
    role_id_is_ns_scoped_asm,
};

#[cfg(test)]
mod tests;
