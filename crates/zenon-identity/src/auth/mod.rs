pub mod rate_limit;
pub mod scram;

use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use zenon_core::{Result, ZenonError};

pub use rate_limit::AuthRateLimiter;
pub use scram::{SCRAM_MECHANISM, ScramClient, ScramCredentials, ScramServer};

pub const DEFAULT_SCRAM_ITERATIONS: u32 = 4096;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScramCredentialRecord {
    pub salt: [u8; 16],
    pub iterations: u32,
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

const _: () = assert!(std::mem::size_of::<ScramCredentialRecord>() == 84);

pub(crate) struct ScramDerivedKeys {
    pub(crate) client_key: [u8; 32],
    pub(crate) stored_key: [u8; 32],
    pub(crate) server_key: [u8; 32],
}

impl Drop for ScramDerivedKeys {
    fn drop(&mut self) {
        self.client_key.fill(0);
        std::hint::black_box(&self.client_key);
    }
}

#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    std::hint::black_box(diff) == 0
}

pub(crate) fn derive_scram_keys(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<ScramDerivedKeys> {
    let iters = NonZeroU32::new(iterations)
        .ok_or_else(|| ZenonError::InvalidArg("SCRAM iterations must be > 0".into()))?;
    if salt.is_empty() {
        return Err(ZenonError::InvalidArg(
            "SCRAM salt must be non-empty".into(),
        ));
    }

    let mut salted_password = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        password.as_bytes(),
        &mut salted_password,
    );

    let sp_key = hmac::Key::new(hmac::HMAC_SHA256, &salted_password);
    let client_key_tag = hmac::sign(&sp_key, b"Client Key");
    let server_key_tag = hmac::sign(&sp_key, b"Server Key");
    let stored_key_digest = digest(&SHA256, client_key_tag.as_ref());

    salted_password.fill(0);
    std::hint::black_box(&salted_password);

    let mut client_key = [0u8; 32];
    client_key.copy_from_slice(client_key_tag.as_ref());
    let mut stored_key = [0u8; 32];
    stored_key.copy_from_slice(stored_key_digest.as_ref());
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(server_key_tag.as_ref());

    Ok(ScramDerivedKeys {
        client_key,
        stored_key,
        server_key,
    })
}

pub fn derive_scram_record_with_salt(
    password: &str,
    salt: [u8; 16],
    iterations: u32,
) -> Result<ScramCredentialRecord> {
    let keys = derive_scram_keys(password, &salt, iterations)?;
    Ok(ScramCredentialRecord {
        salt,
        iterations,
        stored_key: keys.stored_key,
        server_key: keys.server_key,
    })
}

pub fn derive_scram_record(password: &str, iterations: u32) -> Result<ScramCredentialRecord> {
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| ZenonError::AuthFailed("CSPRNG failure generating SCRAM salt".into()))?;
    derive_scram_record_with_salt(password, salt, iterations)
}

pub fn verify_password_direct(password: &str, rec: &ScramCredentialRecord) -> bool {
    let Ok(derived) = derive_scram_record_with_salt(password, rec.salt, rec.iterations) else {
        return false;
    };
    ct_eq_32(&derived.stored_key, &rec.stored_key) & ct_eq_32(&derived.server_key, &rec.server_key)
}

pub fn encode_salt_base64(salt: &[u8; 16]) -> String {
    B64.encode(salt)
}
