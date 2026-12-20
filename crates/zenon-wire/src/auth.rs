use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use zenon_core::{Result, ZenonError};

use crate::codec::{
    encode_auth_cleartext, encode_auth_ok, encode_auth_sasl, encode_auth_sasl_continue,
    encode_auth_sasl_final,
};

pub const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";
pub const DEFAULT_SCRAM_ITERATIONS: u32 = 4096;

#[inline]
fn ct_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScramCredentials {
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

impl ScramCredentials {
    pub fn from_password(password: &str, salt: &[u8], iterations: u32) -> Result<Self> {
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
        let client_key = hmac::sign(&sp_key, b"Client Key");
        let server_key_tag = hmac::sign(&sp_key, b"Server Key");
        let stored_key_digest = digest(&SHA256, client_key.as_ref());

        let mut stored_key = [0u8; 32];
        stored_key.copy_from_slice(stored_key_digest.as_ref());
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(server_key_tag.as_ref());

        Ok(Self {
            salt: salt.to_vec(),
            iterations,
            stored_key,
            server_key,
        })
    }

    pub fn from_password_random_salt(password: &str, iterations: u32) -> Result<Self> {
        let mut salt = [0u8; 16];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| ZenonError::AuthFailed("CSPRNG failure generating SCRAM salt".into()))?;
        Self::from_password(password, &salt, iterations)
    }

    pub fn from_identity_record(rec: &zenon_identity::ScramCredentialRecord) -> Self {
        Self {
            salt: rec.salt.to_vec(),
            iterations: rec.iterations,
            stored_key: rec.stored_key,
            server_key: rec.server_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCredential {
    Trust,
    Cleartext(String),
    ScramSha256(ScramCredentials),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Continue,
    Authenticated,
}

#[derive(Debug, Clone)]
enum ScramStage {
    AwaitClientFirst,
    AwaitClientFinal {
        gs2_header: String,
        client_first_bare: String,
        combined_nonce: String,
        server_first: String,
    },
    Done,
}

#[derive(Debug, Clone)]
pub struct ScramServer {
    creds: ScramCredentials,
    stage: ScramStage,
}

impl ScramServer {
    pub fn new(creds: ScramCredentials) -> Self {
        Self {
            creds,
            stage: ScramStage::AwaitClientFirst,
        }
    }

    pub fn write_initial_challenge(out: &mut Vec<u8>) {
        encode_auth_sasl(&[SCRAM_MECHANISM], out);
    }

    pub fn handle_message(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<AuthOutcome> {
        match &self.stage {
            ScramStage::AwaitClientFirst => {
                self.handle_client_first(payload, out)?;
                Ok(AuthOutcome::Continue)
            }
            ScramStage::AwaitClientFinal { .. } => {
                self.handle_client_final(payload, out)?;
                Ok(AuthOutcome::Authenticated)
            }
            ScramStage::Done => Err(ZenonError::WireProtocol(
                "unexpected SCRAM message after completion".into(),
            )),
        }
    }

    fn handle_client_first(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let mech_end = payload
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| ZenonError::AuthFailed("missing SASL mechanism terminator".into()))?;
        let mech = std::str::from_utf8(&payload[..mech_end])
            .map_err(|_| ZenonError::AuthFailed("invalid UTF-8 SASL mechanism".into()))?;
        if mech != SCRAM_MECHANISM {
            return Err(ZenonError::AuthFailed(format!(
                "unsupported SASL mechanism: {mech}"
            )));
        }

        let len_start = mech_end + 1;
        if len_start + 4 > payload.len() {
            return Err(ZenonError::AuthFailed(
                "truncated SASLInitialResponse length".into(),
            ));
        }
        let resp_len = i32::from_be_bytes([
            payload[len_start],
            payload[len_start + 1],
            payload[len_start + 2],
            payload[len_start + 3],
        ]);
        let body = &payload[len_start + 4..];
        if resp_len < 0 || body.len() != resp_len as usize {
            return Err(ZenonError::AuthFailed(
                "invalid SASLInitialResponse payload length".into(),
            ));
        }

        let client_first = std::str::from_utf8(body)
            .map_err(|_| ZenonError::AuthFailed("invalid UTF-8 client-first-message".into()))?;
        let c1 = client_first
            .find(',')
            .ok_or_else(|| ZenonError::AuthFailed("malformed GS2 header".into()))?;
        let c2 = client_first[c1 + 1..]
            .find(',')
            .map(|off| c1 + 1 + off)
            .ok_or_else(|| ZenonError::AuthFailed("malformed GS2 header".into()))?;

        let gs2_flag = &client_first[..c1];
        if gs2_flag != "n" && gs2_flag != "y" {
            return Err(ZenonError::AuthFailed(
                "unsupported GS2 channel-binding flag".into(),
            ));
        }
        let gs2_header = &client_first[..=c2];
        let client_first_bare = &client_first[c2 + 1..];

        let mut client_nonce: Option<&str> = None;
        for attr in client_first_bare.split(',') {
            if attr.starts_with("m=") {
                return Err(ZenonError::AuthFailed(
                    "unsupported mandatory SCRAM extension".into(),
                ));
            }
            if let Some(v) = attr.strip_prefix("r=") {
                client_nonce = Some(v);
            }
        }
        let client_nonce = client_nonce
            .filter(|n| !n.is_empty() && n.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b','))
            .ok_or_else(|| ZenonError::AuthFailed("invalid SCRAM client nonce".into()))?;

        let mut srv_nonce_raw = [0u8; 18];
        SystemRandom::new()
            .fill(&mut srv_nonce_raw)
            .map_err(|_| ZenonError::AuthFailed("CSPRNG failure generating server nonce".into()))?;
        let server_nonce = B64.encode(srv_nonce_raw);
        let combined_nonce = format!("{client_nonce}{server_nonce}");
        let server_first = format!(
            "r={combined_nonce},s={},i={}",
            B64.encode(&self.creds.salt),
            self.creds.iterations
        );

        encode_auth_sasl_continue(server_first.as_bytes(), out);

        self.stage = ScramStage::AwaitClientFinal {
            gs2_header: gs2_header.to_owned(),
            client_first_bare: client_first_bare.to_owned(),
            combined_nonce,
            server_first,
        };
        Ok(())
    }

    fn handle_client_final(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let ScramStage::AwaitClientFinal {
            gs2_header,
            client_first_bare,
            combined_nonce,
            server_first,
        } = &self.stage
        else {
            return Err(ZenonError::AuthFailed("invalid SCRAM server state".into()));
        };

        let client_final = std::str::from_utf8(payload)
            .map_err(|_| ZenonError::AuthFailed("invalid UTF-8 client-final-message".into()))?;
        let (without_proof, proof_b64) = client_final
            .rsplit_once(",p=")
            .ok_or_else(|| ZenonError::AuthFailed("missing SCRAM client proof".into()))?;

        let mut cbind_b64: Option<&str> = None;
        let mut nonce: Option<&str> = None;
        for attr in without_proof.split(',') {
            if let Some(v) = attr.strip_prefix("c=") {
                cbind_b64 = Some(v);
            } else if let Some(v) = attr.strip_prefix("r=") {
                nonce = Some(v);
            }
        }

        let expected_cbind = B64.encode(gs2_header.as_bytes());
        if cbind_b64 != Some(expected_cbind.as_str()) {
            return Err(ZenonError::AuthFailed(
                "SCRAM channel-binding mismatch".into(),
            ));
        }
        if nonce != Some(combined_nonce.as_str()) {
            return Err(ZenonError::AuthFailed("SCRAM nonce mismatch".into()));
        }

        let proof_vec = B64
            .decode(proof_b64)
            .map_err(|_| ZenonError::AuthFailed("invalid base64 SCRAM proof".into()))?;
        if proof_vec.len() != 32 {
            return Err(ZenonError::AuthFailed("invalid SCRAM proof length".into()));
        }

        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
        let sk_hmac = hmac::Key::new(hmac::HMAC_SHA256, &self.creds.stored_key);
        let client_sig = hmac::sign(&sk_hmac, auth_message.as_bytes());

        let mut client_key = [0u8; 32];
        for (dst, (&p, &s)) in client_key
            .iter_mut()
            .zip(proof_vec.iter().zip(client_sig.as_ref().iter()))
        {
            *dst = p ^ s;
        }
        let recovered_stored_key = digest(&SHA256, &client_key);
        if !ct_eq_32(recovered_stored_key.as_ref(), &self.creds.stored_key) {
            return Err(ZenonError::AuthFailed(
                "SCRAM-SHA-256 authentication failed".into(),
            ));
        }

        let srv_hmac = hmac::Key::new(hmac::HMAC_SHA256, &self.creds.server_key);
        let server_sig = hmac::sign(&srv_hmac, auth_message.as_bytes());
        let server_final = format!("v={}", B64.encode(server_sig.as_ref()));

        encode_auth_sasl_final(server_final.as_bytes(), out);
        encode_auth_ok(out);
        self.stage = ScramStage::Done;
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub enum AuthSession {
    #[default]
    Done,
    AwaitCleartext {
        expected: String,
    },
    Scram(ScramServer),
}

impl AuthSession {
    pub fn start(cred: AuthCredential, out: &mut Vec<u8>) -> (Self, AuthOutcome) {
        match cred {
            AuthCredential::Trust => {
                encode_auth_ok(out);
                (Self::Done, AuthOutcome::Authenticated)
            }
            AuthCredential::Cleartext(expected) => {
                encode_auth_cleartext(out);
                (Self::AwaitCleartext { expected }, AuthOutcome::Continue)
            }
            AuthCredential::ScramSha256(creds) => {
                ScramServer::write_initial_challenge(out);
                (Self::Scram(ScramServer::new(creds)), AuthOutcome::Continue)
            }
        }
    }

    pub fn handle_password(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<AuthOutcome> {
        match self {
            Self::Done => Err(ZenonError::WireProtocol(
                "unexpected password message when already authenticated".into(),
            )),
            Self::AwaitCleartext { expected } => {
                let raw = payload.strip_suffix(&[0]).unwrap_or(payload);
                let got_hash = digest(&SHA256, raw);
                let exp_hash = digest(&SHA256, expected.as_bytes());
                let mut exp_arr = [0u8; 32];
                exp_arr.copy_from_slice(exp_hash.as_ref());
                if !ct_eq_32(got_hash.as_ref(), &exp_arr) {
                    return Err(ZenonError::AuthFailed(
                        "password authentication failed".into(),
                    ));
                }
                encode_auth_ok(out);
                *self = Self::Done;
                Ok(AuthOutcome::Authenticated)
            }
            Self::Scram(server) => {
                let outcome = server.handle_message(payload, out)?;
                if outcome == AuthOutcome::Authenticated {
                    *self = Self::Done;
                }
                Ok(outcome)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScramClient {
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: [u8; 32],
}

impl ScramClient {
    pub fn start(password: &str) -> Result<(Self, Vec<u8>)> {
        let mut nonce_raw = [0u8; 18];
        SystemRandom::new()
            .fill(&mut nonce_raw)
            .map_err(|_| ZenonError::AuthFailed("CSPRNG failure generating SCRAM nonce".into()))?;
        let client_nonce = B64.encode(nonce_raw);
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first = format!("n,,{client_first_bare}");

        let mut payload = Vec::with_capacity(SCRAM_MECHANISM.len() + 1 + 4 + client_first.len());
        payload.extend_from_slice(SCRAM_MECHANISM.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
        payload.extend_from_slice(client_first.as_bytes());

        Ok((
            Self {
                password: password.to_owned(),
                client_nonce,
                client_first_bare,
                expected_server_sig: [0u8; 32],
            },
            payload,
        ))
    }

    pub fn handle_server_first(&mut self, server_first: &str) -> Result<Vec<u8>> {
        let mut full_nonce = "";
        let mut salt_b64 = "";
        let mut iterations = 0u32;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                full_nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iterations = v
                    .parse()
                    .map_err(|_| ZenonError::AuthFailed("invalid SCRAM iteration count".into()))?;
            }
        }
        if !full_nonce.starts_with(&self.client_nonce) {
            return Err(ZenonError::AuthFailed("SCRAM server nonce mismatch".into()));
        }
        let iters = NonZeroU32::new(iterations)
            .ok_or_else(|| ZenonError::AuthFailed("SCRAM iterations must be > 0".into()))?;
        let salt = B64
            .decode(salt_b64)
            .map_err(|_| ZenonError::AuthFailed("invalid SCRAM salt base64".into()))?;

        let mut salted_password = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            self.password.as_bytes(),
            &mut salted_password,
        );
        let sp_key = hmac::Key::new(hmac::HMAC_SHA256, &salted_password);
        let client_key = hmac::sign(&sp_key, b"Client Key");
        let server_key = hmac::sign(&sp_key, b"Server Key");
        let stored_key = digest(&SHA256, client_key.as_ref());

        salted_password.fill(0);
        std::hint::black_box(&salted_password);

        let without_proof = format!("c=biws,r={full_nonce}");
        let auth_message = format!("{},{server_first},{without_proof}", self.client_first_bare);

        let sk_hmac = hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref());
        let client_sig = hmac::sign(&sk_hmac, auth_message.as_bytes());
        let mut proof = [0u8; 32];
        for (dst, (&ck, &cs)) in proof
            .iter_mut()
            .zip(client_key.as_ref().iter().zip(client_sig.as_ref().iter()))
        {
            *dst = ck ^ cs;
        }

        let srv_hmac = hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref());
        let expected_srv = hmac::sign(&srv_hmac, auth_message.as_bytes());
        self.expected_server_sig
            .copy_from_slice(expected_srv.as_ref());

        Ok(format!("{without_proof},p={}", B64.encode(proof)).into_bytes())
    }

    pub fn verify_server_final(&self, server_final: &str) -> Result<()> {
        let sig_b64 = server_final
            .strip_prefix("v=")
            .ok_or_else(|| ZenonError::AuthFailed("missing SCRAM server signature".into()))?;
        let actual = B64
            .decode(sig_b64)
            .map_err(|_| ZenonError::AuthFailed("invalid SCRAM server signature base64".into()))?;
        if !ct_eq_32(&actual, &self.expected_server_sig) {
            return Err(ZenonError::AuthFailed(
                "SCRAM server signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_auth_frame(buf: &[u8]) -> (u32, &[u8], usize) {
        assert_eq!(buf[0], b'R');
        let len = i32::from_be_bytes(buf[1..5].try_into().unwrap()) as usize;
        let code = u32::from_be_bytes(buf[5..9].try_into().unwrap());
        (code, &buf[9..1 + len], 1 + len)
    }

    #[test]
    fn scram_roundtrip() {
        let creds = ScramCredentials::from_password_random_salt("s3cr3t!", 4096).unwrap();
        let mut out = Vec::new();
        let (mut session, outcome) =
            AuthSession::start(AuthCredential::ScramSha256(creds), &mut out);
        assert_eq!(outcome, AuthOutcome::Continue);
        let (code, mechs, _) = read_auth_frame(&out);
        assert_eq!(code, 10);
        assert_eq!(mechs, b"SCRAM-SHA-256\0\0");

        let (mut client, initial_payload) = ScramClient::start("s3cr3t!").unwrap();
        out.clear();
        assert_eq!(
            session.handle_password(&initial_payload, &mut out).unwrap(),
            AuthOutcome::Continue
        );
        let (code, srv_first, _) = read_auth_frame(&out);
        assert_eq!(code, 11);

        let final_payload = client
            .handle_server_first(std::str::from_utf8(srv_first).unwrap())
            .unwrap();
        out.clear();
        assert_eq!(
            session.handle_password(&final_payload, &mut out).unwrap(),
            AuthOutcome::Authenticated
        );
        let (code1, srv_final, n1) = read_auth_frame(&out);
        assert_eq!(code1, 12);
        client
            .verify_server_final(std::str::from_utf8(srv_final).unwrap())
            .unwrap();
        let (code2, rest, n2) = read_auth_frame(&out[n1..]);
        assert_eq!(code2, 0);
        assert!(rest.is_empty());
        assert_eq!(n1 + n2, out.len());

        let id_rec = zenon_identity::derive_scram_record("id-s3cr3t!", 4096).unwrap();
        let id_creds = ScramCredentials::from_identity_record(&id_rec);
        out.clear();
        let (mut id_session, id_outcome) =
            AuthSession::start(AuthCredential::ScramSha256(id_creds), &mut out);
        assert_eq!(id_outcome, AuthOutcome::Continue);
        let (mut id_client, id_init) = ScramClient::start("id-s3cr3t!").unwrap();
        out.clear();
        assert_eq!(
            id_session.handle_password(&id_init, &mut out).unwrap(),
            AuthOutcome::Continue
        );
        let (_, id_srv_first, _) = read_auth_frame(&out);
        let id_final = id_client
            .handle_server_first(std::str::from_utf8(id_srv_first).unwrap())
            .unwrap();
        out.clear();
        assert_eq!(
            id_session.handle_password(&id_final, &mut out).unwrap(),
            AuthOutcome::Authenticated
        );
        let (_, id_srv_final, _) = read_auth_frame(&out);
        id_client
            .verify_server_final(std::str::from_utf8(id_srv_final).unwrap())
            .unwrap();
    }

    #[test]
    fn auth_modes_and_rejection() {
        let mut out = Vec::new();
        let (_, outcome) = AuthSession::start(AuthCredential::Trust, &mut out);
        assert_eq!(outcome, AuthOutcome::Authenticated);
        assert_eq!(read_auth_frame(&out).0, 0);

        out.clear();
        let (mut session, outcome) =
            AuthSession::start(AuthCredential::Cleartext("pw123".into()), &mut out);
        assert_eq!(outcome, AuthOutcome::Continue);
        assert_eq!(read_auth_frame(&out).0, 3);
        assert!(session.handle_password(b"wrong\0", &mut out).is_err());
        out.clear();
        assert_eq!(
            session.handle_password(b"pw123\0", &mut out).unwrap(),
            AuthOutcome::Authenticated
        );
        assert_eq!(read_auth_frame(&out).0, 0);

        let creds = ScramCredentials::from_password_random_salt("good-pass", 4096).unwrap();
        out.clear();
        let (mut session, _) = AuthSession::start(AuthCredential::ScramSha256(creds), &mut out);
        let (mut bad_client, init) = ScramClient::start("bad-pass").unwrap();
        out.clear();
        session.handle_password(&init, &mut out).unwrap();
        let (_, srv_first, _) = read_auth_frame(&out);
        let final_msg = bad_client
            .handle_server_first(std::str::from_utf8(srv_first).unwrap())
            .unwrap();
        out.clear();
        assert!(session.handle_password(&final_msg, &mut out).is_err());
    }
}
