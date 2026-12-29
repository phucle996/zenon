use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use zenon_core::{Result, ZenonError};

use super::der_parser::extract_tbs_subject_der;
use super::{CertSerial, OID_COMMON_NAME, OID_SAN};

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

#[derive(Debug, Clone)]
pub struct GeneratedCa {
    pub cert_pem: Vec<u8>,
    pub cert_der: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct GeneratedLeaf {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub serial: CertSerial,
}

fn der_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    der_push_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let slice = &be[start..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_wrap(0x02, &body)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_wrap(0x06, encoded)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_wrap(0x03, &body)
}

fn der_sig_alg_ecdsa_sha256() -> Vec<u8> {
    // QUIRK: RFC 5758 §3.2 requires omitting the parameters field for ecdsa-with-SHA256.
    der_wrap(0x30, &der_oid(OID_ECDSA_SHA256))
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let mut atv_body = der_oid(OID_COMMON_NAME);
    atv_body.extend_from_slice(&der_wrap(0x0C, cn.as_bytes()));
    let atv = der_wrap(0x30, &atv_body);
    let rdn = der_wrap(0x31, &atv);
    der_wrap(0x30, &rdn)
}

fn der_validity_2025_2035() -> Vec<u8> {
    let mut body = der_wrap(0x17, b"250101000000Z");
    body.extend_from_slice(&der_wrap(0x17, b"350101000000Z"));
    der_wrap(0x30, &body)
}

fn der_spki_p256(pub_key: &[u8]) -> Vec<u8> {
    let mut alg_body = der_oid(OID_EC_PUBLIC_KEY);
    alg_body.extend_from_slice(&der_oid(OID_PRIME256V1));
    let mut body = der_wrap(0x30, &alg_body);
    body.extend_from_slice(&der_bit_string(0, pub_key));
    der_wrap(0x30, &body)
}

fn der_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    body.extend_from_slice(&der_wrap(0x04, value));
    der_wrap(0x30, &body)
}

fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = B64.encode(der);
    let mut out = Vec::with_capacity(b64.len() + label.len() * 2 + 64);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    out
}

fn sign_tbs(keypair: &EcdsaKeyPair, rng: &SystemRandom, tbs_der: &[u8]) -> Result<Vec<u8>> {
    let sig = keypair
        .sign(rng, tbs_der)
        .map_err(|_| ZenonError::AuthFailed("ECDSA P-256 signing failed".into()))?;
    let mut cert_body = Vec::with_capacity(tbs_der.len() + sig.as_ref().len() + 32);
    cert_body.extend_from_slice(tbs_der);
    cert_body.extend_from_slice(&der_sig_alg_ecdsa_sha256());
    cert_body.extend_from_slice(&der_bit_string(0, sig.as_ref()));
    Ok(der_wrap(0x30, &cert_body))
}

pub fn generate_ca(cn: &str) -> Result<GeneratedCa> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| ZenonError::AuthFailed("failed to generate CA keypair".into()))?;
    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| ZenonError::AuthFailed("failed to load generated CA keypair".into()))?;

    let name = der_cn_name(cn);
    let bc_val = der_wrap(0x30, &[0x01, 0x01, 0xFF]);
    let ku_val = der_bit_string(1, &[0x06]);

    let mut exts_body = der_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
    exts_body.extend_from_slice(&der_extension(OID_KEY_USAGE, true, &ku_val));
    let exts_explicit = der_wrap(0xA3, &der_wrap(0x30, &exts_body));

    let mut tbs_body = Vec::with_capacity(256);
    tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
    tbs_body.extend_from_slice(&der_integer_u64(1));
    tbs_body.extend_from_slice(&der_sig_alg_ecdsa_sha256());
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&der_validity_2025_2035());
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&der_spki_p256(keypair.public_key().as_ref()));
    tbs_body.extend_from_slice(&exts_explicit);

    let tbs_der = der_wrap(0x30, &tbs_body);
    let cert_der = sign_tbs(&keypair, &rng, &tbs_der)?;
    let cert_pem = encode_pem("CERTIFICATE", &cert_der);

    Ok(GeneratedCa {
        cert_pem,
        cert_der,
        key_pkcs8: pkcs8.as_ref().to_vec(),
    })
}

pub fn issue_leaf(
    ca: &GeneratedCa,
    serial_num: u64,
    cn: &str,
    san_dns: &[&str],
    san_uris: &[&str],
    is_client: bool,
) -> Result<GeneratedLeaf> {
    if serial_num == 0 {
        return Err(ZenonError::InvalidArg(
            "certificate serial_num must be > 0".into(),
        ));
    }
    let rng = SystemRandom::new();
    let ca_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &ca.key_pkcs8, &rng)
        .map_err(|_| ZenonError::AuthFailed("invalid CA PKCS#8 private key".into()))?;
    let issuer_der = extract_tbs_subject_der(&ca.cert_der)?;

    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| ZenonError::AuthFailed("failed to generate leaf keypair".into()))?;
    let leaf_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
            .map_err(|_| ZenonError::AuthFailed("failed to load leaf keypair".into()))?;

    let bc_val = der_wrap(0x30, &[]);
    let ku_val = der_bit_string(7, &[0x80]);

    let mut eku_body = der_oid(OID_EKU_SERVER_AUTH);
    if is_client {
        eku_body.extend_from_slice(&der_oid(OID_EKU_CLIENT_AUTH));
    }
    let eku_val = der_wrap(0x30, &eku_body);

    let mut san_body = Vec::new();
    for dns in san_dns {
        san_body.extend_from_slice(&der_wrap(0x82, dns.as_bytes()));
    }
    san_body.extend_from_slice(&der_wrap(0x87, &[127, 0, 0, 1]));
    for uri in san_uris {
        san_body.extend_from_slice(&der_wrap(0x86, uri.as_bytes()));
    }
    let san_val = der_wrap(0x30, &san_body);

    let mut exts_body = der_extension(OID_BASIC_CONSTRAINTS, true, &bc_val);
    exts_body.extend_from_slice(&der_extension(OID_KEY_USAGE, true, &ku_val));
    exts_body.extend_from_slice(&der_extension(OID_EXT_KEY_USAGE, false, &eku_val));
    exts_body.extend_from_slice(&der_extension(OID_SAN, false, &san_val));
    let exts_explicit = der_wrap(0xA3, &der_wrap(0x30, &exts_body));

    let mut tbs_body = Vec::with_capacity(384);
    tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
    tbs_body.extend_from_slice(&der_integer_u64(serial_num));
    tbs_body.extend_from_slice(&der_sig_alg_ecdsa_sha256());
    tbs_body.extend_from_slice(issuer_der);
    tbs_body.extend_from_slice(&der_validity_2025_2035());
    tbs_body.extend_from_slice(&der_cn_name(cn));
    tbs_body.extend_from_slice(&der_spki_p256(leaf_kp.public_key().as_ref()));
    tbs_body.extend_from_slice(&exts_explicit);

    let tbs_der = der_wrap(0x30, &tbs_body);
    let cert_der = sign_tbs(&ca_kp, &rng, &tbs_der)?;

    Ok(GeneratedLeaf {
        cert_pem: encode_pem("CERTIFICATE", &cert_der),
        key_pem: encode_pem("PRIVATE KEY", leaf_pkcs8.as_ref()),
        serial: CertSerial::from_u64(serial_num),
    })
}
