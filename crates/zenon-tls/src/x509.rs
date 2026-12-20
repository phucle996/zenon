use zenon_core::{Result, ZenonError};

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CertSerial {
    pub len: u8,
    pub bytes: [u8; 20],
}

impl CertSerial {
    pub fn from_slice(src: &[u8]) -> Result<Self> {
        if src.is_empty() {
            return Err(ZenonError::InvalidArg("empty certificate serial".into()));
        }
        let mut trimmed = src;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        if trimmed.len() > 20 {
            return Err(ZenonError::InvalidArg(
                "certificate serial exceeds 20 bytes".into(),
            ));
        }
        let mut bytes = [0u8; 20];
        bytes[..trimmed.len()].copy_from_slice(trimmed);
        Ok(Self {
            len: trimmed.len() as u8,
            bytes,
        })
    }

    pub fn from_u64(val: u64) -> Self {
        let raw = val.to_be_bytes();
        let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
        let slice = &raw[start..];
        let mut bytes = [0u8; 20];
        bytes[..slice.len()].copy_from_slice(slice);
        Self {
            len: slice.len() as u8,
            bytes,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..(self.len as usize).min(20)]
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let slice = self.as_slice();
        let mut out = String::with_capacity(slice.len() * 2);
        for &b in slice {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPeerCert {
    pub serial: CertSerial,
    pub common_name: Option<String>,
    pub san_uris: Vec<String>,
    pub san_dns: Vec<String>,
}

impl ParsedPeerCert {
    pub fn extract_node_id(&self) -> Option<u32> {
        for uri in &self.san_uris {
            if let Some(rest) = uri.strip_prefix("spiffe://zenon/node/")
                && let Ok(id) = rest.parse::<u32>()
            {
                return Some(id);
            }
        }
        for dns in &self.san_dns {
            if let Some(rest) = dns
                .strip_prefix("node-")
                .and_then(|s| s.strip_suffix(".zenon.internal"))
                && let Ok(id) = rest.parse::<u32>()
            {
                return Some(id);
            }
        }
        None
    }

    pub fn extract_identity_username(&self) -> Option<&str> {
        for uri in &self.san_uris {
            if let Some(user) = uri.strip_prefix("spiffe://zenon/user/")
                && !user.is_empty()
                && !user.contains('/')
            {
                return Some(user);
            }
        }
        self.common_name.as_deref().filter(|s| !s.is_empty())
    }
}

struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    val: &'a [u8],
    rest: &'a [u8],
}

fn read_tlv_raw(input: &[u8]) -> Result<DerTlv<'_>> {
    if input.len() < 2 {
        return Err(ZenonError::Corruption("truncated ASN.1 DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (hdr_len, val_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(ZenonError::Corruption("invalid ASN.1 DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (2 + count, len)
    };
    let end = hdr_len
        .checked_add(val_len)
        .ok_or_else(|| ZenonError::Corruption("ASN.1 DER length overflow".into()))?;
    if end > input.len() {
        return Err(ZenonError::Corruption("truncated ASN.1 DER value".into()));
    }
    Ok(DerTlv {
        tag,
        raw: &input[..end],
        val: &input[hdr_len..end],
        rest: &input[end..],
    })
}

fn expect_tag(input: &[u8], expected: u8) -> Result<(&[u8], &[u8])> {
    let tlv = read_tlv_raw(input)?;
    if tlv.tag != expected {
        return Err(ZenonError::Corruption(format!(
            "unexpected ASN.1 tag 0x{:02x}, expected 0x{expected:02x}",
            tlv.tag
        )));
    }
    Ok((tlv.val, tlv.rest))
}

fn extract_tbs_subject_der(der: &[u8]) -> Result<&[u8]> {
    let (cert_body, trailing) = expect_tag(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(ZenonError::Corruption(
            "trailing bytes after X.509 certificate".into(),
        ));
    }
    let (mut tbs, _) = expect_tag(cert_body, 0x30)?;
    let first = read_tlv_raw(tbs)?;
    if first.tag == 0xA0 {
        tbs = first.rest;
    }
    let (_, tbs) = expect_tag(tbs, 0x02)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let subj = read_tlv_raw(tbs)?;
    if subj.tag != 0x30 {
        return Err(ZenonError::Corruption("invalid X.509 subject".into()));
    }
    Ok(subj.raw)
}

pub fn parse_peer_cert_der(der: &[u8]) -> Result<ParsedPeerCert> {
    let (cert_body, trailing) = expect_tag(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(ZenonError::Corruption(
            "trailing bytes after X.509 certificate".into(),
        ));
    }
    let (mut tbs, _) = expect_tag(cert_body, 0x30)?;

    let first = read_tlv_raw(tbs)?;
    if first.tag == 0xA0 {
        tbs = first.rest;
    }

    let (serial_bytes, tbs) = expect_tag(tbs, 0x02)?;
    let serial = CertSerial::from_slice(serial_bytes)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (mut subject, tbs) = expect_tag(tbs, 0x30)?;

    let mut common_name = None;
    while !subject.is_empty() {
        let (mut rdn_set, rest_subj) = expect_tag(subject, 0x31)?;
        subject = rest_subj;
        while !rdn_set.is_empty() {
            let (atv, rest_set) = expect_tag(rdn_set, 0x30)?;
            rdn_set = rest_set;
            let (oid, rest_atv) = expect_tag(atv, 0x06)?;
            let attr = read_tlv_raw(rest_atv)?;
            if oid == OID_COMMON_NAME
                && common_name.is_none()
                && matches!(attr.tag, 0x0C | 0x13 | 0x14 | 0x16)
                && let Ok(s) = std::str::from_utf8(attr.val)
            {
                common_name = Some(s.to_owned());
            }
        }
    }

    let (_, mut tail) = expect_tag(tbs, 0x30)?;
    let mut san_uris = Vec::new();
    let mut san_dns = Vec::new();

    while !tail.is_empty() {
        let field = read_tlv_raw(tail)?;
        tail = field.rest;
        if field.tag != 0xA3 {
            continue;
        }
        let (mut exts, _) = expect_tag(field.val, 0x30)?;
        while !exts.is_empty() {
            let (ext_body, rest_exts) = expect_tag(exts, 0x30)?;
            exts = rest_exts;
            let (ext_oid, mut ext_rest) = expect_tag(ext_body, 0x06)?;
            let maybe_crit = read_tlv_raw(ext_rest)?;
            if maybe_crit.tag == 0x01 {
                ext_rest = maybe_crit.rest;
            }
            let (ext_val, _) = expect_tag(ext_rest, 0x04)?;
            if ext_oid != OID_SAN {
                continue;
            }
            let (mut names, _) = expect_tag(ext_val, 0x30)?;
            while !names.is_empty() {
                let gn = read_tlv_raw(names)?;
                names = gn.rest;
                match gn.tag {
                    0x82 => {
                        if let Ok(dns) = std::str::from_utf8(gn.val) {
                            san_dns.push(dns.to_owned());
                        }
                    }
                    0x86 => {
                        if let Ok(uri) = std::str::from_utf8(gn.val) {
                            san_uris.push(uri.to_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(ParsedPeerCert {
        serial,
        common_name,
        san_uris,
        san_dns,
    })
}

pub mod pki_gen {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use zenon_core::{Result, ZenonError};

    use super::{CertSerial, OID_COMMON_NAME, OID_SAN, extract_tbs_subject_der};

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
                .map_err(|_| {
                    ZenonError::AuthFailed("failed to load generated CA keypair".into())
                })?;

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
}
