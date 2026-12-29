use zenon_core::{Result, ZenonError};

use super::{CertSerial, OID_COMMON_NAME, OID_SAN, ParsedPeerCert};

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

pub(crate) fn extract_tbs_subject_der(der: &[u8]) -> Result<&[u8]> {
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
    let mut parsed = ParsedPeerCert::with_serial(serial);

    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (_, tbs) = expect_tag(tbs, 0x30)?;
    let (mut subject, tbs) = expect_tag(tbs, 0x30)?;

    while !subject.is_empty() {
        let (mut rdn_set, rest_subj) = expect_tag(subject, 0x31)?;
        subject = rest_subj;
        while !rdn_set.is_empty() {
            let (atv, rest_set) = expect_tag(rdn_set, 0x30)?;
            rdn_set = rest_set;
            let (oid, rest_atv) = expect_tag(atv, 0x06)?;
            let attr = read_tlv_raw(rest_atv)?;
            if oid == OID_COMMON_NAME
                && parsed.common_name().is_none()
                && matches!(attr.tag, 0x0C | 0x13 | 0x14 | 0x16)
                && let Ok(s) = std::str::from_utf8(attr.val)
            {
                parsed.set_common_name(s);
            }
        }
    }

    let (_, mut tail) = expect_tag(tbs, 0x30)?;
    let mut uri_node_id: Option<u32> = None;
    let mut dns_node_id: Option<u32> = None;
    let mut has_spiffe_user = false;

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
                        if dns_node_id.is_none()
                            && let Ok(dns) = std::str::from_utf8(gn.val)
                            && let Some(rest) = dns
                                .strip_prefix("node-")
                                .and_then(|s| s.strip_suffix(".zenon.internal"))
                            && let Ok(id) = rest.parse::<u32>()
                        {
                            dns_node_id = Some(id);
                        }
                    }
                    0x86 => {
                        if let Ok(uri) = std::str::from_utf8(gn.val) {
                            if uri_node_id.is_none()
                                && let Some(rest) = uri.strip_prefix("spiffe://zenon/node/")
                                && let Ok(id) = rest.parse::<u32>()
                            {
                                uri_node_id = Some(id);
                            }
                            if !has_spiffe_user
                                && let Some(user) = uri.strip_prefix("spiffe://zenon/user/")
                                && !user.is_empty()
                                && !user.contains('/')
                            {
                                parsed.set_spiffe_user(user);
                                has_spiffe_user = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    parsed.node_id = uri_node_id.or(dns_node_id);
    Ok(parsed)
}
