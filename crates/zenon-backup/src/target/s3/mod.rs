mod http;
mod sigv4;

use std::io::Write;
use std::sync::Mutex;

use zenon_core::{Result, ZenonError};

use crate::format::{hex_encode, sha256_bytes};

use super::BackupTarget;
use http::{HttpResponse, find_header, open_http_stream, parse_endpoint, read_http_response};
pub use sigv4::compute_sigv4_signature;
use sigv4::{
    build_canonical_query, current_sigv4_timestamps, extract_all_xml_tags, extract_xml_tag,
    uri_encode_path,
};

#[derive(Debug, Clone)]
pub struct S3Target {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub use_tls: bool,
    pub upload_threads: usize,
    pub min_multipart_bytes: usize,
    pub tls_ca_pem: Option<Vec<u8>>,
}

impl S3Target {
    fn object_key(&self, sub_path: &str) -> String {
        let p = self.prefix.trim_matches('/');
        let s = sub_path.trim_start_matches('/');
        if p.is_empty() {
            s.to_string()
        } else {
            format!("{p}/{s}")
        }
    }

    fn wal_prefix(&self) -> String {
        let p = self.prefix.trim_matches('/');
        if p.is_empty() {
            "wal_archive/".to_string()
        } else {
            format!("{p}/wal_archive/")
        }
    }

    fn send_signed_request(
        &self,
        method: &str,
        object_path: &str,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse> {
        let ep = parse_endpoint(&self.endpoint, self.use_tls)?;
        let (amz_date, date_stamp) = current_sigv4_timestamps();
        let payload_hash = hex_encode(&sha256_bytes(body));

        let canonical_uri = uri_encode_path(object_path);
        let canonical_query = build_canonical_query(query);
        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            ep.host_header, payload_hash, amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let req_hash = hex_encode(&sha256_bytes(canonical_request.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

        let sig = compute_sigv4_signature(
            &self.secret_key,
            &date_stamp,
            &self.region,
            "s3",
            string_to_sign.as_bytes(),
        );
        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
            self.access_key
        );

        let request_target = if canonical_query.is_empty() {
            canonical_uri
        } else {
            format!("{canonical_uri}?{canonical_query}")
        };

        let mut req_head = format!(
            "{method} {request_target} HTTP/1.1\r\n\
             Host: {}\r\n\
             x-amz-date: {amz_date}\r\n\
             x-amz-content-sha256: {payload_hash}\r\n\
             Authorization: {auth_header}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n",
            ep.host_header,
            body.len()
        );
        for (k, v) in extra_headers {
            req_head.push_str(k);
            req_head.push_str(": ");
            req_head.push_str(v);
            req_head.push_str("\r\n");
        }
        req_head.push_str("\r\n");

        let mut stream = open_http_stream(&ep, self.use_tls, self.tls_ca_pem.as_deref())?;
        stream.write_all(req_head.as_bytes())?;
        if !body.is_empty() {
            stream.write_all(body)?;
        }
        stream.flush()?;
        read_http_response(&mut stream, method == "HEAD")
    }

    fn create_multipart_upload(&self, key: &str) -> Result<String> {
        let path = format!("/{}/{key}", self.bucket);
        let resp = self.send_signed_request("POST", &path, &[("uploads", "")], &[], &[])?;
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 CreateMultipartUpload failed: HTTP {}",
                resp.status
            ))));
        }
        let xml = String::from_utf8_lossy(&resp.body);
        extract_xml_tag(&xml, "UploadId").ok_or_else(|| {
            ZenonError::Corruption("S3 CreateMultipartUpload response missing UploadId".into())
        })
    }

    fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: usize,
        body: &[u8],
    ) -> Result<String> {
        let path = format!("/{}/{key}", self.bucket);
        let part_str = part_number.to_string();
        let resp = self.send_signed_request(
            "PUT",
            &path,
            &[("partNumber", &part_str), ("uploadId", upload_id)],
            &[],
            body,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 UploadPart {part_number} failed: HTTP {}",
                resp.status
            ))));
        }
        let etag = find_header(&resp.headers, "etag")
            .unwrap_or("\"\"")
            .trim()
            .to_string();
        Ok(etag)
    }

    fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(usize, String)],
    ) -> Result<()> {
        let path = format!("/{}/{key}", self.bucket);
        let mut xml = String::with_capacity(64 + parts.len() * 80);
        xml.push_str("<CompleteMultipartUpload>");
        for (part_num, etag) in parts {
            xml.push_str("<Part><PartNumber>");
            xml.push_str(&part_num.to_string());
            xml.push_str("</PartNumber><ETag>");
            xml.push_str(etag);
            xml.push_str("</ETag></Part>");
        }
        xml.push_str("</CompleteMultipartUpload>");
        let resp = self.send_signed_request(
            "POST",
            &path,
            &[("uploadId", upload_id)],
            &[("Content-Type", "application/xml")],
            xml.as_bytes(),
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 CompleteMultipartUpload failed: HTTP {}",
                resp.status
            ))));
        }
        Ok(())
    }

    fn abort_multipart_upload(&self, key: &str, upload_id: &str) {
        let path = format!("/{}/{key}", self.bucket);
        let _ = self.send_signed_request("DELETE", &path, &[("uploadId", upload_id)], &[], &[]);
    }

    fn put_multipart_object(&self, key: &str, data: &[u8]) -> Result<String> {
        let part_size = self.min_multipart_bytes.max(5 * 1024 * 1024);
        let slices: Vec<&[u8]> = data.chunks(part_size).collect();
        let upload_id = self.create_multipart_upload(key)?;
        let threads = self.upload_threads.max(1).min(slices.len());
        let results: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::with_capacity(slices.len()));
        let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);

        std::thread::scope(|scope| {
            for lane in 0..threads {
                let results_ref = &results;
                let err_ref = &first_err;
                let slices_ref = &slices;
                let uid_ref = &upload_id;
                scope.spawn(move || {
                    for (idx, payload) in slices_ref.iter().enumerate() {
                        if idx % threads != lane {
                            continue;
                        }
                        if err_ref
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_some()
                        {
                            return;
                        }
                        match self.upload_part(key, uid_ref, idx + 1, payload) {
                            Ok(etag) => {
                                results_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push((idx + 1, etag));
                            }
                            Err(e) => {
                                let mut guard = err_ref.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.is_none() {
                                    *guard = Some(e);
                                }
                                return;
                            }
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
            self.abort_multipart_upload(key, &upload_id);
            return Err(err);
        }
        let mut etags = results.into_inner().unwrap_or_else(|e| e.into_inner());
        etags.sort_by_key(|(part_num, _)| *part_num);
        if let Err(err) = self.complete_multipart_upload(key, &upload_id, &etags) {
            self.abort_multipart_upload(key, &upload_id);
            return Err(err);
        }
        Ok(format!("s3://{}/{key}", self.bucket))
    }
}

impl BackupTarget for S3Target {
    fn put_object(&self, rel_path: &str, data: &[u8]) -> Result<String> {
        let key = self.object_key(rel_path);
        if self.min_multipart_bytes > 0 && data.len() > self.min_multipart_bytes.saturating_mul(2) {
            return self.put_multipart_object(&key, data);
        }
        let path = format!("/{}/{key}", self.bucket);
        let resp = self.send_signed_request("PUT", &path, &[], &[], data)?;
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 PUT object failed: HTTP {}",
                resp.status
            ))));
        }
        Ok(format!("s3://{}/{key}", self.bucket))
    }

    fn get_object(&self, rel_path: &str) -> Result<Vec<u8>> {
        let key = self.object_key(rel_path);
        let path = format!("/{}/{key}", self.bucket);
        let resp = self.send_signed_request("GET", &path, &[], &[], &[])?;
        if resp.status == 404 {
            return Err(ZenonError::NotFound(format!("S3 object not found: {key}")));
        }
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 GET failed: HTTP {}",
                resp.status
            ))));
        }
        Ok(resp.body)
    }

    fn object_len(&self, rel_path: &str) -> Result<u64> {
        let key = self.object_key(rel_path);
        let path = format!("/{}/{key}", self.bucket);
        let resp = self.send_signed_request("HEAD", &path, &[], &[], &[])?;
        if resp.status == 404 {
            return Err(ZenonError::NotFound(format!("S3 object not found: {key}")));
        }
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 HEAD failed: HTTP {}",
                resp.status
            ))));
        }
        let len_str = find_header(&resp.headers, "content-length").ok_or_else(|| {
            ZenonError::Corruption("S3 HEAD response missing Content-Length".into())
        })?;
        len_str
            .trim()
            .parse::<u64>()
            .map_err(|_| ZenonError::Corruption("invalid Content-Length from S3 HEAD".into()))
    }

    fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()> {
        let key = format!("{}{name}", self.wal_prefix());
        let path = format!("/{}/{key}", self.bucket);
        let resp = self.send_signed_request("PUT", &path, &[], &[], data)?;
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 PUT wal archive failed: HTTP {}",
                resp.status
            ))));
        }
        Ok(())
    }

    fn list_wal_archives(&self) -> Result<Vec<String>> {
        let prefix = self.wal_prefix();
        let path = format!("/{}", self.bucket);
        let mut names = Vec::new();
        let mut token: Option<String> = None;

        loop {
            let resp = match token.as_deref() {
                Some(tok) => self.send_signed_request(
                    "GET",
                    &path,
                    &[
                        ("continuation-token", tok),
                        ("list-type", "2"),
                        ("prefix", &prefix),
                    ],
                    &[],
                    &[],
                )?,
                None => self.send_signed_request(
                    "GET",
                    &path,
                    &[("list-type", "2"), ("prefix", &prefix)],
                    &[],
                    &[],
                )?,
            };
            if !(200..300).contains(&resp.status) {
                return Err(ZenonError::Io(std::io::Error::other(format!(
                    "S3 ListObjectsV2 failed: HTTP {}",
                    resp.status
                ))));
            }
            let xml = String::from_utf8_lossy(&resp.body);
            for key in extract_all_xml_tags(&xml, "Key") {
                if let Some(fname) = key.strip_prefix(&prefix)
                    && fname.ends_with(".zwal")
                    && !fname.contains('/')
                {
                    names.push(fname.to_string());
                }
            }
            let truncated = extract_xml_tag(&xml, "IsTruncated")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if !truncated {
                break;
            }
            token = extract_xml_tag(&xml, "NextContinuationToken");
            if token.is_none() {
                break;
            }
        }

        names.sort();
        Ok(names)
    }

    fn get_wal_archive(&self, name: &str) -> Result<Vec<u8>> {
        let key = format!("{}{name}", self.wal_prefix());
        let path = format!("/{}/{key}", self.bucket);
        let resp = self.send_signed_request("GET", &path, &[], &[], &[])?;
        if resp.status == 404 {
            return Err(ZenonError::NotFound(format!(
                "S3 wal object not found: {key}"
            )));
        }
        if !(200..300).contains(&resp.status) {
            return Err(ZenonError::Io(std::io::Error::other(format!(
                "S3 GET wal archive failed: HTTP {}",
                resp.status
            ))));
        }
        Ok(resp.body)
    }
}
