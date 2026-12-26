use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::{ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;
use zenon_core::{Result, ZenonError};
use zenon_identity::ScramClient;
use zenon_pool::PoolableResource;
use zenon_stream::WireNotifySend;
use zenon_tls::{
    ALPN_ZENON_NATIVE, KtlsUpgrade, TlsStream, build_client_config, try_upgrade_client_to_ktls,
};
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    BoxAckReq, BoxEventPayload, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq, ErrorRespPayload,
    FetchMetadataReq, HelloAck, HelloReq, MetadataRespPayload, NativeFlags, NativeFrameHeader,
    NativeOp, OkAckPayload, PrepareAck, PrepareReq, TopologyHintPayload, WireColDesc, WireValue,
    ZNW1_HEADER_SIZE, ZNW1_IDEMPOTENT_SEQ_BIT, ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES, decode_znw1_frame,
    decode_znw1_header_asm, encode_params, encode_znw1_frame,
};

use crate::config::ClientConfig;
use crate::result::{QueryResult, RawChunk, decode_raw_chunk};

const CLIENT_VERSION: u16 = 1;
const CLIENT_CAPABILITIES: u32 = 0x0000_0007;

#[inline]
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub enum NativeStream {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl fmt::Debug for NativeStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(s) => f.debug_tuple("Plain").field(&s.peer_addr().ok()).finish(),
            Self::Tls(s) => f
                .debug_struct("Tls")
                .field("ktls", &s.is_ktls())
                .field("peer", &s.peer_addr().ok())
                .finish(),
        }
    }
}

impl NativeStream {
    #[inline]
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    #[inline]
    pub fn is_ktls(&self) -> bool {
        matches!(self, Self::Tls(s) if s.is_ktls())
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(s) => s.set_read_timeout(dur),
        }
    }

    pub fn shutdown(&mut self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Tls(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Read for NativeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for NativeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn connect_stream(cfg: &ClientConfig) -> Result<NativeStream> {
    let mut tcp = TcpStream::connect(&cfg.addr)?;
    let _ = tcp.set_nodelay(true);

    let Some(ref ca_path) = cfg.tls_ca_pem else {
        return Ok(NativeStream::Plain(tcp));
    };

    let ca_pem = std::fs::read(ca_path)?;
    let client_ident_owned = match (&cfg.tls_cert_pem, &cfg.tls_key_pem) {
        (Some(cert_path), Some(key_path)) => {
            Some((std::fs::read(cert_path)?, std::fs::read(key_path)?))
        }
        (None, None) => None,
        _ => {
            return Err(ZenonError::InvalidArg(
                "tls_cert_pem and tls_key_pem must both be set".into(),
            ));
        }
    };
    let client_ident = client_ident_owned
        .as_ref()
        .map(|(cert, key)| (cert.as_slice(), key.as_slice()));

    let client_cfg = build_client_config(&ca_pem, client_ident, vec![ALPN_ZENON_NATIVE.to_vec()])?;
    let sni = ServerName::try_from(cfg.resolved_server_name())
        .map_err(|e| ZenonError::InvalidArg(format!("invalid TLS server name: {e}")))?;
    let mut tls_conn = ClientConnection::new(Arc::clone(&client_cfg), sni)
        .map_err(|e| ZenonError::AuthFailed(format!("TLS client init failed: {e}")))?;

    while tls_conn.is_handshaking() {
        tls_conn
            .complete_io(&mut tcp)
            .map_err(|e| ZenonError::AuthFailed(format!("TLS handshake failed: {e}")))?;
    }
    while tls_conn.wants_write() {
        tls_conn
            .write_tls(&mut tcp)
            .map_err(|e| ZenonError::AuthFailed(format!("TLS flush failed: {e}")))?;
    }

    let tls_stream = match try_upgrade_client_to_ktls(tcp, tls_conn)? {
        KtlsUpgrade::Offloaded(sock) => TlsStream::Ktls(sock),
        KtlsUpgrade::Fallback(sock, conn) => {
            TlsStream::UserspaceClient(Box::new(StreamOwned::new(conn, sock)))
        }
    };
    Ok(NativeStream::Tls(tls_stream))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedStmtInfo {
    pub stmt_id: u32,
    pub param_count: u16,
    pub columns: Vec<WireColDesc>,
}

pub struct ZenonConn {
    stream: NativeStream,
    pub remote_addr: String,
    pub producer_id: String,
    pub session_id: u64,
    pub ns_id: u32,
    pub max_streams: u16,
    pub next_stream_id: u32,
    pub topology_epoch: u64,
    pub identity_epoch: u64,
    pub leader_hint: Option<String>,
    pub active_tx_id: u64,
    use_crc: bool,
    healthy: bool,
    closed: bool,
    created_ms: u64,
    last_used_ms: u64,
    tx_buf: Box<[u8; ZNW1_MAX_FRAME_BYTES]>,
    rx_buf: Box<[u8; ZNW1_MAX_FRAME_BYTES]>,
    pub(crate) payload_scratch: Vec<u8>,
    pub stmt_cache: HashMap<String, PreparedStmtInfo>,
    pending_box_events: VecDeque<(u32, BoxEventPayload)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxWatchHandle {
    pub stream_id: u32,
    pub box_id: u32,
}

impl fmt::Debug for ZenonConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZenonConn")
            .field("stream", &self.stream)
            .field("session_id", &self.session_id)
            .field("ns_id", &self.ns_id)
            .field("topology_epoch", &self.topology_epoch)
            .field("identity_epoch", &self.identity_epoch)
            .field("leader_hint", &self.leader_hint)
            .field("active_tx_id", &self.active_tx_id)
            .field("healthy", &self.healthy)
            .field("closed", &self.closed)
            .finish()
    }
}

#[inline]
fn strip_err_prefix(msg: String, prefix: &str) -> String {
    match msg.strip_prefix(prefix) {
        Some(rest) => rest.to_owned(),
        None => msg,
    }
}

pub(crate) fn map_server_error(payload: &[u8]) -> ZenonError {
    let err = match ErrorRespPayload::decode(payload) {
        Ok(e) => e,
        Err(dec_err) => return dec_err,
    };
    let sqlstate = std::str::from_utf8(&err.sqlstate).unwrap_or("XX000");
    match (sqlstate, err.code) {
        ("28P01" | "28000", _) | (_, 401) => {
            ZenonError::AuthFailed(strip_err_prefix(err.message, "auth failed: "))
        }
        ("42501", _) | (_, 403) => ZenonError::AuthFailed(format!(
            "42501 permission denied: {}",
            strip_err_prefix(err.message, "auth failed: ")
        )),
        ("42P01", _) | (_, 404) => {
            ZenonError::NotFound(strip_err_prefix(err.message, "not found: "))
        }
        ("23505", _) => ZenonError::DuplicateKey(strip_err_prefix(err.message, "duplicate key: ")),
        ("40P01", _) => {
            ZenonError::DeadlockDetected(strip_err_prefix(err.message, "deadlock detected: "))
        }
        ("55P03", _) => {
            ZenonError::LockNotAvailable(strip_err_prefix(err.message, "lock not available: "))
        }
        ("57014", _) => ZenonError::Timeout(strip_err_prefix(err.message, "timeout: ")),
        ("40001", _) | (_, 409) => {
            ZenonError::TxConflict(strip_err_prefix(err.message, "tx conflict: "))
        }
        ("25P02", _) => ZenonError::TxAborted(strip_err_prefix(err.message, "tx aborted: ")),
        ("22000" | "22023", _) => {
            ZenonError::InvalidArg(strip_err_prefix(err.message, "invalid arg: "))
        }
        ("42601", _) | (_, 400) => {
            ZenonError::InvalidSql(strip_err_prefix(err.message, "invalid sql: "))
        }
        ("53300", _) | (_, 429) => {
            ZenonError::QuotaExceeded(strip_err_prefix(err.message, "quota exceeded: "))
        }
        _ => ZenonError::WireProtocol(format!(
            "server error [{sqlstate}/{}]: {}",
            err.code, err.message
        )),
    }
}

fn extract_scram_text(payload: &[u8]) -> Result<&str> {
    if payload.len() >= 9 && payload[0] == b'R' {
        let code = u32::from_be_bytes([payload[5], payload[6], payload[7], payload[8]]);
        if code == 11 || code == 12 {
            let msg_len =
                i32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
            let end = (1 + msg_len).min(payload.len());
            if end >= 9 {
                return std::str::from_utf8(&payload[9..end])
                    .map_err(|_| ZenonError::AuthFailed("invalid UTF-8 SCRAM payload".into()));
            }
        }
    }
    std::str::from_utf8(payload)
        .map_err(|_| ZenonError::AuthFailed("invalid UTF-8 SCRAM payload".into()))
}

impl ZenonConn {
    pub fn connect(cfg: &ClientConfig) -> Result<Self> {
        cfg.validate()?;
        let seeds = cfg.seed_addrs();
        let mut last_err: Option<ZenonError> = None;
        for seed in seeds {
            let mut one_cfg = cfg.clone();
            one_cfg.addr = seed.clone();
            match Self::connect_single(&one_cfg) {
                Ok(conn) => return Ok(conn),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| ZenonError::InvalidArg("no seed endpoints".into())))
    }

    fn connect_single(cfg: &ClientConfig) -> Result<Self> {
        let stream = connect_stream(cfg)?;
        let use_crc = !stream.is_tls() || cfg.use_crc_over_tls;
        let now = now_ms();

        let mut conn = Self {
            stream,
            remote_addr: cfg.addr.clone(),
            producer_id: cfg.producer_id.trim().to_owned(),
            session_id: 0,
            ns_id: 0,
            max_streams: 1,
            next_stream_id: 1,
            topology_epoch: 0,
            identity_epoch: 0,
            leader_hint: None,
            active_tx_id: 0,
            use_crc,
            healthy: true,
            closed: false,
            created_ms: now,
            last_used_ms: now,
            tx_buf: Box::new([0u8; ZNW1_MAX_FRAME_BYTES]),
            rx_buf: Box::new([0u8; ZNW1_MAX_FRAME_BYTES]),
            payload_scratch: Vec::with_capacity(4096),
            stmt_cache: HashMap::new(),
            pending_box_events: VecDeque::new(),
        };

        conn.handshake(cfg)?;
        Ok(conn)
    }

    #[inline]
    fn base_flags(&self, extra: u8) -> u8 {
        if self.use_crc {
            extra | NativeFlags::CRC32C
        } else {
            extra
        }
    }

    #[inline]
    pub(crate) fn alloc_stream_id(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id = if id == u32::MAX { 1 } else { id + 1 };
        id
    }

    pub(crate) fn send_frame(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        op: NativeOp,
        flags: u8,
        tx_id: u64,
        payload: &[u8],
    ) -> Result<()> {
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: op as u8,
            flags: self.base_flags(flags),
            bucket_id: 0,
            tx_id,
            payload_len: payload.len() as u32,
            crc32c: 0,
        };
        let n = encode_znw1_frame(&hdr, payload, self.tx_buf.as_mut_slice())?;
        if let Err(e) = self.stream.write_all(&self.tx_buf[..n]) {
            self.healthy = false;
            return Err(ZenonError::Io(e));
        }
        if let Err(e) = self.stream.flush() {
            self.healthy = false;
            return Err(ZenonError::Io(e));
        }
        Ok(())
    }

    pub(crate) fn send_scratch(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        op: NativeOp,
        flags: u8,
        tx_id: u64,
    ) -> Result<()> {
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: op as u8,
            flags: self.base_flags(flags),
            bucket_id: 0,
            tx_id,
            payload_len: self.payload_scratch.len() as u32,
            crc32c: 0,
        };
        let n = encode_znw1_frame(&hdr, &self.payload_scratch, self.tx_buf.as_mut_slice())?;
        if let Err(e) = self.stream.write_all(&self.tx_buf[..n]) {
            self.healthy = false;
            return Err(ZenonError::Io(e));
        }
        if let Err(e) = self.stream.flush() {
            self.healthy = false;
            return Err(ZenonError::Io(e));
        }
        Ok(())
    }

    fn recv_raw_frame(&mut self) -> Result<(NativeFrameHeader, usize)> {
        if let Err(e) = self.stream.read_exact(&mut self.rx_buf[..ZNW1_HEADER_SIZE]) {
            self.healthy = false;
            return Err(ZenonError::Io(e));
        }
        let hdr_bytes: &[u8; ZNW1_HEADER_SIZE] = (&self.rx_buf[..ZNW1_HEADER_SIZE])
            .try_into()
            .expect("header slice matches ZNW1_HEADER_SIZE");
        let hdr = match decode_znw1_header_asm(hdr_bytes) {
            Some(h) => h,
            None => {
                self.healthy = false;
                return Err(ZenonError::Corruption(
                    "invalid ZNW1 response header".into(),
                ));
            }
        };
        let frame_len = ZNW1_HEADER_SIZE + (hdr.payload_len as usize);
        if hdr.payload_len > 0
            && let Err(e) = self
                .stream
                .read_exact(&mut self.rx_buf[ZNW1_HEADER_SIZE..frame_len])
        {
            self.healthy = false;
            return Err(ZenonError::Io(e));
        }
        let (validated_hdr, _) = match decode_znw1_frame(&self.rx_buf[..frame_len]) {
            Ok(v) => v,
            Err(e) => {
                self.healthy = false;
                return Err(e);
            }
        };
        Ok((validated_hdr, frame_len))
    }

    pub(crate) fn rx_payload(&self, frame_len: usize) -> &[u8] {
        &self.rx_buf[ZNW1_HEADER_SIZE..frame_len]
    }

    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.stream.set_read_timeout(timeout)?;
        Ok(())
    }

    pub(crate) fn try_recv_frame(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<Option<(NativeFrameHeader, usize)>> {
        self.stream.set_read_timeout(timeout)?;
        loop {
            let mut got = 0usize;
            while got < ZNW1_HEADER_SIZE {
                match self.stream.read(&mut self.rx_buf[got..ZNW1_HEADER_SIZE]) {
                    Ok(0) => {
                        self.healthy = false;
                        return Ok(None);
                    }
                    Ok(n) => {
                        got += n;
                        if got < ZNW1_HEADER_SIZE && timeout.is_some() {
                            let _ = self.stream.set_read_timeout(Some(Duration::from_secs(5)));
                        }
                    }
                    Err(e)
                        if got == 0
                            && matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                    {
                        return Ok(None);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        self.healthy = false;
                        return Err(ZenonError::Io(e));
                    }
                }
            }
            let hdr_bytes: &[u8; ZNW1_HEADER_SIZE] = (&self.rx_buf[..ZNW1_HEADER_SIZE])
                .try_into()
                .expect("header slice matches ZNW1_HEADER_SIZE");
            let hdr = match decode_znw1_header_asm(hdr_bytes) {
                Some(h) => h,
                None => {
                    self.healthy = false;
                    return Err(ZenonError::Corruption(
                        "invalid ZNW1 response header".into(),
                    ));
                }
            };
            let frame_len = ZNW1_HEADER_SIZE + (hdr.payload_len as usize);
            if hdr.payload_len > 0 {
                if timeout.is_some() {
                    let _ = self.stream.set_read_timeout(Some(Duration::from_secs(5)));
                }
                if let Err(e) = self
                    .stream
                    .read_exact(&mut self.rx_buf[ZNW1_HEADER_SIZE..frame_len])
                {
                    self.healthy = false;
                    return Err(ZenonError::Io(e));
                }
            }
            let (validated_hdr, _) = match decode_znw1_frame(&self.rx_buf[..frame_len]) {
                Ok(v) => v,
                Err(e) => {
                    self.healthy = false;
                    return Err(e);
                }
            };
            if validated_hdr.op == NativeOp::TopologyHint as u8 && validated_hdr.stream_id == 0 {
                let hint = TopologyHintPayload::decode(&self.rx_buf[ZNW1_HEADER_SIZE..frame_len])?;
                if hint.topology_epoch >= self.topology_epoch {
                    self.topology_epoch = hint.topology_epoch;
                }
                if hint.identity_epoch >= self.identity_epoch {
                    self.identity_epoch = hint.identity_epoch;
                }
                if !hint.leader_native_addr.is_empty() {
                    self.leader_hint = Some(hint.leader_native_addr);
                }
                self.stream.set_read_timeout(timeout)?;
                continue;
            }
            return Ok(Some((validated_hdr, frame_len)));
        }
    }

    pub(crate) fn recv_frame(&mut self) -> Result<(NativeFrameHeader, usize)> {
        loop {
            let (hdr, frame_len) = self.recv_raw_frame()?;
            if hdr.op == NativeOp::TopologyHint as u8 && hdr.stream_id == 0 {
                let hint = TopologyHintPayload::decode(&self.rx_buf[ZNW1_HEADER_SIZE..frame_len])?;
                if hint.topology_epoch >= self.topology_epoch {
                    self.topology_epoch = hint.topology_epoch;
                }
                if hint.identity_epoch >= self.identity_epoch {
                    self.identity_epoch = hint.identity_epoch;
                }
                if !hint.leader_native_addr.is_empty() {
                    self.leader_hint = Some(hint.leader_native_addr);
                }
                continue;
            }
            if hdr.op == NativeOp::BoxEvent as u8 {
                let ev = BoxEventPayload::decode(&self.rx_buf[ZNW1_HEADER_SIZE..frame_len])?;
                self.pending_box_events.push_back((hdr.stream_id, ev));
                continue;
            }
            return Ok((hdr, frame_len));
        }
    }

    fn handshake(&mut self, cfg: &ClientConfig) -> Result<()> {
        let hello = HelloReq {
            client_version: CLIENT_VERSION,
            capabilities: CLIENT_CAPABILITIES,
            user: cfg.user.clone(),
            ns_name: cfg.ns_name.clone(),
            producer_id: self.producer_id.clone(),
        };
        self.payload_scratch.clear();
        hello.encode(&mut self.payload_scratch)?;
        self.send_scratch(0, 0, NativeOp::Hello, NativeFlags::EOS, 0)?;

        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::Hello as u8 && hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected HelloAck, got op {}",
                hdr.op
            )));
        }
        let ack = HelloAck::decode(payload)?;
        self.session_id = ack.session_id;
        self.ns_id = ack.ns_id;
        self.max_streams = ack.max_streams.max(1);
        self.topology_epoch = ack.topology_epoch;
        self.identity_epoch = ack.identity_epoch;

        match ack.auth_required {
            AUTH_REQUIRED_NONE | AUTH_REQUIRED_CERT_IDENTITY => Ok(()),
            AUTH_REQUIRED_PASSWORD => self.auth_password(cfg),
            AUTH_REQUIRED_SCRAM => self.auth_scram(cfg),
            other => Err(ZenonError::WireProtocol(format!(
                "unsupported auth_required value: {other}"
            ))),
        }
    }

    fn auth_password(&mut self, cfg: &ClientConfig) -> Result<()> {
        let password = cfg.password.as_deref().ok_or_else(|| {
            ZenonError::AuthFailed("server requires password authentication".into())
        })?;
        self.send_frame(
            0,
            self.ns_id,
            NativeOp::AuthPassword,
            NativeFlags::EOS,
            0,
            password.as_bytes(),
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::AuthFailed(format!(
                "expected OkAck after AuthPassword, got op {}",
                hdr.op
            )));
        }
        Ok(())
    }

    fn auth_scram(&mut self, cfg: &ClientConfig) -> Result<()> {
        let password = cfg.password.as_deref().ok_or_else(|| {
            ZenonError::AuthFailed("server requires SCRAM-SHA-256 authentication".into())
        })?;
        let (mut scram, initial_payload) = ScramClient::start(password)?;
        self.send_frame(
            0,
            self.ns_id,
            NativeOp::AuthScramStart,
            NativeFlags::EOS,
            0,
            &initial_payload,
        )?;

        let (hdr1, frame_len1) = self.recv_frame()?;
        let payload1 = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len1];
        if hdr1.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload1));
        }
        if hdr1.op != NativeOp::AuthScramContinue as u8 && hdr1.op != NativeOp::AuthScramStart as u8
        {
            return Err(ZenonError::AuthFailed(format!(
                "expected AuthScramContinue, got op {}",
                hdr1.op
            )));
        }
        let server_first = extract_scram_text(payload1)?.to_owned();
        let client_final = scram.handle_server_first(&server_first)?;

        self.send_frame(
            0,
            self.ns_id,
            NativeOp::AuthScramContinue,
            NativeFlags::EOS,
            0,
            &client_final,
        )?;

        let (hdr2, frame_len2) = self.recv_frame()?;
        let payload2 = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len2];
        if hdr2.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload2));
        }
        if hdr2.op == NativeOp::AuthScramContinue as u8 {
            let server_final = extract_scram_text(payload2)?;
            scram.verify_server_final(server_final)?;
            if (hdr2.flags & NativeFlags::EOS) == 0 {
                let (hdr3, frame_len3) = self.recv_frame()?;
                let payload3 = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len3];
                if hdr3.op == NativeOp::ErrorResp as u8 {
                    return Err(map_server_error(payload3));
                }
                if hdr3.op != NativeOp::OkAck as u8 {
                    return Err(ZenonError::AuthFailed(format!(
                        "expected OkAck after SCRAM final, got op {}",
                        hdr3.op
                    )));
                }
            }
            return Ok(());
        }
        if hdr2.op == NativeOp::OkAck as u8 {
            if let Ok(ack) = OkAckPayload::decode(payload2) {
                if ack.tag.starts_with("v=") {
                    scram.verify_server_final(&ack.tag)?;
                }
            } else if let Ok(text) = extract_scram_text(payload2)
                && text.starts_with("v=")
            {
                scram.verify_server_final(text)?;
            }
            return Ok(());
        }
        Err(ZenonError::AuthFailed(format!(
            "unexpected op {} during SCRAM final",
            hdr2.op
        )))
    }

    fn read_query_result(&mut self) -> Result<QueryResult> {
        let mut res = QueryResult::default();
        loop {
            let (hdr, frame_len) = self.recv_frame()?;
            let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_server_error(payload));
            }
            if hdr.op == NativeOp::OkAck as u8 {
                if !payload.is_empty() {
                    let ack = OkAckPayload::decode(payload)?;
                    res.rows_affected = ack.rows_affected;
                    res.tag = ack.tag;
                }
                break;
            }
            if hdr.op == NativeOp::ChunkData as u8 {
                let is_columnar = (hdr.flags & NativeFlags::COLUMNAR) != 0;
                let raw = RawChunk {
                    bytes: payload.to_vec(),
                    is_columnar,
                };
                let hint = if res.columns.is_empty() {
                    None
                } else {
                    Some(res.columns.as_slice())
                };
                let (cols, mut chunk_rows) = decode_raw_chunk(&raw, hint)?;
                if res.columns.is_empty() && !cols.is_empty() {
                    res.columns = cols;
                }
                res.rows.append(&mut chunk_rows);
                res.raw_chunks.push(raw);
                if (hdr.flags & NativeFlags::EOS) != 0 {
                    break;
                }
                continue;
            }
            return Err(ZenonError::WireProtocol(format!(
                "unexpected op {} in query response",
                hdr.op
            )));
        }
        self.last_used_ms = now_ms();
        Ok(res)
    }

    pub fn ping(&mut self) -> Result<()> {
        self.send_frame(0, self.ns_id, NativeOp::Ping, NativeFlags::EOS, 0, &[])?;
        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::Ping as u8 && hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected Ping/OkAck, got op {}",
                hdr.op
            )));
        }
        self.last_used_ms = now_ms();
        Ok(())
    }

    pub fn query(&mut self, sql: &str) -> Result<QueryResult> {
        let stream_id = self.alloc_stream_id();
        self.send_frame(
            stream_id,
            self.ns_id,
            NativeOp::Query,
            NativeFlags::EOS,
            0,
            sql.as_bytes(),
        )?;
        self.read_query_result()
    }

    pub fn query_idempotent(&mut self, sql: &str, req_seq: u64) -> Result<QueryResult> {
        let tx_field = if req_seq == 0 {
            0
        } else {
            ZNW1_IDEMPOTENT_SEQ_BIT | (req_seq & !ZNW1_IDEMPOTENT_SEQ_BIT)
        };
        let stream_id = self.alloc_stream_id();
        self.send_frame(
            stream_id,
            self.ns_id,
            NativeOp::Query,
            NativeFlags::EOS,
            tx_field,
            sql.as_bytes(),
        )?;
        self.read_query_result()
    }

    pub fn fetch_metadata(&mut self, known_epoch: u64) -> Result<MetadataRespPayload> {
        let req = FetchMetadataReq {
            ns_id: self.ns_id,
            known_epoch,
            producer_id: self.producer_id.clone(),
        };
        self.payload_scratch.clear();
        req.encode(&mut self.payload_scratch)?;
        let stream_id = self.alloc_stream_id();
        self.send_scratch(
            stream_id,
            self.ns_id,
            NativeOp::FetchMetadata,
            NativeFlags::EOS,
            0,
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::MetadataResp as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected MetadataResp, got op {}",
                hdr.op
            )));
        }
        let resp = MetadataRespPayload::decode(payload)?;
        if resp.topology_epoch > self.topology_epoch {
            self.topology_epoch = resp.topology_epoch;
        }
        self.last_used_ms = now_ms();
        Ok(resp)
    }

    pub fn prepare(&mut self, sql: &str) -> Result<PreparedStmtInfo> {
        if let Some(cached) = self.stmt_cache.get(sql) {
            return Ok(cached.clone());
        }
        let req = PrepareReq {
            sql: sql.to_owned(),
        };
        self.payload_scratch.clear();
        req.encode(&mut self.payload_scratch)?;
        let stream_id = self.alloc_stream_id();
        self.send_scratch(
            stream_id,
            self.ns_id,
            NativeOp::Prepare,
            NativeFlags::EOS,
            0,
        )?;

        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::Prepare as u8 && hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected PrepareAck, got op {}",
                hdr.op
            )));
        }
        let ack = PrepareAck::decode(payload)?;
        let info = PreparedStmtInfo {
            stmt_id: ack.stmt_id,
            param_count: ack.param_count,
            columns: ack.columns,
        };
        self.stmt_cache.insert(sql.to_owned(), info.clone());
        self.last_used_ms = now_ms();
        Ok(info)
    }

    pub fn exec_prepared(&mut self, stmt_id: u32, params: &[WireValue]) -> Result<QueryResult> {
        self.exec_prepared_tx(0, stmt_id, params)
    }

    pub fn begin_tx(&mut self) -> Result<u64> {
        let stream_id = self.alloc_stream_id();
        self.send_frame(
            stream_id,
            self.ns_id,
            NativeOp::BeginTx,
            NativeFlags::EOS,
            0,
            &[],
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::OkAck as u8 && hdr.op != NativeOp::BeginTx as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for BeginTx, got op {}",
                hdr.op
            )));
        }
        let tx_id = if payload.len() >= 18 {
            let ack = OkAckPayload::decode(payload)?;
            if ack.tx_id != 0 { ack.tx_id } else { hdr.tx_id }
        } else if payload.len() == 8 {
            u64::from_le_bytes(payload.try_into().unwrap())
        } else {
            hdr.tx_id
        };
        if tx_id == 0 {
            return Err(ZenonError::WireProtocol(
                "server returned tx_id == 0 for BeginTx".into(),
            ));
        }
        self.active_tx_id = tx_id;
        self.last_used_ms = now_ms();
        Ok(tx_id)
    }

    pub fn query_tx(&mut self, tx_id: u64, sql: &str) -> Result<QueryResult> {
        let stream_id = self.alloc_stream_id();
        self.send_frame(
            stream_id,
            self.ns_id,
            NativeOp::Query,
            NativeFlags::EOS,
            tx_id,
            sql.as_bytes(),
        )?;
        self.read_query_result()
    }

    pub fn exec_prepared_tx(
        &mut self,
        tx_id: u64,
        stmt_id: u32,
        params: &[WireValue],
    ) -> Result<QueryResult> {
        self.payload_scratch.clear();
        self.payload_scratch
            .extend_from_slice(&stmt_id.to_le_bytes());
        encode_params(params, &mut self.payload_scratch)?;
        let stream_id = self.alloc_stream_id();
        self.send_scratch(
            stream_id,
            self.ns_id,
            NativeOp::ExecPrepared,
            NativeFlags::EOS,
            tx_id,
        )?;
        self.read_query_result()
    }

    pub fn commit_tx(&mut self, tx_id: u64) -> Result<()> {
        let stream_id = self.alloc_stream_id();
        self.send_frame(
            stream_id,
            self.ns_id,
            NativeOp::CommitTx,
            NativeFlags::EOS,
            tx_id,
            &[],
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if self.active_tx_id == tx_id {
            self.active_tx_id = 0;
        }
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::OkAck as u8 && hdr.op != NativeOp::CommitTx as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for CommitTx, got op {}",
                hdr.op
            )));
        }
        self.last_used_ms = now_ms();
        Ok(())
    }

    pub fn rollback_tx(&mut self, tx_id: u64) -> Result<()> {
        let stream_id = self.alloc_stream_id();
        self.send_frame(
            stream_id,
            self.ns_id,
            NativeOp::RollbackTx,
            NativeFlags::EOS,
            tx_id,
            &[],
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let payload = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if self.active_tx_id == tx_id {
            self.active_tx_id = 0;
        }
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(payload));
        }
        if hdr.op != NativeOp::OkAck as u8 && hdr.op != NativeOp::RollbackTx as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for RollbackTx, got op {}",
                hdr.op
            )));
        }
        self.last_used_ms = now_ms();
        Ok(())
    }

    pub fn notify(&mut self, channel: &str, payload: &[u8]) -> Result<u64> {
        self.notify_inner(0, channel, payload)
    }

    pub fn notify_tx(&mut self, tx_id: u64, channel: &str, payload: &[u8]) -> Result<()> {
        if tx_id == 0 {
            return Err(ZenonError::InvalidArg(
                "tx_id must be non-zero for transactional notify".into(),
            ));
        }
        let _ = self.notify_inner(tx_id, channel, payload)?;
        Ok(())
    }

    fn notify_inner(&mut self, tx_id: u64, channel: &str, payload: &[u8]) -> Result<u64> {
        if channel.is_empty() || channel.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg("invalid notify channel".into()));
        }
        if payload.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg(
                "notify payload exceeds u16::MAX".into(),
            ));
        }
        let req = WireNotifySend {
            channel: channel.to_owned(),
            payload: payload.to_vec(),
        };
        self.payload_scratch.clear();
        req.encode_into(&mut self.payload_scratch);
        let stream_id = self.alloc_stream_id();
        self.send_scratch(
            stream_id,
            self.ns_id,
            NativeOp::NotifySend,
            NativeFlags::EOS,
            tx_id,
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for NotifySend, got op {}",
                hdr.op
            )));
        }
        let delivered = if body.is_empty() {
            0
        } else {
            OkAckPayload::decode(body)?.rows_affected
        };
        self.last_used_ms = now_ms();
        Ok(delivered)
    }

    pub fn box_push(&mut self, box_name: &str, key: &[u8], payload: &[u8]) -> Result<u64> {
        let req = BoxPushReq {
            box_name: box_name.to_owned(),
            key: key.to_vec(),
            payload: payload.to_vec(),
        };
        self.payload_scratch.clear();
        req.encode(&mut self.payload_scratch)?;
        let sid = self.alloc_stream_id();
        self.send_scratch(sid, self.ns_id, NativeOp::BoxPush, NativeFlags::EOS, 0)?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = self.rx_payload(frame_len);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for BoxPush, got op {}",
                hdr.op
            )));
        }
        let ack = OkAckPayload::decode(body)?;
        self.last_used_ms = now_ms();
        Ok(ack.rows_affected)
    }

    pub fn box_watch_open(
        &mut self,
        box_name: &str,
        max_inflight: u32,
        lease_ms: u64,
    ) -> Result<BoxWatchHandle> {
        let req = BoxWatchOpenReq {
            box_name: box_name.to_owned(),
            max_inflight: max_inflight.max(1),
            lease_ms: lease_ms.max(100),
        };
        self.payload_scratch.clear();
        req.encode(&mut self.payload_scratch)?;
        let sid = self.alloc_stream_id();
        self.send_scratch(sid, self.ns_id, NativeOp::BoxWatchOpen, NativeFlags::EOS, 0)?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = self.rx_payload(frame_len);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for BoxWatchOpen, got op {}",
                hdr.op
            )));
        }
        let ack = OkAckPayload::decode(body)?;
        self.last_used_ms = now_ms();
        Ok(BoxWatchHandle {
            stream_id: sid,
            box_id: ack.tx_id as u32,
        })
    }

    pub fn next_box_event(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<Option<(u32, BoxEventPayload)>> {
        if let Some(ev) = self.pending_box_events.pop_front() {
            return Ok(Some(ev));
        }
        loop {
            let Some((hdr, frame_len)) = self.try_recv_frame(timeout)? else {
                return Ok(None);
            };
            let body = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
            if hdr.op == NativeOp::BoxEvent as u8 {
                let ev = BoxEventPayload::decode(body)?;
                return Ok(Some((hdr.stream_id, ev)));
            }
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_server_error(body));
            }
        }
    }

    pub fn box_ack(&mut self, box_id: u32, seqs: &[u64]) -> Result<u64> {
        self.box_ack_inner(box_id, false, seqs)
    }

    pub fn box_nack(&mut self, box_id: u32, seqs: &[u64]) -> Result<u64> {
        self.box_ack_inner(box_id, true, seqs)
    }

    fn box_ack_inner(&mut self, box_id: u32, nack: bool, seqs: &[u64]) -> Result<u64> {
        let req = BoxAckReq {
            box_id,
            nack,
            seqs: seqs.to_vec(),
        };
        self.payload_scratch.clear();
        req.encode(&mut self.payload_scratch)?;
        let sid = self.alloc_stream_id();
        self.send_scratch(sid, self.ns_id, NativeOp::BoxAck, NativeFlags::EOS, 0)?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = self.rx_payload(frame_len);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        if hdr.op != NativeOp::OkAck as u8 {
            return Err(ZenonError::WireProtocol(format!(
                "expected OkAck for BoxAck, got op {}",
                hdr.op
            )));
        }
        let ack = OkAckPayload::decode(body)?;
        self.last_used_ms = now_ms();
        Ok(ack.rows_affected)
    }

    pub fn box_watch_close(&mut self, handle: BoxWatchHandle) -> Result<()> {
        let req = BoxWatchCloseReq {
            box_id: handle.box_id,
        };
        self.payload_scratch.clear();
        req.encode(&mut self.payload_scratch);
        self.send_scratch(
            handle.stream_id,
            self.ns_id,
            NativeOp::BoxWatchClose,
            NativeFlags::EOS,
            0,
        )?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = self.rx_payload(frame_len);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_server_error(body));
        }
        self.last_used_ms = now_ms();
        Ok(())
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        let _ = self.send_frame(0, self.ns_id, NativeOp::Close, NativeFlags::EOS, 0, &[]);
        self.stream.shutdown();
        self.closed = true;
        self.healthy = false;
        self.active_tx_id = 0;
    }

    #[inline]
    pub fn is_dirty_tx(&self) -> bool {
        self.active_tx_id != 0
    }
}

impl PoolableResource for ZenonConn {
    #[inline]
    fn is_healthy(&self) -> bool {
        self.healthy && !self.closed
    }

    #[inline]
    fn is_tx_clean(&self) -> bool {
        self.active_tx_id == 0
    }

    fn reset_session(&mut self) -> bool {
        if self.active_tx_id != 0 {
            let tx_id = self.active_tx_id;
            if self.rollback_tx(tx_id).is_err() {
                return false;
            }
        }
        self.is_healthy() && self.active_tx_id == 0
    }

    fn close(&mut self) {
        ZenonConn::close(self);
    }

    #[inline]
    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    #[inline]
    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    #[inline]
    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}

impl Drop for ZenonConn {
    fn drop(&mut self) {
        if !self.closed {
            self.stream.shutdown();
            self.closed = true;
        }
    }
}
