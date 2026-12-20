use std::io::Write as _;

use zenon_core::{ColDef, ColType, Result, TableSchema, Value, ZenonError};

pub const MAX_FRONTEND_MSG_LEN: usize = 64 * 1024 * 1024;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i16)]
pub enum FormatCode {
    #[default]
    Text = 0,
    Binary = 1,
}

impl FormatCode {
    #[inline]
    pub fn from_i16(v: i16) -> Result<Self> {
        match v {
            0 => Ok(Self::Text),
            1 => Ok(Self::Binary),
            _ => Err(ZenonError::WireProtocol(format!(
                "invalid PG format code: {v}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TargetKind {
    Statement = b'S',
    Portal = b'P',
}

impl TargetKind {
    #[inline]
    pub fn from_u8(b: u8) -> Result<Self> {
        match b {
            b'S' => Ok(Self::Statement),
            b'P' => Ok(Self::Portal),
            _ => Err(ZenonError::WireProtocol(format!(
                "invalid Describe/Close target: 0x{b:02x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TxStatus {
    Idle = b'I',
    InTx = b'T',
    Failed = b'E',
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlState {
    SuccessfulCompletion,
    ProtocolViolation,
    FeatureNotSupported,
    DataException,
    DivisionByZero,
    InvalidTextRepresentation,
    NotNullViolation,
    ForeignKeyViolation,
    UniqueViolation,
    CheckViolation,
    InFailedSqlTransaction,
    InvalidSqlStatementName,
    InvalidAuthorizationSpecification,
    InvalidPassword,
    InsufficientPrivilege,
    InvalidCursorName,
    SerializationFailure,
    DeadlockDetected,
    SyntaxError,
    UndefinedTable,
    UndefinedColumn,
    DuplicateTable,
    DatatypeMismatch,
    OutOfMemory,
    TooManyConnections,
    QueryCanceled,
    InternalError,
}

impl SqlState {
    #[inline]
    pub const fn code(self) -> &'static str {
        match self {
            Self::SuccessfulCompletion => "00000",
            Self::ProtocolViolation => "08P01",
            Self::FeatureNotSupported => "0A000",
            Self::DataException => "22000",
            Self::DivisionByZero => "22012",
            Self::InvalidTextRepresentation => "22P02",
            Self::NotNullViolation => "23502",
            Self::ForeignKeyViolation => "23503",
            Self::UniqueViolation => "23505",
            Self::CheckViolation => "23514",
            Self::InFailedSqlTransaction => "25P02",
            Self::InvalidSqlStatementName => "26000",
            Self::InvalidAuthorizationSpecification => "28000",
            Self::InvalidPassword => "28P01",
            Self::InsufficientPrivilege => "42501",
            Self::InvalidCursorName => "34000",
            Self::SerializationFailure => "40001",
            Self::DeadlockDetected => "40P01",
            Self::SyntaxError => "42601",
            Self::UndefinedTable => "42P01",
            Self::UndefinedColumn => "42703",
            Self::DuplicateTable => "42P07",
            Self::DatatypeMismatch => "42804",
            Self::OutOfMemory => "53200",
            Self::TooManyConnections => "53300",
            Self::QueryCanceled => "57014",
            Self::InternalError => "XX000",
        }
    }

    #[inline]
    pub fn from_zenon_error(err: &ZenonError) -> Self {
        match err {
            ZenonError::DuplicateKey(_) => Self::UniqueViolation,
            ZenonError::TxConflict(_) => Self::SerializationFailure,
            ZenonError::TxAborted(_) => Self::InFailedSqlTransaction,
            ZenonError::InvalidSql(_) => Self::SyntaxError,
            ZenonError::NotFound(_) => Self::UndefinedTable,
            ZenonError::AuthFailed(_) => Self::InvalidPassword,
            ZenonError::QuotaExceeded(_) | ZenonError::Full(_) => Self::TooManyConnections,
            ZenonError::WireProtocol(_) => Self::ProtocolViolation,
            ZenonError::Timeout(_) => Self::QueryCanceled,
            ZenonError::InvalidArg(_) => Self::DataException,
            ZenonError::Io(_) | ZenonError::KernelUnsupported(_) | ZenonError::Corruption(_) => {
                Self::InternalError
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMsg<'a> {
    Query(&'a str),
    Parse {
        name: &'a str,
        query: &'a str,
        param_oids: Vec<u32>,
    },
    Bind {
        portal: &'a str,
        statement: &'a str,
        param_formats: Vec<FormatCode>,
        params: Vec<Option<&'a [u8]>>,
        result_formats: Vec<FormatCode>,
    },
    Describe {
        kind: TargetKind,
        name: &'a str,
    },
    Execute {
        portal: &'a str,
        max_rows: u32,
    },
    Close {
        kind: TargetKind,
        name: &'a str,
    },
    Sync,
    Flush,
    Terminate,
    Password(&'a [u8]),
    CopyData(&'a [u8]),
    CopyDone,
    CopyFail(&'a str),
}

#[inline]
fn read_cstr<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str> {
    let rel_end = buf[*pos..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ZenonError::WireProtocol("unterminated cstr".into()))?;
    let s = std::str::from_utf8(&buf[*pos..*pos + rel_end])
        .map_err(|_| ZenonError::WireProtocol("invalid utf8 in cstr".into()))?;
    *pos += rel_end + 1;
    Ok(s)
}

#[inline]
fn read_u16_be(buf: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > buf.len() {
        return Err(ZenonError::WireProtocol("truncated u16".into()));
    }
    let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

#[inline]
fn read_i16_be(buf: &[u8], pos: &mut usize) -> Result<i16> {
    if *pos + 2 > buf.len() {
        return Err(ZenonError::WireProtocol("truncated i16".into()));
    }
    let v = i16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

#[inline]
fn read_i32_be(buf: &[u8], pos: &mut usize) -> Result<i32> {
    if *pos + 4 > buf.len() {
        return Err(ZenonError::WireProtocol("truncated i32".into()));
    }
    let v = i32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

#[inline]
fn read_u32_be(buf: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > buf.len() {
        return Err(ZenonError::WireProtocol("truncated u32".into()));
    }
    let v = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

pub fn decode_frontend<'a>(buf: &'a [u8]) -> Result<Option<(FrontendMsg<'a>, usize)>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let tag = buf[0];
    let raw_len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if raw_len < 4 || (raw_len as usize) > MAX_FRONTEND_MSG_LEN {
        return Err(ZenonError::WireProtocol(format!(
            "invalid frontend message length: {raw_len}"
        )));
    }
    let total_len = 1 + (raw_len as usize);
    if buf.len() < total_len {
        return Ok(None);
    }

    let payload = &buf[5..total_len];
    let mut pos = 0usize;

    let msg = match tag {
        b'Q' => {
            let sql = read_cstr(payload, &mut pos)?;
            FrontendMsg::Query(sql)
        }
        b'P' => {
            let name = read_cstr(payload, &mut pos)?;
            let query = read_cstr(payload, &mut pos)?;
            let count = read_u16_be(payload, &mut pos)? as usize;
            let mut param_oids = Vec::with_capacity(count);
            for _ in 0..count {
                param_oids.push(read_u32_be(payload, &mut pos)?);
            }
            FrontendMsg::Parse {
                name,
                query,
                param_oids,
            }
        }
        b'B' => {
            let portal = read_cstr(payload, &mut pos)?;
            let statement = read_cstr(payload, &mut pos)?;

            let pf_count = read_u16_be(payload, &mut pos)? as usize;
            let mut param_formats = Vec::with_capacity(pf_count);
            for _ in 0..pf_count {
                param_formats.push(FormatCode::from_i16(read_i16_be(payload, &mut pos)?)?);
            }

            let p_count = read_u16_be(payload, &mut pos)? as usize;
            let mut params = Vec::with_capacity(p_count);
            for _ in 0..p_count {
                let len = read_i32_be(payload, &mut pos)?;
                if len == -1 {
                    params.push(None);
                } else if len < -1 {
                    return Err(ZenonError::WireProtocol(format!(
                        "invalid Bind param length: {len}"
                    )));
                } else {
                    let end = pos
                        .checked_add(len as usize)
                        .ok_or_else(|| ZenonError::WireProtocol("Bind param overflow".into()))?;
                    if end > payload.len() {
                        return Err(ZenonError::WireProtocol("truncated Bind param".into()));
                    }
                    params.push(Some(&payload[pos..end]));
                    pos = end;
                }
            }

            let rf_count = read_u16_be(payload, &mut pos)? as usize;
            let mut result_formats = Vec::with_capacity(rf_count);
            for _ in 0..rf_count {
                result_formats.push(FormatCode::from_i16(read_i16_be(payload, &mut pos)?)?);
            }

            FrontendMsg::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            }
        }
        b'D' => {
            if payload.is_empty() {
                return Err(ZenonError::WireProtocol("empty Describe payload".into()));
            }
            let kind = TargetKind::from_u8(payload[0])?;
            pos = 1;
            let name = read_cstr(payload, &mut pos)?;
            FrontendMsg::Describe { kind, name }
        }
        b'E' => {
            let portal = read_cstr(payload, &mut pos)?;
            let max_rows = read_i32_be(payload, &mut pos)?;
            if max_rows < 0 {
                return Err(ZenonError::WireProtocol(format!(
                    "negative Execute max_rows: {max_rows}"
                )));
            }
            FrontendMsg::Execute {
                portal,
                max_rows: max_rows as u32,
            }
        }
        b'C' => {
            if payload.is_empty() {
                return Err(ZenonError::WireProtocol("empty Close payload".into()));
            }
            let kind = TargetKind::from_u8(payload[0])?;
            pos = 1;
            let name = read_cstr(payload, &mut pos)?;
            FrontendMsg::Close { kind, name }
        }
        b'S' => {
            if !payload.is_empty() {
                return Err(ZenonError::WireProtocol("non-empty Sync payload".into()));
            }
            FrontendMsg::Sync
        }
        b'H' => {
            if !payload.is_empty() {
                return Err(ZenonError::WireProtocol("non-empty Flush payload".into()));
            }
            FrontendMsg::Flush
        }
        b'X' => {
            if !payload.is_empty() {
                return Err(ZenonError::WireProtocol(
                    "non-empty Terminate payload".into(),
                ));
            }
            FrontendMsg::Terminate
        }
        b'p' => FrontendMsg::Password(payload),
        b'd' => FrontendMsg::CopyData(payload),
        b'c' => {
            if !payload.is_empty() {
                return Err(ZenonError::WireProtocol(
                    "non-empty CopyDone payload".into(),
                ));
            }
            FrontendMsg::CopyDone
        }
        b'f' => {
            let reason = read_cstr(payload, &mut pos)?;
            FrontendMsg::CopyFail(reason)
        }
        other => {
            return Err(ZenonError::WireProtocol(format!(
                "unknown frontend message tag: 0x{other:02x}"
            )));
        }
    };

    Ok(Some((msg, total_len)))
}

#[inline(always)]
pub fn resolve_format(formats: &[FormatCode], col_idx: usize) -> FormatCode {
    match formats.len() {
        0 => FormatCode::Text,
        1 => formats[0],
        _ => formats.get(col_idx).copied().unwrap_or(FormatCode::Text),
    }
}

pub fn decode_param_value(
    raw: Option<&[u8]>,
    col_type: ColType,
    format: FormatCode,
) -> Result<Value> {
    let Some(bytes) = raw else {
        return Ok(Value::Null);
    };
    match format {
        FormatCode::Binary => match col_type {
            ColType::Bool => {
                if bytes.len() != 1 {
                    return Err(ZenonError::InvalidArg("invalid binary bool length".into()));
                }
                Ok(Value::Bool(bytes[0] != 0))
            }
            ColType::Int32 => {
                let arr: [u8; 4] = bytes
                    .try_into()
                    .map_err(|_| ZenonError::InvalidArg("invalid binary int32 length".into()))?;
                Ok(Value::Int32(i32::from_be_bytes(arr)))
            }
            ColType::Int64 => {
                let arr: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| ZenonError::InvalidArg("invalid binary int64 length".into()))?;
                Ok(Value::Int64(i64::from_be_bytes(arr)))
            }
            ColType::Float64 => {
                let arr: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| ZenonError::InvalidArg("invalid binary float64 length".into()))?;
                Ok(Value::Float64(f64::from_bits(u64::from_be_bytes(arr))))
            }
            ColType::Timestamp => {
                let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                    ZenonError::InvalidArg("invalid binary timestamp length".into())
                })?;
                Ok(Value::Timestamp(i64::from_be_bytes(arr)))
            }
            ColType::Uuid => {
                let arr: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| ZenonError::InvalidArg("invalid binary uuid length".into()))?;
                Ok(Value::Uuid(arr))
            }
            ColType::Text => {
                let s = std::str::from_utf8(bytes)
                    .map_err(|_| ZenonError::InvalidArg("invalid utf8 text param".into()))?;
                Ok(Value::Text(s.to_owned()))
            }
            ColType::Bytes => Ok(Value::Bytes(bytes.to_vec())),
            ColType::Jsonb => {
                if bytes.first().copied() != Some(1) {
                    return Err(ZenonError::InvalidArg(
                        "unsupported binary jsonb version".into(),
                    ));
                }
                Ok(Value::Jsonb(bytes[1..].to_vec()))
            }
        },
        FormatCode::Text => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| ZenonError::InvalidArg("invalid utf8 text param".into()))?;
            match col_type {
                ColType::Bool => match s {
                    "t" | "true" | "TRUE" | "1" | "y" | "yes" | "on" => Ok(Value::Bool(true)),
                    "f" | "false" | "FALSE" | "0" | "n" | "no" | "off" => Ok(Value::Bool(false)),
                    _ => Err(ZenonError::InvalidArg(format!("invalid bool literal: {s}"))),
                },
                ColType::Int32 => s
                    .parse::<i32>()
                    .map(Value::Int32)
                    .map_err(|_| ZenonError::InvalidArg(format!("invalid int32: {s}"))),
                ColType::Int64 => s
                    .parse::<i64>()
                    .map(Value::Int64)
                    .map_err(|_| ZenonError::InvalidArg(format!("invalid int64: {s}"))),
                ColType::Float64 => s
                    .parse::<f64>()
                    .map(Value::Float64)
                    .map_err(|_| ZenonError::InvalidArg(format!("invalid float64: {s}"))),
                ColType::Timestamp => s
                    .parse::<i64>()
                    .map(Value::Timestamp)
                    .map_err(|_| ZenonError::InvalidArg(format!("invalid timestamp: {s}"))),
                ColType::Text => Ok(Value::Text(s.to_owned())),
                ColType::Bytes => {
                    if let Some(hex) = s.strip_prefix("\\x") {
                        if !hex.len().is_multiple_of(2) {
                            return Err(ZenonError::InvalidArg("odd hex bytea length".into()));
                        }
                        let mut decoded = Vec::with_capacity(hex.len() / 2);
                        let raw_hex = hex.as_bytes();
                        let mut i = 0;
                        while i < raw_hex.len() {
                            let hi = hex_nibble(raw_hex[i])?;
                            let lo = hex_nibble(raw_hex[i + 1])?;
                            decoded.push((hi << 4) | lo);
                            i += 2;
                        }
                        Ok(Value::Bytes(decoded))
                    } else {
                        Ok(Value::Bytes(bytes.to_vec()))
                    }
                }
                ColType::Uuid => {
                    let mut out = [0u8; 16];
                    let mut idx = 0usize;
                    let mut hi: Option<u8> = None;
                    for &b in s.as_bytes() {
                        if b == b'-' {
                            continue;
                        }
                        let nib = hex_nibble(b)?;
                        match hi {
                            None => hi = Some(nib),
                            Some(h) => {
                                if idx >= 16 {
                                    return Err(ZenonError::InvalidArg("uuid too long".into()));
                                }
                                out[idx] = (h << 4) | nib;
                                idx += 1;
                                hi = None;
                            }
                        }
                    }
                    if idx != 16 || hi.is_some() {
                        return Err(ZenonError::InvalidArg("invalid uuid text".into()));
                    }
                    Ok(Value::Uuid(out))
                }
                ColType::Jsonb => Ok(Value::Jsonb(bytes.to_vec())),
            }
        }
    }
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ZenonError::InvalidArg("invalid hex digit".into())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowDescField {
    pub name: String,
    pub table_oid: u32,
    pub col_attr_num: i16,
    pub type_oid: u32,
    pub type_len: i16,
    pub type_modifier: i32,
    pub format: FormatCode,
}

impl RowDescField {
    #[inline]
    pub fn new(name: impl Into<String>, col_type: ColType, format: FormatCode) -> Self {
        Self {
            name: name.into(),
            table_oid: 0,
            col_attr_num: 0,
            type_oid: col_type.pg_oid(),
            type_len: col_type.pg_type_len(),
            type_modifier: -1,
            format,
        }
    }

    #[inline]
    pub fn from_col_def(
        col: &ColDef,
        table_oid: u32,
        col_attr_num: i16,
        format: FormatCode,
    ) -> Self {
        Self {
            name: col.name.clone(),
            table_oid,
            col_attr_num,
            type_oid: col.col_type.pg_oid(),
            type_len: col.col_type.pg_type_len(),
            type_modifier: -1,
            format,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrebakedRowDesc {
    pub wire_bytes: Vec<u8>,
    pub col_count: u16,
    pub formats: Vec<FormatCode>,
}

impl PrebakedRowDesc {
    pub fn bake(fields: &[RowDescField]) -> Self {
        let mut est_len = 7;
        for f in fields {
            est_len += f.name.len() + 1 + 18;
        }
        let mut wire_bytes = Vec::with_capacity(est_len);
        wire_bytes.push(b'T');
        wire_bytes.extend_from_slice(&0i32.to_be_bytes());
        wire_bytes.extend_from_slice(&(fields.len() as i16).to_be_bytes());

        let mut formats = Vec::with_capacity(fields.len());
        for f in fields {
            wire_bytes.extend_from_slice(f.name.as_bytes());
            wire_bytes.push(0);
            wire_bytes.extend_from_slice(&f.table_oid.to_be_bytes());
            wire_bytes.extend_from_slice(&f.col_attr_num.to_be_bytes());
            wire_bytes.extend_from_slice(&f.type_oid.to_be_bytes());
            wire_bytes.extend_from_slice(&f.type_len.to_be_bytes());
            wire_bytes.extend_from_slice(&f.type_modifier.to_be_bytes());
            wire_bytes.extend_from_slice(&(f.format as i16).to_be_bytes());
            formats.push(f.format);
        }

        let body_len = (wire_bytes.len() - 1) as i32;
        wire_bytes[1..5].copy_from_slice(&body_len.to_be_bytes());

        Self {
            wire_bytes,
            col_count: fields.len() as u16,
            formats,
        }
    }

    pub fn from_schema(schema: &TableSchema, result_formats: &[FormatCode]) -> Self {
        let fields: Vec<RowDescField> = schema
            .cols
            .iter()
            .enumerate()
            .map(|(i, col)| {
                RowDescField::from_col_def(
                    col,
                    schema.id.0,
                    (i + 1) as i16,
                    resolve_format(result_formats, i),
                )
            })
            .collect();
        Self::bake(&fields)
    }

    #[inline(always)]
    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.wire_bytes);
    }
}

#[inline]
fn patch_msg_len(out: &mut [u8], msg_start: usize) {
    let body_len = (out.len() - msg_start - 1) as i32;
    out[msg_start + 1..msg_start + 5].copy_from_slice(&body_len.to_be_bytes());
}

#[inline]
pub fn encode_auth_ok(out: &mut Vec<u8>) {
    out.push(b'R');
    out.extend_from_slice(&8i32.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
}

#[inline]
pub fn encode_auth_cleartext(out: &mut Vec<u8>) {
    out.push(b'R');
    out.extend_from_slice(&8i32.to_be_bytes());
    out.extend_from_slice(&3i32.to_be_bytes());
}

pub fn encode_auth_sasl(mechanisms: &[&str], out: &mut Vec<u8>) {
    let start = out.len();
    out.push(b'R');
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&10i32.to_be_bytes());
    for mech in mechanisms {
        out.extend_from_slice(mech.as_bytes());
        out.push(0);
    }
    out.push(0);
    patch_msg_len(out, start);
}

pub fn encode_auth_sasl_continue(data: &[u8], out: &mut Vec<u8>) {
    let len = (8 + data.len()) as i32;
    out.push(b'R');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&11i32.to_be_bytes());
    out.extend_from_slice(data);
}

pub fn encode_auth_sasl_final(data: &[u8], out: &mut Vec<u8>) {
    let len = (8 + data.len()) as i32;
    out.push(b'R');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&12i32.to_be_bytes());
    out.extend_from_slice(data);
}

pub fn encode_parameter_status(name: &str, value: &str, out: &mut Vec<u8>) {
    let len = (4 + name.len() + 1 + value.len() + 1) as i32;
    out.push(b'S');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(value.as_bytes());
    out.push(0);
}

#[inline]
pub fn encode_backend_key_data(process_id: i32, secret_key: i32, out: &mut Vec<u8>) {
    out.push(b'K');
    out.extend_from_slice(&12i32.to_be_bytes());
    out.extend_from_slice(&process_id.to_be_bytes());
    out.extend_from_slice(&secret_key.to_be_bytes());
}

#[inline]
pub fn encode_ready_for_query(status: TxStatus, out: &mut Vec<u8>) {
    out.push(b'Z');
    out.extend_from_slice(&5i32.to_be_bytes());
    out.push(status as u8);
}

pub fn encode_command_complete(tag: &str, out: &mut Vec<u8>) {
    let len = (4 + tag.len() + 1) as i32;
    out.push(b'C');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.push(0);
}

#[inline]
pub fn encode_empty_query_response(out: &mut Vec<u8>) {
    out.push(b'I');
    out.extend_from_slice(&4i32.to_be_bytes());
}

#[inline]
pub fn encode_parse_complete(out: &mut Vec<u8>) {
    out.push(b'1');
    out.extend_from_slice(&4i32.to_be_bytes());
}

#[inline]
pub fn encode_bind_complete(out: &mut Vec<u8>) {
    out.push(b'2');
    out.extend_from_slice(&4i32.to_be_bytes());
}

#[inline]
pub fn encode_close_complete(out: &mut Vec<u8>) {
    out.push(b'3');
    out.extend_from_slice(&4i32.to_be_bytes());
}

#[inline]
pub fn encode_no_data(out: &mut Vec<u8>) {
    out.push(b'n');
    out.extend_from_slice(&4i32.to_be_bytes());
}

#[inline]
pub fn encode_portal_suspended(out: &mut Vec<u8>) {
    out.push(b's');
    out.extend_from_slice(&4i32.to_be_bytes());
}

pub fn encode_parameter_description(param_oids: &[u32], out: &mut Vec<u8>) {
    let len = (4 + 2 + param_oids.len() * 4) as i32;
    out.push(b't');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&(param_oids.len() as i16).to_be_bytes());
    for &oid in param_oids {
        out.extend_from_slice(&oid.to_be_bytes());
    }
}

pub fn encode_copy_in_response(
    overall_format: FormatCode,
    col_formats: &[FormatCode],
    out: &mut Vec<u8>,
) {
    let len = (4 + 1 + 2 + col_formats.len() * 2) as i32;
    out.push(b'G');
    out.extend_from_slice(&len.to_be_bytes());
    out.push(overall_format as u8);
    out.extend_from_slice(&(col_formats.len() as i16).to_be_bytes());
    for &fmt in col_formats {
        out.extend_from_slice(&(fmt as i16).to_be_bytes());
    }
}

pub fn encode_copy_out_response(
    overall_format: FormatCode,
    col_formats: &[FormatCode],
    out: &mut Vec<u8>,
) {
    let len = (4 + 1 + 2 + col_formats.len() * 2) as i32;
    out.push(b'H');
    out.extend_from_slice(&len.to_be_bytes());
    out.push(overall_format as u8);
    out.extend_from_slice(&(col_formats.len() as i16).to_be_bytes());
    for &fmt in col_formats {
        out.extend_from_slice(&(fmt as i16).to_be_bytes());
    }
}

pub fn encode_copy_data(data: &[u8], out: &mut Vec<u8>) {
    let len = (4 + data.len()) as i32;
    out.push(b'd');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

#[inline]
pub fn encode_copy_done(out: &mut Vec<u8>) {
    out.push(b'c');
    out.extend_from_slice(&4i32.to_be_bytes());
}

pub fn encode_error_response(
    severity: &str,
    sqlstate: SqlState,
    message: &str,
    detail: Option<&str>,
    out: &mut Vec<u8>,
) {
    let start = out.len();
    out.push(b'E');
    out.extend_from_slice(&0i32.to_be_bytes());

    out.push(b'S');
    out.extend_from_slice(severity.as_bytes());
    out.push(0);

    out.push(b'V');
    out.extend_from_slice(severity.as_bytes());
    out.push(0);

    out.push(b'C');
    out.extend_from_slice(sqlstate.code().as_bytes());
    out.push(0);

    out.push(b'M');
    out.extend_from_slice(message.as_bytes());
    out.push(0);

    if let Some(d) = detail {
        out.push(b'D');
        out.extend_from_slice(d.as_bytes());
        out.push(0);
    }

    out.push(0);
    patch_msg_len(out, start);
}

pub fn encode_notice_response(
    severity: &str,
    sqlstate: SqlState,
    message: &str,
    out: &mut Vec<u8>,
) {
    let start = out.len();
    out.push(b'N');
    out.extend_from_slice(&0i32.to_be_bytes());

    out.push(b'S');
    out.extend_from_slice(severity.as_bytes());
    out.push(0);

    out.push(b'V');
    out.extend_from_slice(severity.as_bytes());
    out.push(0);

    out.push(b'C');
    out.extend_from_slice(sqlstate.code().as_bytes());
    out.push(0);

    out.push(b'M');
    out.extend_from_slice(message.as_bytes());
    out.push(0);

    out.push(0);
    patch_msg_len(out, start);
}

#[inline]
fn format_i64_stack(n: i64, buf: &mut [u8; 24]) -> &[u8] {
    let neg = n < 0;
    let mut v = n.unsigned_abs();
    let mut i = buf.len();
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while v > 0 {
            i -= 1;
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

#[inline]
fn format_uuid_stack(u: &[u8; 16], buf: &mut [u8; 36]) {
    let mut pos = 0;
    for (i, &b) in u.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            buf[pos] = b'-';
            pos += 1;
        }
        buf[pos] = HEX_LOWER[(b >> 4) as usize];
        buf[pos + 1] = HEX_LOWER[(b & 0x0f) as usize];
        pos += 2;
    }
}

pub fn encode_data_row(values: &[Value], formats: &[FormatCode], out: &mut Vec<u8>) {
    let mut est = 7usize;
    for val in values {
        est += match val {
            Value::Null => 4,
            Value::Bool(_) => 5,
            Value::Int32(_) => 16,
            Value::Int64(_) | Value::Timestamp(_) | Value::Float64(_) => 32,
            Value::Uuid(_) => 40,
            Value::Text(s) => 4 + s.len(),
            Value::Bytes(b) => 6 + b.len() * 2,
            Value::Jsonb(b) => 5 + b.len(),
        };
    }
    out.reserve(est);

    let msg_start = out.len();
    let mut hdr = [b'D', 0, 0, 0, 0, 0, 0];
    hdr[5..7].copy_from_slice(&(values.len() as i16).to_be_bytes());
    out.extend_from_slice(&hdr);

    let mut int_buf = [0u8; 24];
    let mut uuid_buf = [0u8; 40];
    let mut fixed_buf = [0u8; 20];

    for (idx, val) in values.iter().enumerate() {
        let fmt = resolve_format(formats, idx);
        match (val, fmt) {
            (Value::Null, _) => {
                out.extend_from_slice(&(-1i32).to_be_bytes());
            }
            (Value::Bool(b), FormatCode::Binary) => {
                out.extend_from_slice(&[0, 0, 0, 1, u8::from(*b)]);
            }
            (Value::Int32(n), FormatCode::Binary) => {
                fixed_buf[0..4].copy_from_slice(&4i32.to_be_bytes());
                fixed_buf[4..8].copy_from_slice(&n.to_be_bytes());
                out.extend_from_slice(&fixed_buf[0..8]);
            }
            (Value::Int64(n) | Value::Timestamp(n), FormatCode::Binary) => {
                fixed_buf[0..4].copy_from_slice(&8i32.to_be_bytes());
                fixed_buf[4..12].copy_from_slice(&n.to_be_bytes());
                out.extend_from_slice(&fixed_buf[0..12]);
            }
            (Value::Float64(f), FormatCode::Binary) => {
                fixed_buf[0..4].copy_from_slice(&8i32.to_be_bytes());
                fixed_buf[4..12].copy_from_slice(&f.to_bits().to_be_bytes());
                out.extend_from_slice(&fixed_buf[0..12]);
            }
            (Value::Uuid(u), FormatCode::Binary) => {
                fixed_buf[0..4].copy_from_slice(&16i32.to_be_bytes());
                fixed_buf[4..20].copy_from_slice(u);
                out.extend_from_slice(&fixed_buf[0..20]);
            }
            (Value::Text(s), FormatCode::Binary) => {
                out.extend_from_slice(&(s.len() as i32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            (Value::Bytes(b), FormatCode::Binary) => {
                out.extend_from_slice(&(b.len() as i32).to_be_bytes());
                out.extend_from_slice(b);
            }
            (Value::Jsonb(b), FormatCode::Binary) => {
                // QUIRK: PG binary JSONB wire format prefixes payload with version byte 0x01.
                fixed_buf[0..4].copy_from_slice(&((1 + b.len()) as i32).to_be_bytes());
                fixed_buf[4] = 1;
                out.extend_from_slice(&fixed_buf[0..5]);
                out.extend_from_slice(b);
            }
            (Value::Bool(b), FormatCode::Text) => {
                out.extend_from_slice(&[0, 0, 0, 1, if *b { b't' } else { b'f' }]);
            }
            (Value::Int32(n), FormatCode::Text) => {
                let s = format_i64_stack(*n as i64, &mut int_buf);
                out.extend_from_slice(&(s.len() as i32).to_be_bytes());
                out.extend_from_slice(s);
            }
            (Value::Int64(n) | Value::Timestamp(n), FormatCode::Text) => {
                let s = format_i64_stack(*n, &mut int_buf);
                out.extend_from_slice(&(s.len() as i32).to_be_bytes());
                out.extend_from_slice(s);
            }
            (Value::Float64(f), FormatCode::Text) => {
                let len_pos = out.len();
                out.extend_from_slice(&0i32.to_be_bytes());
                let val_start = out.len();
                let _ = write!(out, "{f}");
                let val_len = (out.len() - val_start) as i32;
                out[len_pos..len_pos + 4].copy_from_slice(&val_len.to_be_bytes());
            }
            (Value::Text(s), FormatCode::Text) => {
                out.extend_from_slice(&(s.len() as i32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            (Value::Bytes(b), FormatCode::Text) => {
                fixed_buf[0..4].copy_from_slice(&((2 + b.len() * 2) as i32).to_be_bytes());
                fixed_buf[4] = b'\\';
                fixed_buf[5] = b'x';
                out.extend_from_slice(&fixed_buf[0..6]);
                for &byte in b {
                    out.extend_from_slice(&[
                        HEX_LOWER[(byte >> 4) as usize],
                        HEX_LOWER[(byte & 0x0f) as usize],
                    ]);
                }
            }
            (Value::Uuid(u), FormatCode::Text) => {
                uuid_buf[0..4].copy_from_slice(&36i32.to_be_bytes());
                let body: &mut [u8; 36] = (&mut uuid_buf[4..40]).try_into().unwrap();
                format_uuid_stack(u, body);
                out.extend_from_slice(&uuid_buf);
            }
            (Value::Jsonb(b), FormatCode::Text) => {
                out.extend_from_slice(&(b.len() as i32).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
    }

    patch_msg_len(out, msg_start);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
        out.push(tag);
        out.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
        out.extend_from_slice(payload);
    }

    #[test]
    fn decode_frontend_msgs() {
        let mut buf = Vec::new();
        push_frame(&mut buf, b'Q', b"SELECT 1\0");

        let mut parse_body = Vec::new();
        parse_body.extend_from_slice(b"s1\0SELECT $1\0");
        parse_body.extend_from_slice(&1u16.to_be_bytes());
        parse_body.extend_from_slice(&23u32.to_be_bytes());
        push_frame(&mut buf, b'P', &parse_body);

        let mut bind_body = Vec::new();
        bind_body.extend_from_slice(b"p1\0s1\0");
        bind_body.extend_from_slice(&1u16.to_be_bytes());
        bind_body.extend_from_slice(&1i16.to_be_bytes());
        bind_body.extend_from_slice(&2u16.to_be_bytes());
        bind_body.extend_from_slice(&4i32.to_be_bytes());
        bind_body.extend_from_slice(&42i32.to_be_bytes());
        bind_body.extend_from_slice(&(-1i32).to_be_bytes());
        bind_body.extend_from_slice(&1u16.to_be_bytes());
        bind_body.extend_from_slice(&1i16.to_be_bytes());
        push_frame(&mut buf, b'B', &bind_body);

        push_frame(&mut buf, b'D', b"Ss1\0");

        let mut exec_body = Vec::new();
        exec_body.extend_from_slice(b"p1\0");
        exec_body.extend_from_slice(&100i32.to_be_bytes());
        push_frame(&mut buf, b'E', &exec_body);

        push_frame(&mut buf, b'C', b"Pp1\0");
        push_frame(&mut buf, b'S', &[]);
        push_frame(&mut buf, b'H', &[]);
        push_frame(&mut buf, b'd', b"row1\n");
        push_frame(&mut buf, b'c', &[]);
        push_frame(&mut buf, b'f', b"abort\0");
        push_frame(&mut buf, b'X', &[]);

        assert_eq!(decode_frontend(&buf[..3]).unwrap(), None);

        let mut pos = 0;
        let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
        assert_eq!(m, FrontendMsg::Query("SELECT 1"));
        pos += n;

        let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
        assert_eq!(
            m,
            FrontendMsg::Parse {
                name: "s1",
                query: "SELECT $1",
                param_oids: vec![23],
            }
        );
        pos += n;

        let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
        assert_eq!(
            m,
            FrontendMsg::Bind {
                portal: "p1",
                statement: "s1",
                param_formats: vec![FormatCode::Binary],
                params: vec![Some(&42i32.to_be_bytes()[..]), None],
                result_formats: vec![FormatCode::Binary],
            }
        );
        pos += n;

        let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
        assert_eq!(
            m,
            FrontendMsg::Describe {
                kind: TargetKind::Statement,
                name: "s1"
            }
        );
        pos += n;

        let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
        assert_eq!(
            m,
            FrontendMsg::Execute {
                portal: "p1",
                max_rows: 100
            }
        );
        pos += n;

        let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
        assert_eq!(
            m,
            FrontendMsg::Close {
                kind: TargetKind::Portal,
                name: "p1"
            }
        );
        pos += n;

        for expected in [
            FrontendMsg::Sync,
            FrontendMsg::Flush,
            FrontendMsg::CopyData(b"row1\n"),
            FrontendMsg::CopyDone,
            FrontendMsg::CopyFail("abort"),
            FrontendMsg::Terminate,
        ] {
            let (m, n) = decode_frontend(&buf[pos..]).unwrap().unwrap();
            assert_eq!(m, expected);
            pos += n;
        }
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn prebaked_and_data_row() {
        let fields = [
            RowDescField::new("id", ColType::Int32, FormatCode::Binary),
            RowDescField::new("big", ColType::Int64, FormatCode::Binary),
            RowDescField::new("score", ColType::Float64, FormatCode::Binary),
            RowDescField::new("ok", ColType::Bool, FormatCode::Binary),
            RowDescField::new("uid", ColType::Uuid, FormatCode::Binary),
            RowDescField::new("nil", ColType::Text, FormatCode::Text),
        ];
        let prebaked = PrebakedRowDesc::bake(&fields);
        assert_eq!(prebaked.wire_bytes[0], b'T');
        assert_eq!(prebaked.col_count, 6);
        let declared_len = i32::from_be_bytes(prebaked.wire_bytes[1..5].try_into().unwrap());
        assert_eq!(declared_len as usize + 1, prebaked.wire_bytes.len());

        let uuid = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ];
        let row = [
            Value::Int32(-7),
            Value::Int64(i64::MIN),
            Value::Float64(3.25),
            Value::Bool(true),
            Value::Uuid(uuid),
            Value::Null,
        ];

        let mut bin_out = Vec::new();
        prebaked.write_to(&mut bin_out);
        let row_start = bin_out.len();
        encode_data_row(&row, &prebaked.formats, &mut bin_out);
        assert_eq!(bin_out[row_start], b'D');

        let mut p = row_start + 5;
        assert_eq!(read_i16_be(&bin_out, &mut p).unwrap(), 6);
        assert_eq!(read_i32_be(&bin_out, &mut p).unwrap(), 4);
        assert_eq!(
            decode_param_value(Some(&bin_out[p..p + 4]), ColType::Int32, FormatCode::Binary)
                .unwrap(),
            Value::Int32(-7)
        );
        p += 4;
        assert_eq!(read_i32_be(&bin_out, &mut p).unwrap(), 8);
        assert_eq!(
            decode_param_value(Some(&bin_out[p..p + 8]), ColType::Int64, FormatCode::Binary)
                .unwrap(),
            Value::Int64(i64::MIN)
        );
        p += 8;
        assert_eq!(read_i32_be(&bin_out, &mut p).unwrap(), 8);
        assert_eq!(
            decode_param_value(
                Some(&bin_out[p..p + 8]),
                ColType::Float64,
                FormatCode::Binary
            )
            .unwrap(),
            Value::Float64(3.25)
        );
        p += 8;
        assert_eq!(read_i32_be(&bin_out, &mut p).unwrap(), 1);
        assert_eq!(bin_out[p], 1);
        p += 1;
        assert_eq!(read_i32_be(&bin_out, &mut p).unwrap(), 16);
        assert_eq!(&bin_out[p..p + 16], &uuid);
        p += 16;
        assert_eq!(read_i32_be(&bin_out, &mut p).unwrap(), -1);
        assert_eq!(p, bin_out.len());

        let mut txt_out = Vec::new();
        encode_data_row(&row, &[FormatCode::Text], &mut txt_out);
        let mut tp = 5;
        assert_eq!(read_i16_be(&txt_out, &mut tp).unwrap(), 6);
        let l0 = read_i32_be(&txt_out, &mut tp).unwrap() as usize;
        assert_eq!(&txt_out[tp..tp + l0], b"-7");
        tp += l0;
        let l1 = read_i32_be(&txt_out, &mut tp).unwrap() as usize;
        assert_eq!(&txt_out[tp..tp + l1], b"-9223372036854775808");
        tp += l1;
        let l2 = read_i32_be(&txt_out, &mut tp).unwrap() as usize;
        assert_eq!(&txt_out[tp..tp + l2], b"3.25");
        tp += l2;
        let l3 = read_i32_be(&txt_out, &mut tp).unwrap() as usize;
        assert_eq!(&txt_out[tp..tp + l3], b"t");
        tp += l3;
        let l4 = read_i32_be(&txt_out, &mut tp).unwrap() as usize;
        assert_eq!(
            &txt_out[tp..tp + l4],
            b"01234567-89ab-cdef-1032-547698badcfe"
        );
        tp += l4;
        assert_eq!(read_i32_be(&txt_out, &mut tp).unwrap(), -1);
        assert_eq!(tp, txt_out.len());
    }

    #[test]
    fn encode_error_and_control() {
        let mut out = Vec::new();
        encode_error_response(
            "ERROR",
            SqlState::UniqueViolation,
            "duplicate key",
            Some("id=1"),
            &mut out,
        );
        assert_eq!(out[0], b'E');
        let body = &out[5..];
        assert!(body.windows(6).any(|w| w == b"C23505"));
        assert!(body.ends_with(&[0]));

        out.clear();
        encode_parameter_status("server_version", "16.0", &mut out);
        encode_backend_key_data(10, 20, &mut out);
        encode_ready_for_query(TxStatus::Idle, &mut out);
        encode_command_complete("SELECT 1", &mut out);
        encode_empty_query_response(&mut out);
        encode_parse_complete(&mut out);
        encode_bind_complete(&mut out);
        encode_close_complete(&mut out);
        encode_no_data(&mut out);
        encode_parameter_description(&[23, 25], &mut out);
        encode_copy_in_response(FormatCode::Text, &[FormatCode::Text], &mut out);
        encode_copy_out_response(FormatCode::Binary, &[FormatCode::Binary], &mut out);
        encode_copy_data(b"abc", &mut out);
        encode_copy_done(&mut out);
        assert!(!out.is_empty());
    }
}
