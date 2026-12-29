use std::fmt;

pub type Result<T> = std::result::Result<T, ZenonError>;

#[derive(Debug)]
pub enum ZenonError {
    Io(std::io::Error),
    KernelUnsupported(String),
    Corruption(String),
    TxConflict(String),
    TxAborted(String),
    NotFound(String),
    DuplicateKey(String),
    QuotaExceeded(String),
    InvalidSql(String),
    WireProtocol(String),
    AuthFailed(String),
    InvalidArg(String),
    Full(String),
    Timeout(String),
    LockNotAvailable(String),
    DeadlockDetected(String),
    NumericOverflow(String),
    DivisionByZero(String),
    CheckViolation(String),
    QueryCanceled(String),
    OutOfMemory(String),
}

impl fmt::Display for ZenonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::KernelUnsupported(m) => write!(f, "kernel unsupported: {m}"),
            Self::Corruption(m) => write!(f, "corruption: {m}"),
            Self::TxConflict(m) => write!(f, "tx conflict: {m}"),
            Self::TxAborted(m) => write!(f, "tx aborted: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::DuplicateKey(m) => write!(f, "duplicate key: {m}"),
            Self::QuotaExceeded(m) => write!(f, "quota exceeded: {m}"),
            Self::InvalidSql(m) => write!(f, "invalid sql: {m}"),
            Self::WireProtocol(m) => write!(f, "wire protocol: {m}"),
            Self::AuthFailed(m) => write!(f, "auth failed: {m}"),
            Self::InvalidArg(m) => write!(f, "invalid arg: {m}"),
            Self::Full(m) => write!(f, "full: {m}"),
            Self::Timeout(m) => write!(f, "timeout: {m}"),
            Self::LockNotAvailable(m) => write!(f, "lock not available: {m}"),
            Self::DeadlockDetected(m) => write!(f, "deadlock detected: {m}"),
            Self::NumericOverflow(m) => write!(f, "numeric value out of range: {m}"),
            Self::DivisionByZero(m) => write!(f, "division by zero: {m}"),
            Self::CheckViolation(m) => write!(f, "check constraint violation: {m}"),
            Self::QueryCanceled(m) => write!(f, "query canceled: {m}"),
            Self::OutOfMemory(m) => write!(f, "out of memory: {m}"),
        }
    }
}

impl std::error::Error for ZenonError {}

impl From<std::io::Error> for ZenonError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
