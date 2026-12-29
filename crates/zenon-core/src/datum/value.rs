use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use super::auto_id::{encode_ulid_26_asm, format_ulid_string, format_uuid_36, format_uuid_string};
use super::decimal::{dec_cmp, dec128_to_i128, format_decimal64, format_decimal128, i128_to_dec128};
use crate::record::schema::ColType;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Value {
    Null,
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Float64(f64),
    Text(String),
    Bytes(Vec<u8>),
    Timestamp(i64),
    Uuid([u8; 16]),
    Jsonb(Vec<u8>),
    Ulid([u8; 16]),
    Decimal64 { val: i64, scale: u8 },
    Decimal128 { raw: [u8; 16], scale: u8 },
}

const _: () = assert!(std::mem::size_of::<Value>() == 32);
const _: () = assert!(std::mem::align_of::<Value>() == 8);

#[inline(always)]
fn canonical_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    }
}

#[inline]
fn hash_decimal_canonical<H: Hasher>(mut v: i128, mut s: u8, state: &mut H) {
    while s > 0 && v % 10 == 0 {
        v /= 10;
        s -= 1;
    }
    if v == 0 {
        s = 0;
    }
    v.hash(state);
    s.hash(state);
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int32(a), Self::Int32(b)) => a == b,
            (Self::Int64(a), Self::Int64(b)) => a == b,
            (Self::Float64(a), Self::Float64(b)) => {
                canonical_f64_bits(*a) == canonical_f64_bits(*b)
            }
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
            (Self::Uuid(a), Self::Uuid(b)) => a == b,
            (Self::Jsonb(a), Self::Jsonb(b)) => a == b,
            (Self::Ulid(a), Self::Ulid(b)) => a == b,
            (
                Self::Decimal64 {
                    val: a,
                    scale: sa,
                },
                Self::Decimal64 {
                    val: b,
                    scale: sb,
                },
            ) => dec_cmp(*a as i128, *sa, *b as i128, *sb) == Ordering::Equal,
            (
                Self::Decimal128 {
                    raw: a,
                    scale: sa,
                },
                Self::Decimal128 {
                    raw: b,
                    scale: sb,
                },
            ) => dec_cmp(dec128_to_i128(*a), *sa, dec128_to_i128(*b), *sb) == Ordering::Equal,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> Ordering {
        let ord = self.discriminant().cmp(&other.discriminant());
        if ord != Ordering::Equal {
            return ord;
        }
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int32(a), Self::Int32(b)) => a.cmp(b),
            (Self::Int64(a), Self::Int64(b)) => a.cmp(b),
            (Self::Float64(a), Self::Float64(b)) => {
                let fa = if *a == 0.0 { 0.0 } else { *a };
                let fb = if *b == 0.0 { 0.0 } else { *b };
                fa.total_cmp(&fb)
            }
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
            (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::Uuid(a), Self::Uuid(b)) => a.cmp(b),
            (Self::Jsonb(a), Self::Jsonb(b)) => a.cmp(b),
            (Self::Ulid(a), Self::Ulid(b)) => a.cmp(b),
            (
                Self::Decimal64 {
                    val: a,
                    scale: sa,
                },
                Self::Decimal64 {
                    val: b,
                    scale: sb,
                },
            ) => dec_cmp(*a as i128, *sa, *b as i128, *sb),
            (
                Self::Decimal128 {
                    raw: a,
                    scale: sa,
                },
                Self::Decimal128 {
                    raw: b,
                    scale: sb,
                },
            ) => dec_cmp(dec128_to_i128(*a), *sa, dec128_to_i128(*b), *sb),
            _ => unreachable!(),
        }
    }
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.discriminant().hash(state);
        match self {
            Self::Null => {}
            Self::Bool(b) => b.hash(state),
            Self::Int32(v) => v.hash(state),
            Self::Int64(v) | Self::Timestamp(v) => v.hash(state),
            Self::Float64(f) => canonical_f64_bits(*f).hash(state),
            Self::Text(s) => s.hash(state),
            Self::Bytes(b) | Self::Jsonb(b) => b.hash(state),
            Self::Uuid(u) | Self::Ulid(u) => u.hash(state),
            Self::Decimal64 { val, scale } => hash_decimal_canonical(*val as i128, *scale, state),
            Self::Decimal128 { raw, scale } => {
                hash_decimal_canonical(dec128_to_i128(*raw), *scale, state)
            }
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int32(v) => write!(f, "{v}"),
            Self::Int64(v) | Self::Timestamp(v) => write!(f, "{v}"),
            Self::Float64(v) => write!(f, "{v}"),
            Self::Text(s) => f.write_str(s),
            Self::Bytes(b) => {
                f.write_str("\\x")?;
                for byte in b {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
            Self::Uuid(u) => {
                let mut buf = [0u8; 36];
                format_uuid_36(u, &mut buf);
                // SAFETY: format_uuid_36 writes strictly ASCII hex and '-'.
                f.write_str(unsafe { std::str::from_utf8_unchecked(&buf) })
            }
            Self::Ulid(u) => {
                let mut buf = [0u8; 26];
                encode_ulid_26_asm(u, &mut buf);
                // SAFETY: encode_ulid_26 writes strictly Crockford Base32 ASCII.
                f.write_str(unsafe { std::str::from_utf8_unchecked(&buf) })
            }
            Self::Jsonb(b) => f.write_str(&String::from_utf8_lossy(b)),
            Self::Decimal64 { val, scale } => f.write_str(&format_decimal64(*val, *scale)),
            Self::Decimal128 { raw, scale } => {
                f.write_str(&format_decimal128(dec128_to_i128(*raw), *scale))
            }
        }
    }
}

impl Value {
    #[inline(always)]
    pub const fn decimal128(val: i128, scale: u8) -> Self {
        Self::Decimal128 {
            raw: i128_to_dec128(val),
            scale,
        }
    }

    #[inline(always)]
    pub const fn as_dec128(&self) -> Option<(i128, u8)> {
        match *self {
            Self::Decimal64 { val, scale } => Some((val as i128, scale)),
            Self::Decimal128 { raw, scale } => Some((dec128_to_i128(raw), scale)),
            Self::Int32(v) => Some((v as i128, 0)),
            Self::Int64(v) => Some((v as i128, 0)),
            _ => None,
        }
    }

    #[inline(always)]
    const fn discriminant(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(_) => 1,
            Self::Int32(_) => 2,
            Self::Int64(_) => 3,
            Self::Float64(_) => 4,
            Self::Text(_) => 5,
            Self::Bytes(_) => 6,
            Self::Timestamp(_) => 7,
            Self::Uuid(_) => 8,
            Self::Jsonb(_) => 9,
            Self::Ulid(_) => 10,
            Self::Decimal64 { .. } => 11,
            Self::Decimal128 { .. } => 12,
        }
    }

    #[inline(always)]
    pub const fn col_type(&self) -> Option<ColType> {
        match self {
            Self::Null => None,
            Self::Bool(_) => Some(ColType::Bool),
            Self::Int32(_) => Some(ColType::Int32),
            Self::Int64(_) => Some(ColType::Int64),
            Self::Float64(_) => Some(ColType::Float64),
            Self::Text(_) => Some(ColType::Text),
            Self::Bytes(_) => Some(ColType::Bytes),
            Self::Timestamp(_) => Some(ColType::Timestamp),
            Self::Uuid(_) => Some(ColType::Uuid),
            Self::Jsonb(_) => Some(ColType::Jsonb),
            Self::Ulid(_) => Some(ColType::Ulid),
            Self::Decimal64 { scale, .. } => Some(ColType::Decimal64(*scale)),
            Self::Decimal128 { scale, .. } => Some(ColType::Decimal128(*scale)),
        }
    }

    #[inline]
    pub fn as_bytes16(&self) -> Option<[u8; 16]> {
        match *self {
            Self::Uuid(u) | Self::Ulid(u) => Some(u),
            _ => None,
        }
    }

    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int32(v) => Some(v as i64),
            Self::Int64(v) | Self::Timestamp(v) | Self::Decimal64 { val: v, .. } => Some(v),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Int32(v) => Some(v as f64),
            Self::Int64(v) => Some(v as f64),
            Self::Float64(v) => Some(v),
            _ => None,
        }
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn cmp_sql(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Null, _) => Ordering::Greater,
            (_, Self::Null) => Ordering::Less,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int32(a), Self::Int32(b)) => a.cmp(b),
            (Self::Int64(a), Self::Int64(b)) => a.cmp(b),
            (Self::Int32(a), Self::Int64(b)) => (*a as i64).cmp(b),
            (Self::Int64(a), Self::Int32(b)) => a.cmp(&(*b as i64)),
            (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::Float64(a), Self::Float64(b)) => a.total_cmp(b),
            (Self::Int64(a), Self::Float64(b)) => (*a as f64).total_cmp(b),
            (Self::Float64(a), Self::Int64(b)) => a.total_cmp(&(*b as f64)),
            (Self::Int32(a), Self::Float64(b)) => (*a as f64).total_cmp(b),
            (Self::Float64(a), Self::Int32(b)) => a.total_cmp(&(*b as f64)),
            (Self::Decimal64 { .. } | Self::Decimal128 { .. }, _)
            | (_, Self::Decimal64 { .. } | Self::Decimal128 { .. }) => {
                if let (Some((a, sa)), Some((b, sb))) = (self.as_dec128(), other.as_dec128()) {
                    dec_cmp(a, sa, b, sb)
                } else {
                    Ordering::Equal
                }
            }
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Bytes(a), Self::Bytes(b)) | (Self::Jsonb(a), Self::Jsonb(b)) => a.cmp(b),
            (Self::Uuid(a), Self::Uuid(b)) | (Self::Ulid(a), Self::Ulid(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }

    pub fn to_pg_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if *b { "t" } else { "f" }.to_string()),
            Self::Uuid(u) => Some(format_uuid_string(u)),
            Self::Ulid(u) => Some(format_ulid_string(u)),
            _ => Some(self.to_string()),
        }
    }
}
