use std::cmp::Ordering;

use crate::error::{Result, ZenonError};

pub const MAX_DEC64_SCALE: u8 = 18;
pub const MAX_DEC128_SCALE: u8 = 38;

pub const POW10_I64: [i64; 19] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
];

pub const POW10_U128: [u128; 39] = {
    let mut lut = [0u128; 39];
    lut[0] = 1;
    let mut i = 1usize;
    while i < 39 {
        lut[i] = lut[i - 1] * 10;
        i += 1;
    }
    lut
};

#[inline(always)]
pub const fn dec128_to_i128(raw: [u8; 16]) -> i128 {
    i128::from_le_bytes(raw)
}

#[inline(always)]
pub const fn i128_to_dec128(val: i128) -> [u8; 16] {
    val.to_le_bytes()
}

#[inline]
pub fn validate_dec64_scale(scale: u8) -> Result<u8> {
    if scale > MAX_DEC64_SCALE {
        return Err(ZenonError::InvalidSql(format!(
            "DECIMAL64 scale {scale} exceeds maximum {MAX_DEC64_SCALE}"
        )));
    }
    Ok(scale)
}

#[inline]
pub fn validate_dec128_scale(scale: u8) -> Result<u8> {
    if scale > MAX_DEC128_SCALE {
        return Err(ZenonError::InvalidSql(format!(
            "DECIMAL128 scale {scale} exceeds maximum {MAX_DEC128_SCALE}"
        )));
    }
    Ok(scale)
}

#[cold]
#[inline(never)]
fn err_overflow(msg: &'static str) -> ZenonError {
    ZenonError::NumericOverflow(msg.to_owned())
}

#[cold]
#[inline(never)]
fn err_div_zero(msg: &'static str) -> ZenonError {
    ZenonError::DivisionByZero(msg.to_owned())
}

#[inline]
fn signed_from_abs(abs: u128, neg: bool) -> Result<i128> {
    if neg {
        if abs == (i128::MAX as u128) + 1 {
            Ok(i128::MIN)
        } else if abs <= i128::MAX as u128 {
            Ok(-(abs as i128))
        } else {
            Err(err_overflow("DECIMAL128 overflow"))
        }
    } else if abs <= i128::MAX as u128 {
        Ok(abs as i128)
    } else {
        Err(err_overflow("DECIMAL128 overflow"))
    }
}

#[inline]
fn signed64_from_abs(abs: u64, neg: bool) -> Result<i64> {
    if neg {
        if abs == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else if abs <= i64::MAX as u64 {
            Ok(-(abs as i64))
        } else {
            Err(err_overflow("DECIMAL64 overflow"))
        }
    } else if abs <= i64::MAX as u64 {
        Ok(abs as i64)
    } else {
        Err(err_overflow("DECIMAL64 overflow"))
    }
}

#[inline]
pub fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a as u64 as u128;
    let a_hi = (a >> 64) as u64 as u128;
    let b_lo = b as u64 as u128;
    let b_hi = (b >> 64) as u64 as u128;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 as u64 as u128) + (p2 as u64 as u128);
    let lo = (p0 as u64 as u128) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (lo, hi)
}

#[inline]
pub fn div_rem_u256_by_u128(lo: u128, hi: u128, d: u128) -> Option<(u128, u128)> {
    if d == 0 || hi >= d {
        return None;
    }
    if hi == 0 {
        return Some((lo / d, lo % d));
    }
    let mut q = 0u128;
    let mut rem = hi;
    let mut cur_lo = lo;
    for _ in 0..128 {
        let top_rem = rem >> 127;
        rem = (rem << 1) | (cur_lo >> 127);
        cur_lo <<= 1;
        q <<= 1;
        if top_rem != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            q |= 1;
        }
    }
    Some((q, rem))
}

#[inline]
fn div_round_half_up_u128(abs: u128, div: u128) -> Result<u128> {
    if div == 0 {
        return Err(err_div_zero("DECIMAL128 division by zero"));
    }
    let q = abs / div;
    let r = abs % div;
    if r >= (div >> 1) + (div & 1) {
        q.checked_add(1)
            .ok_or_else(|| err_overflow("DECIMAL128 rounding overflow"))
    } else {
        Ok(q)
    }
}

pub fn rescale_i64(val: i64, from_scale: u8, to_scale: u8) -> Result<i64> {
    if from_scale == to_scale {
        return Ok(val);
    }
    validate_dec64_scale(to_scale)?;
    if to_scale > from_scale {
        let diff = (to_scale - from_scale) as usize;
        let Some(&factor) = POW10_I64.get(diff) else {
            return if val == 0 {
                Ok(0)
            } else {
                Err(err_overflow("DECIMAL64 rescale overflow"))
            };
        };
        val.checked_mul(factor)
            .ok_or_else(|| err_overflow("DECIMAL64 rescale overflow"))
    } else {
        let diff = (from_scale - to_scale) as usize;
        let Some(&div_i64) = POW10_I64.get(diff) else {
            return Ok(0);
        };
        let div = div_i64 as u64;
        if div == 0 {
            return Err(err_div_zero("DECIMAL64 rescale division by zero"));
        }
        let neg = val < 0;
        let abs = val.unsigned_abs();
        let q = abs / div;
        let r = abs % div;
        let rounded = if r >= (div >> 1) + (div & 1) { q + 1 } else { q };
        signed64_from_abs(rounded, neg)
    }
}

pub fn rescale_i128(val: i128, from_scale: u8, to_scale: u8) -> Result<i128> {
    if from_scale == to_scale {
        return Ok(val);
    }
    validate_dec128_scale(to_scale)?;
    if to_scale > from_scale {
        let diff = (to_scale - from_scale) as usize;
        let Some(&factor) = POW10_U128.get(diff) else {
            return if val == 0 {
                Ok(0)
            } else {
                Err(err_overflow("DECIMAL128 rescale overflow"))
            };
        };
        let neg = val < 0;
        let scaled = val
            .unsigned_abs()
            .checked_mul(factor)
            .ok_or_else(|| err_overflow("DECIMAL128 rescale overflow"))?;
        signed_from_abs(scaled, neg)
    } else {
        let diff = (from_scale - to_scale) as usize;
        let Some(&div) = POW10_U128.get(diff) else {
            return Ok(0);
        };
        let neg = val < 0;
        let rounded = div_round_half_up_u128(val.unsigned_abs(), div)?;
        signed_from_abs(rounded, neg)
    }
}

pub fn parse_decimal_parts(s: &str) -> Result<(u128, u8, bool)> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ZenonError::InvalidArg("empty decimal string".into()));
    }
    let bytes = trimmed.as_bytes();
    let (neg, mut idx) = match bytes[0] {
        b'-' => (true, 1usize),
        b'+' => (false, 1usize),
        _ => (false, 0usize),
    };
    if idx >= bytes.len() {
        return Err(ZenonError::InvalidArg(format!("invalid decimal '{s}'")));
    }
    let mut acc = 0u128;
    let mut scale = 0u8;
    let mut seen_dot = false;
    let mut seen_digit = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        idx += 1;
        if b == b'.' {
            if seen_dot {
                return Err(ZenonError::InvalidArg(format!("invalid decimal '{s}'")));
            }
            seen_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(ZenonError::InvalidArg(format!("invalid decimal '{s}'")));
        }
        seen_digit = true;
        let d = (b - b'0') as u128;
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or_else(|| ZenonError::NumericOverflow(format!("decimal literal '{s}' overflow")))?;
        if seen_dot {
            scale = scale
                .checked_add(1)
                .ok_or_else(|| ZenonError::NumericOverflow("decimal scale overflow".into()))?;
        }
    }
    if !seen_digit {
        return Err(ZenonError::InvalidArg(format!("invalid decimal '{s}'")));
    }
    Ok((acc, scale, neg && acc != 0))
}

pub fn parse_decimal64(s: &str, target_scale: u8) -> Result<i64> {
    validate_dec64_scale(target_scale)?;
    let (abs, raw_scale, neg) = parse_decimal_parts(s)?;
    let v128 = signed_from_abs(abs, neg)?;
    let scaled = rescale_i128(v128, raw_scale, target_scale)?;
    i64::try_from(scaled)
        .map_err(|_| ZenonError::NumericOverflow(format!("value '{s}' overflows DECIMAL64({target_scale})")))
}

pub fn parse_decimal128(s: &str, target_scale: u8) -> Result<i128> {
    validate_dec128_scale(target_scale)?;
    let (abs, raw_scale, neg) = parse_decimal_parts(s)?;
    let v128 = signed_from_abs(abs, neg)?;
    rescale_i128(v128, raw_scale, target_scale)
}

pub fn format_decimal_abs(abs: u128, scale: u8, neg: bool) -> String {
    let digits = abs.to_string();
    let s = scale as usize;
    if s == 0 {
        return if neg && abs != 0 {
            format!("-{digits}")
        } else {
            digits
        };
    }
    let mut out = String::with_capacity(digits.len() + s + 3);
    if neg && abs != 0 {
        out.push('-');
    }
    if digits.len() <= s {
        out.push_str("0.");
        for _ in 0..(s - digits.len()) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let split = digits.len() - s;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    }
    out
}

#[inline]
pub fn format_decimal64(val: i64, scale: u8) -> String {
    format_decimal_abs(val.unsigned_abs() as u128, scale, val < 0)
}

#[inline]
pub fn format_decimal128(val: i128, scale: u8) -> String {
    format_decimal_abs(val.unsigned_abs(), scale, val < 0)
}

#[inline]
pub fn dec_cmp(a: i128, sa: u8, b: i128, sb: u8) -> Ordering {
    let sa = sa.min(MAX_DEC128_SCALE);
    let sb = sb.min(MAX_DEC128_SCALE);
    if sa == sb {
        return a.cmp(&b);
    }
    let da = POW10_U128[sa as usize];
    let db = POW10_U128[sb as usize];
    if da == 0 || db == 0 {
        return Ordering::Equal;
    }
    let a_neg = a < 0;
    let b_neg = b < 0;
    if a_neg != b_neg {
        return if a_neg {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let a_abs = a.unsigned_abs();
    let b_abs = b.unsigned_abs();
    let ai = a_abs / da;
    let bi = b_abs / db;
    let ord = match ai.cmp(&bi) {
        Ordering::Equal => {
            let af = a_abs % da;
            let bf = b_abs % db;
            if sa > sb {
                let mult = POW10_U128[(sa - sb) as usize];
                af.cmp(&(bf * mult))
            } else {
                let mult = POW10_U128[(sb - sa) as usize];
                (af * mult).cmp(&bf)
            }
        }
        other => other,
    };
    if a_neg { ord.reverse() } else { ord }
}

pub fn dec64_add(a: i64, sa: u8, b: i64, sb: u8) -> Result<(i64, u8)> {
    let scale = sa.max(sb);
    let aa = rescale_i64(a, sa, scale)?;
    let bb = rescale_i64(b, sb, scale)?;
    let sum = aa
        .checked_add(bb)
        .ok_or_else(|| err_overflow("DECIMAL64 addition overflow"))?;
    Ok((sum, scale))
}

pub fn dec64_sub(a: i64, sa: u8, b: i64, sb: u8) -> Result<(i64, u8)> {
    let scale = sa.max(sb);
    let aa = rescale_i64(a, sa, scale)?;
    let bb = rescale_i64(b, sb, scale)?;
    let diff = aa
        .checked_sub(bb)
        .ok_or_else(|| err_overflow("DECIMAL64 subtraction overflow"))?;
    Ok((diff, scale))
}

#[inline(never)]
pub fn dec64_mul(a: i64, sa: u8, b: i64, sb: u8) -> Result<(i64, u8)> {
    let out_scale = sa.max(sb);
    let drop_scale = sa.min(sb) as usize;
    let Some(&div) = POW10_U128.get(drop_scale) else {
        return Err(err_overflow("DECIMAL64 multiplication scale overflow"));
    };
    let prod = (a as i128) * (b as i128);
    let neg = prod < 0;
    let abs = prod.unsigned_abs();
    let rounded = div_round_half_up_u128(abs, div)?;
    let signed = signed_from_abs(rounded, neg)?;
    let narrowed =
        i64::try_from(signed).map_err(|_| err_overflow("DECIMAL64 multiplication overflow"))?;
    Ok((narrowed, out_scale))
}

#[inline(never)]
pub fn dec64_div(a: i64, sa: u8, b: i64, sb: u8) -> Result<(i64, u8)> {
    if b == 0 {
        return Err(err_div_zero("DECIMAL64 division by zero"));
    }
    let out_scale = sa.max(sb);
    let shift = (out_scale as usize) + (sb as usize) - (sa as usize);
    let Some(&factor) = POW10_U128.get(shift) else {
        return if a == 0 {
            Ok((0, out_scale))
        } else {
            Err(err_overflow("DECIMAL64 division overflow"))
        };
    };
    let neg = (a < 0) ^ (b < 0);
    let a_abs = a.unsigned_abs() as u128;
    let b_abs = b.unsigned_abs() as u128;
    let num = a_abs
        .checked_mul(factor)
        .ok_or_else(|| err_overflow("DECIMAL64 division overflow"))?;
    let rounded = div_round_half_up_u128(num, b_abs)?;
    let signed = signed_from_abs(rounded, neg)?;
    let narrowed =
        i64::try_from(signed).map_err(|_| err_overflow("DECIMAL64 division overflow"))?;
    Ok((narrowed, out_scale))
}

pub fn dec128_add(a: i128, sa: u8, b: i128, sb: u8) -> Result<(i128, u8)> {
    let scale = sa.max(sb);
    let aa = rescale_i128(a, sa, scale)?;
    let bb = rescale_i128(b, sb, scale)?;
    let sum = aa
        .checked_add(bb)
        .ok_or_else(|| err_overflow("DECIMAL128 addition overflow"))?;
    Ok((sum, scale))
}

pub fn dec128_sub(a: i128, sa: u8, b: i128, sb: u8) -> Result<(i128, u8)> {
    let scale = sa.max(sb);
    let aa = rescale_i128(a, sa, scale)?;
    let bb = rescale_i128(b, sb, scale)?;
    let diff = aa
        .checked_sub(bb)
        .ok_or_else(|| err_overflow("DECIMAL128 subtraction overflow"))?;
    Ok((diff, scale))
}

#[inline(never)]
pub fn dec128_mul(a: i128, sa: u8, b: i128, sb: u8) -> Result<(i128, u8)> {
    let out_scale = sa.max(sb);
    let drop_scale = sa.min(sb) as usize;
    let Some(&div) = POW10_U128.get(drop_scale) else {
        return Err(err_overflow("DECIMAL128 multiplication scale overflow"));
    };
    let neg = (a < 0) ^ (b < 0);
    let (lo, hi) = mul_u128_wide(a.unsigned_abs(), b.unsigned_abs());
    let (mut q, rem) = div_rem_u256_by_u128(lo, hi, div)
        .ok_or_else(|| err_overflow("DECIMAL128 multiplication overflow"))?;
    if rem >= (div >> 1) + (div & 1) {
        q = q
            .checked_add(1)
            .ok_or_else(|| err_overflow("DECIMAL128 multiplication overflow"))?;
    }
    Ok((signed_from_abs(q, neg)?, out_scale))
}

#[inline(never)]
pub fn dec128_div(a: i128, sa: u8, b: i128, sb: u8) -> Result<(i128, u8)> {
    if b == 0 {
        return Err(err_div_zero("DECIMAL128 division by zero"));
    }
    let out_scale = sa.max(sb);
    let shift = (out_scale as usize) + (sb as usize) - (sa as usize);
    let Some(&factor) = POW10_U128.get(shift) else {
        return if a == 0 {
            Ok((0, out_scale))
        } else {
            Err(err_overflow("DECIMAL128 division overflow"))
        };
    };
    let neg = (a < 0) ^ (b < 0);
    let a_abs = a.unsigned_abs();
    let b_abs = b.unsigned_abs();
    let (lo, hi) = mul_u128_wide(a_abs, factor);
    let (mut q, rem) = div_rem_u256_by_u128(lo, hi, b_abs)
        .ok_or_else(|| err_overflow("DECIMAL128 division overflow"))?;
    if rem >= (b_abs >> 1) + (b_abs & 1) {
        q = q
            .checked_add(1)
            .ok_or_else(|| err_overflow("DECIMAL128 division overflow"))?;
    }
    Ok((signed_from_abs(q, neg)?, out_scale))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_exact_arith_and_u256() {
        let a = parse_decimal64("0.10", 2).unwrap();
        let b = parse_decimal64("0.20", 2).unwrap();
        let (sum, s) = dec64_add(a, 2, b, 2).unwrap();
        assert_eq!(format_decimal64(sum, s), "0.30");

        let (m, ms) = dec64_mul(
            parse_decimal64("12345.67", 2).unwrap(),
            2,
            parse_decimal64("1.085", 3).unwrap(),
            3,
        )
        .unwrap();
        assert_eq!(format_decimal64(m, ms), "13395.052");

        let x = parse_decimal128("1000000000.000000000000000001", 18).unwrap();
        let y = parse_decimal128("2.500000000000000000", 18).unwrap();
        let (p, ps) = dec128_mul(x, 18, y, 18).unwrap();
        assert_eq!(format_decimal128(p, ps), "2500000000.000000000000000003");

        let (q, qs) = dec128_div(p, ps, y, 18).unwrap();
        assert_eq!(format_decimal128(q, qs), "1000000000.000000000000000001");

        assert_eq!(
            dec_cmp(
                parse_decimal128("100000000000000000000000000000000000", 0).unwrap(),
                0,
                parse_decimal128("0.000000000000000000000000000000000001", 36).unwrap(),
                36,
            ),
            Ordering::Greater
        );
        assert!(matches!(
            dec64_div(100, 2, 0, 2),
            Err(ZenonError::DivisionByZero(_))
        ));
        assert!(matches!(
            dec64_add(i64::MAX, 2, 1, 2),
            Err(ZenonError::NumericOverflow(_))
        ));
        assert_eq!(
            format_decimal64(i64::MIN, 2),
            "-92233720368547758.08"
        );
    }
}
