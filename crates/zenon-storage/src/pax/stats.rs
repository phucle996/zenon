use serde::{Deserialize, Serialize};

fn default_min_bytes16() -> [u8; 16] {
    [0xFF; 16]
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ZoneMap {
    pub row_count: u32,
    pub null_count: u32,
    pub min_i64: i64,
    pub max_i64: i64,
    pub min_f64: f64,
    pub max_f64: f64,
    pub has_i64: bool,
    pub has_f64: bool,
    #[serde(default = "default_min_bytes16")]
    pub min_bytes16: [u8; 16],
    #[serde(default)]
    pub max_bytes16: [u8; 16],
    #[serde(default)]
    pub has_bytes16: bool,
}

impl Default for ZoneMap {
    fn default() -> Self {
        Self {
            row_count: 0,
            null_count: 0,
            min_i64: i64::MAX,
            max_i64: i64::MIN,
            min_f64: f64::INFINITY,
            max_f64: f64::NEG_INFINITY,
            has_i64: false,
            has_f64: false,
            min_bytes16: [0xFF; 16],
            max_bytes16: [0x00; 16],
            has_bytes16: false,
        }
    }
}

impl ZoneMap {
    #[inline(always)]
    pub fn record_i64(&mut self, v: i64) {
        self.row_count += 1;
        self.has_i64 = true;
        if v < self.min_i64 {
            self.min_i64 = v;
        }
        if v > self.max_i64 {
            self.max_i64 = v;
        }
    }

    #[inline(always)]
    pub fn record_f64(&mut self, v: f64) {
        self.row_count += 1;
        self.has_f64 = true;
        if v < self.min_f64 {
            self.min_f64 = v;
        }
        if v > self.max_f64 {
            self.max_f64 = v;
        }
    }

    #[inline(always)]
    pub fn record_bytes16(&mut self, v: [u8; 16]) {
        self.row_count += 1;
        self.has_bytes16 = true;
        if v < self.min_bytes16 {
            self.min_bytes16 = v;
        }
        if v > self.max_bytes16 {
            self.max_bytes16 = v;
        }
    }

    #[inline(always)]
    pub fn record_null(&mut self) {
        self.row_count += 1;
        self.null_count += 1;
    }

    #[inline(always)]
    pub fn may_match_eq_i64(&self, v: i64) -> bool {
        self.has_i64 && v >= self.min_i64 && v <= self.max_i64
    }

    #[inline(always)]
    pub fn may_match_gt_i64(&self, v: i64) -> bool {
        self.has_i64 && self.max_i64 > v
    }

    #[inline(always)]
    pub fn may_match_ge_i64(&self, v: i64) -> bool {
        self.has_i64 && self.max_i64 >= v
    }

    #[inline(always)]
    pub fn may_match_lt_i64(&self, v: i64) -> bool {
        self.has_i64 && self.min_i64 < v
    }

    #[inline(always)]
    pub fn may_match_le_i64(&self, v: i64) -> bool {
        self.has_i64 && self.min_i64 <= v
    }

    #[inline(always)]
    pub fn may_match_eq_bytes16(&self, v: [u8; 16]) -> bool {
        self.has_bytes16 && v >= self.min_bytes16 && v <= self.max_bytes16
    }

    #[inline(always)]
    pub fn may_match_gt_bytes16(&self, v: [u8; 16]) -> bool {
        self.has_bytes16 && self.max_bytes16 > v
    }

    #[inline(always)]
    pub fn may_match_ge_bytes16(&self, v: [u8; 16]) -> bool {
        self.has_bytes16 && self.max_bytes16 >= v
    }

    #[inline(always)]
    pub fn may_match_lt_bytes16(&self, v: [u8; 16]) -> bool {
        self.has_bytes16 && self.min_bytes16 < v
    }

    #[inline(always)]
    pub fn may_match_le_bytes16(&self, v: [u8; 16]) -> bool {
        self.has_bytes16 && self.min_bytes16 <= v
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PreAggregates {
    pub row_count: u64,
    pub null_count: u64,
    pub sum_i128: i128,
    pub sum_f64: f64,
    pub min_i64: i64,
    pub max_i64: i64,
    pub min_f64: f64,
    pub max_f64: f64,
    pub has_i64: bool,
    pub has_f64: bool,
}

impl Default for PreAggregates {
    fn default() -> Self {
        Self {
            row_count: 0,
            null_count: 0,
            sum_i128: 0,
            sum_f64: 0.0,
            min_i64: i64::MAX,
            max_i64: i64::MIN,
            min_f64: f64::INFINITY,
            max_f64: f64::NEG_INFINITY,
            has_i64: false,
            has_f64: false,
        }
    }
}

impl PreAggregates {
    #[inline(always)]
    pub fn add_i64(&mut self, v: i64) {
        self.row_count += 1;
        self.sum_i128 += v as i128;
        self.has_i64 = true;
        if v < self.min_i64 {
            self.min_i64 = v;
        }
        if v > self.max_i64 {
            self.max_i64 = v;
        }
    }

    #[inline(always)]
    pub fn add_f64(&mut self, v: f64) {
        self.row_count += 1;
        self.sum_f64 += v;
        self.has_f64 = true;
        if v < self.min_f64 {
            self.min_f64 = v;
        }
        if v > self.max_f64 {
            self.max_f64 = v;
        }
    }

    #[inline(always)]
    pub fn add_null(&mut self) {
        self.row_count += 1;
        self.null_count += 1;
    }

    #[inline(always)]
    pub fn merge(&mut self, other: &Self) {
        self.row_count += other.row_count;
        self.null_count += other.null_count;
        self.sum_i128 += other.sum_i128;
        self.sum_f64 += other.sum_f64;
        if other.has_i64 {
            self.has_i64 = true;
            self.min_i64 = self.min_i64.min(other.min_i64);
            self.max_i64 = self.max_i64.max(other.max_i64);
        }
        if other.has_f64 {
            self.has_f64 = true;
            self.min_f64 = self.min_f64.min(other.min_f64);
            self.max_f64 = self.max_f64.max(other.max_f64);
        }
    }
}

#[repr(align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BloomFilter64 {
    pub words: [u64; 8],
}

impl BloomFilter64 {
    #[inline(always)]
    pub fn insert_u64(&mut self, key: u64) {
        let h1 = splitmix64(key);
        let h2 = splitmix64(h1);
        for i in 0..3u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2))) & 511;
            self.words[(bit >> 6) as usize] |= 1u64 << (bit & 63);
        }
    }

    #[inline(always)]
    pub fn may_contain_u64(&self, key: u64) -> bool {
        let h1 = splitmix64(key);
        let h2 = splitmix64(h1);
        for i in 0..3u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2))) & 511;
            if (self.words[(bit >> 6) as usize] & (1u64 << (bit & 63))) == 0 {
                return false;
            }
        }
        true
    }

    #[inline(always)]
    pub fn insert_bytes16(&mut self, key: &[u8; 16]) {
        self.insert_u64(hash_bytes16_u64(key));
    }

    #[inline(always)]
    pub fn may_contain_bytes16(&self, key: &[u8; 16]) -> bool {
        self.may_contain_u64(hash_bytes16_u64(key))
    }
}

#[inline(always)]
fn hash_bytes16_u64(key: &[u8; 16]) -> u64 {
    let lo = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let hi = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);
    splitmix64(lo) ^ splitmix64(hi.wrapping_add(0x517c_c1b7_2722_0a95))
}

#[inline(always)]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proves Cold-PAX ZoneMap pruning bounds and 64-byte BloomFilter64 zero-false-negative contract.
    #[test]
    fn stats_and_bloom() {
        let mut zm = ZoneMap::default();
        zm.record_i64(10);
        zm.record_i64(50);
        assert!(zm.may_match_eq_i64(25));
        assert!(!zm.may_match_eq_i64(9));

        let mut bf = BloomFilter64::default();
        bf.insert_u64(42);
        assert!(bf.may_contain_u64(42));

        let a = [0x01; 16];
        let b = [0x02; 16];
        let c = [0x03; 16];
        zm.record_bytes16(a);
        zm.record_bytes16(c);
        assert!(zm.may_match_eq_bytes16(b));
        assert!(!zm.may_match_eq_bytes16([0x04; 16]));
        bf.insert_bytes16(&a);
        assert!(bf.may_contain_bytes16(&a));
    }
}
