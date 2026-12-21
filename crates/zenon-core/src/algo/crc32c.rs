#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]
const POLY: u32 = 0x82F6_3B78;

#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]
const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]
static CRC32C_TABLE: [u32; 256] = make_table();

#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

#[inline]
pub fn crc32c_append(initial: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(target_feature = "sse4.2")]
        {
            // SAFETY: target_feature = "sse4.2" is guaranteed at compile time.
            return unsafe { crc32c_sse42(initial, data) };
        }
        #[cfg(not(target_feature = "sse4.2"))]
        {
            if std::arch::is_x86_feature_detected!("sse4.2") {
                // SAFETY: runtime feature check confirmed SSE4.2 support.
                return unsafe { crc32c_sse42(initial, data) };
            }
            crc32c_software(initial, data)
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        crc32c_software(initial, data)
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(initial: u32, data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    let mut crc = !initial as u64;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        crc = _mm_crc32_u64(crc, word);
    }
    let mut crc32 = crc as u32;
    for &b in remainder {
        crc32 = _mm_crc32_u8(crc32, b);
    }
    !crc32
}

#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]
fn crc32c_software(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let part = crc32c_append(0, b"12345");
        assert_eq!(crc32c_append(part, b"6789"), 0xE306_9283);
        assert_eq!(crc32c_software(0, b"123456789"), 0xE306_9283);
    }
}
