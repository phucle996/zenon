pub const VOCAB_LUT_LEN: usize = 128;
pub const KEYWORD_COUNT: usize = 119;

pub const KW_CLASS_DML: u8 = 1 << 0;
pub const KW_CLASS_DDL: u8 = 1 << 1;
pub const KW_CLASS_TYPE: u8 = 1 << 2;
pub const KW_CLASS_AUTO_ID: u8 = 1 << 3;
pub const KW_CLASS_TX: u8 = 1 << 4;
pub const KW_CLASS_CLAUSE: u8 = 1 << 5;
pub const KW_CLASS_AGG: u8 = 1 << 6;
pub const KW_CLASS_ADMIN: u8 = 1 << 7;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeywordId {
    Invalid = 0,
    Select = 1,
    From = 2,
    Where = 3,
    Insert = 4,
    Into = 5,
    Values = 6,
    Update = 7,
    Set = 8,
    Delete = 9,
    With = 10,
    As = 11,
    Returning = 12,
    Conflict = 13,
    Do = 14,
    Nothing = 15,
    Distinct = 16,
    Join = 17,
    Inner = 18,
    Left = 19,
    Outer = 20,
    On = 21,
    Group = 22,
    By = 23,
    Having = 24,
    Order = 25,
    Asc = 26,
    Desc = 27,
    Nulls = 28,
    First = 29,
    Last = 30,
    Limit = 31,
    Offset = 32,
    And = 33,
    Or = 34,
    Not = 35,
    Is = 36,
    Null = 37,
    True = 38,
    False = 39,
    In = 40,
    Between = 41,
    Like = 42,
    Case = 43,
    When = 44,
    Then = 45,
    Else = 46,
    End = 47,
    Cast = 48,
    If = 49,
    Exists = 50,
    Default = 51,
    Create = 52,
    Drop = 53,
    Alter = 54,
    Table = 55,
    Index = 56,
    Primary = 57,
    Key = 58,
    BigSerial = 59,
    Snowflake = 60,
    Uuid7 = 61,
    Uuid4 = 62,
    Ulid = 63,
    Serial = 64,
    Uuid = 65,
    Count = 66,
    Sum = 67,
    Min = 68,
    Max = 69,
    Avg = 70,
    Unique = 71,
    Local = 72,
    Partition = 73,
    Hash = 74,
    Buckets = 75,
    Range = 76,
    Materialized = 77,
    Rollup = 78,
    Explain = 79,
    Analyze = 80,
    Copy = 81,
    Stdin = 82,
    Stdout = 83,
    To = 84,
    Begin = 85,
    Commit = 86,
    Rollback = 87,
    Transaction = 88,
    Work = 89,
    Isolation = 90,
    Level = 91,
    Serializable = 92,
    Repeatable = 93,
    Read = 94,
    Committed = 95,
    Uncommitted = 96,
    Session = 97,
    Show = 98,
    Use = 99,
    Global = 100,
    Tenant = 101,
    Role = 102,
    User = 103,
    Password = 104,
    Permissions = 105,
    Grant = 106,
    Revoke = 107,
    Namespace = 108,
    Namespaces = 109,
    Snapshot = 110,
    Snapshots = 111,
    Clone = 112,
    Backup = 113,
    Profile = 114,
    MaxRamMb = 115,
    MaxDiskMb = 116,
    MaxConns = 117,
    Right = 118,
    Perf = 119,
}

const KEYWORD_DEFS: [(&str, KeywordId, u8); KEYWORD_COUNT] = [
    ("ALTER", KeywordId::Alter, KW_CLASS_DDL),
    ("ANALYZE", KeywordId::Analyze, KW_CLASS_CLAUSE),
    ("AND", KeywordId::And, KW_CLASS_CLAUSE),
    ("AS", KeywordId::As, KW_CLASS_CLAUSE),
    ("ASC", KeywordId::Asc, KW_CLASS_CLAUSE),
    ("AVG", KeywordId::Avg, KW_CLASS_AGG),
    ("BACKUP", KeywordId::Backup, KW_CLASS_ADMIN),
    ("BEGIN", KeywordId::Begin, KW_CLASS_TX),
    ("BETWEEN", KeywordId::Between, KW_CLASS_CLAUSE),
    (
        "BIGSERIAL",
        KeywordId::BigSerial,
        KW_CLASS_TYPE | KW_CLASS_AUTO_ID,
    ),
    ("BUCKETS", KeywordId::Buckets, KW_CLASS_DDL),
    ("BY", KeywordId::By, KW_CLASS_CLAUSE),
    ("CASE", KeywordId::Case, KW_CLASS_CLAUSE),
    ("CAST", KeywordId::Cast, KW_CLASS_CLAUSE),
    ("CLONE", KeywordId::Clone, KW_CLASS_ADMIN),
    ("COMMIT", KeywordId::Commit, KW_CLASS_TX),
    ("COMMITTED", KeywordId::Committed, KW_CLASS_TX),
    (
        "CONFLICT",
        KeywordId::Conflict,
        KW_CLASS_DML | KW_CLASS_CLAUSE,
    ),
    ("COPY", KeywordId::Copy, KW_CLASS_DML),
    ("COUNT", KeywordId::Count, KW_CLASS_AGG),
    ("CREATE", KeywordId::Create, KW_CLASS_DDL),
    (
        "DEFAULT",
        KeywordId::Default,
        KW_CLASS_CLAUSE | KW_CLASS_DDL,
    ),
    ("DELETE", KeywordId::Delete, KW_CLASS_DML),
    ("DESC", KeywordId::Desc, KW_CLASS_CLAUSE),
    ("DISTINCT", KeywordId::Distinct, KW_CLASS_CLAUSE),
    ("DO", KeywordId::Do, KW_CLASS_DML | KW_CLASS_CLAUSE),
    ("DROP", KeywordId::Drop, KW_CLASS_DDL),
    ("ELSE", KeywordId::Else, KW_CLASS_CLAUSE),
    ("END", KeywordId::End, KW_CLASS_CLAUSE),
    ("EXISTS", KeywordId::Exists, KW_CLASS_CLAUSE),
    ("EXPLAIN", KeywordId::Explain, KW_CLASS_CLAUSE),
    ("FALSE", KeywordId::False, KW_CLASS_CLAUSE),
    ("FIRST", KeywordId::First, KW_CLASS_CLAUSE),
    ("FROM", KeywordId::From, KW_CLASS_CLAUSE),
    ("GLOBAL", KeywordId::Global, KW_CLASS_ADMIN),
    ("GRANT", KeywordId::Grant, KW_CLASS_ADMIN),
    ("GROUP", KeywordId::Group, KW_CLASS_CLAUSE),
    ("HASH", KeywordId::Hash, KW_CLASS_DDL),
    ("HAVING", KeywordId::Having, KW_CLASS_CLAUSE),
    ("IF", KeywordId::If, KW_CLASS_CLAUSE),
    ("IN", KeywordId::In, KW_CLASS_CLAUSE),
    ("INDEX", KeywordId::Index, KW_CLASS_DDL),
    ("INNER", KeywordId::Inner, KW_CLASS_CLAUSE),
    ("INSERT", KeywordId::Insert, KW_CLASS_DML),
    ("INTO", KeywordId::Into, KW_CLASS_DML | KW_CLASS_CLAUSE),
    ("IS", KeywordId::Is, KW_CLASS_CLAUSE),
    ("ISOLATION", KeywordId::Isolation, KW_CLASS_TX),
    ("JOIN", KeywordId::Join, KW_CLASS_CLAUSE),
    ("KEY", KeywordId::Key, KW_CLASS_DDL),
    ("LAST", KeywordId::Last, KW_CLASS_CLAUSE),
    ("LEFT", KeywordId::Left, KW_CLASS_CLAUSE),
    ("LEVEL", KeywordId::Level, KW_CLASS_TX),
    ("LIKE", KeywordId::Like, KW_CLASS_CLAUSE),
    ("LIMIT", KeywordId::Limit, KW_CLASS_CLAUSE),
    ("LOCAL", KeywordId::Local, KW_CLASS_DDL | KW_CLASS_TX),
    ("MATERIALIZED", KeywordId::Materialized, KW_CLASS_DDL),
    ("MAX", KeywordId::Max, KW_CLASS_AGG),
    ("MAX_CONNS", KeywordId::MaxConns, KW_CLASS_ADMIN),
    ("MAX_DISK_MB", KeywordId::MaxDiskMb, KW_CLASS_ADMIN),
    ("MAX_RAM_MB", KeywordId::MaxRamMb, KW_CLASS_ADMIN),
    ("MIN", KeywordId::Min, KW_CLASS_AGG),
    (
        "NAMESPACE",
        KeywordId::Namespace,
        KW_CLASS_ADMIN | KW_CLASS_DDL,
    ),
    ("NAMESPACES", KeywordId::Namespaces, KW_CLASS_ADMIN),
    ("NOT", KeywordId::Not, KW_CLASS_CLAUSE),
    (
        "NOTHING",
        KeywordId::Nothing,
        KW_CLASS_DML | KW_CLASS_CLAUSE,
    ),
    ("NULL", KeywordId::Null, KW_CLASS_CLAUSE),
    ("NULLS", KeywordId::Nulls, KW_CLASS_CLAUSE),
    ("OFFSET", KeywordId::Offset, KW_CLASS_CLAUSE),
    ("ON", KeywordId::On, KW_CLASS_CLAUSE),
    ("OR", KeywordId::Or, KW_CLASS_CLAUSE),
    ("ORDER", KeywordId::Order, KW_CLASS_CLAUSE),
    ("OUTER", KeywordId::Outer, KW_CLASS_CLAUSE),
    ("PARTITION", KeywordId::Partition, KW_CLASS_DDL),
    ("PASSWORD", KeywordId::Password, KW_CLASS_ADMIN),
    ("PERF", KeywordId::Perf, KW_CLASS_CLAUSE),
    ("PERMISSIONS", KeywordId::Permissions, KW_CLASS_ADMIN),
    ("PRIMARY", KeywordId::Primary, KW_CLASS_DDL),
    ("PROFILE", KeywordId::Profile, KW_CLASS_ADMIN),
    ("RANGE", KeywordId::Range, KW_CLASS_DDL),
    ("READ", KeywordId::Read, KW_CLASS_TX),
    ("REPEATABLE", KeywordId::Repeatable, KW_CLASS_TX),
    (
        "RETURNING",
        KeywordId::Returning,
        KW_CLASS_DML | KW_CLASS_CLAUSE,
    ),
    ("REVOKE", KeywordId::Revoke, KW_CLASS_ADMIN),
    ("RIGHT", KeywordId::Right, KW_CLASS_CLAUSE),
    ("ROLE", KeywordId::Role, KW_CLASS_ADMIN),
    ("ROLLBACK", KeywordId::Rollback, KW_CLASS_TX),
    ("ROLLUP", KeywordId::Rollup, KW_CLASS_DDL),
    ("SELECT", KeywordId::Select, KW_CLASS_DML | KW_CLASS_CLAUSE),
    (
        "SERIAL",
        KeywordId::Serial,
        KW_CLASS_TYPE | KW_CLASS_AUTO_ID,
    ),
    ("SERIALIZABLE", KeywordId::Serializable, KW_CLASS_TX),
    ("SESSION", KeywordId::Session, KW_CLASS_TX | KW_CLASS_ADMIN),
    ("SET", KeywordId::Set, KW_CLASS_DML | KW_CLASS_CLAUSE),
    ("SHOW", KeywordId::Show, KW_CLASS_ADMIN),
    (
        "SNAPSHOT",
        KeywordId::Snapshot,
        KW_CLASS_ADMIN | KW_CLASS_DDL,
    ),
    ("SNAPSHOTS", KeywordId::Snapshots, KW_CLASS_ADMIN),
    (
        "SNOWFLAKE",
        KeywordId::Snowflake,
        KW_CLASS_TYPE | KW_CLASS_AUTO_ID,
    ),
    ("STDIN", KeywordId::Stdin, KW_CLASS_DML),
    ("STDOUT", KeywordId::Stdout, KW_CLASS_DML),
    ("SUM", KeywordId::Sum, KW_CLASS_AGG),
    ("TABLE", KeywordId::Table, KW_CLASS_DDL),
    ("TENANT", KeywordId::Tenant, KW_CLASS_ADMIN),
    ("THEN", KeywordId::Then, KW_CLASS_CLAUSE),
    ("TO", KeywordId::To, KW_CLASS_CLAUSE),
    ("TRANSACTION", KeywordId::Transaction, KW_CLASS_TX),
    ("TRUE", KeywordId::True, KW_CLASS_CLAUSE),
    ("ULID", KeywordId::Ulid, KW_CLASS_TYPE | KW_CLASS_AUTO_ID),
    ("UNCOMMITTED", KeywordId::Uncommitted, KW_CLASS_TX),
    ("UNIQUE", KeywordId::Unique, KW_CLASS_DDL),
    ("UPDATE", KeywordId::Update, KW_CLASS_DML),
    ("USE", KeywordId::Use, KW_CLASS_ADMIN),
    ("USER", KeywordId::User, KW_CLASS_ADMIN),
    ("UUID", KeywordId::Uuid, KW_CLASS_TYPE),
    ("UUID4", KeywordId::Uuid4, KW_CLASS_TYPE | KW_CLASS_AUTO_ID),
    ("UUID7", KeywordId::Uuid7, KW_CLASS_TYPE | KW_CLASS_AUTO_ID),
    ("VALUES", KeywordId::Values, KW_CLASS_DML | KW_CLASS_CLAUSE),
    ("WHEN", KeywordId::When, KW_CLASS_CLAUSE),
    ("WHERE", KeywordId::Where, KW_CLASS_CLAUSE),
    ("WITH", KeywordId::With, KW_CLASS_DML | KW_CLASS_CLAUSE),
    ("WORK", KeywordId::Work, KW_CLASS_TX),
];

const fn bytes_lt(a: &[u8], b: &[u8]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0usize;
    while i < min_len {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

const fn build_entries() -> [(&'static [u8], KeywordId); KEYWORD_COUNT] {
    let mut out = [(b"".as_slice(), KeywordId::Invalid); KEYWORD_COUNT];
    let mut i = 0usize;
    while i < KEYWORD_COUNT {
        let (s, id, _) = KEYWORD_DEFS[i];
        let b = s.as_bytes();
        assert!(b.len() >= 2);
        assert!(b[0] >= b'A' && b[0] <= b'Z');
        if i > 0 {
            assert!(bytes_lt(KEYWORD_DEFS[i - 1].0.as_bytes(), b));
        }
        out[i] = (b, id);
        i += 1;
    }
    out
}

const fn build_bucket_lut() -> [(u8, u8); 26] {
    let mut buckets = [(0u8, 0u8); 26];
    let mut i = 0usize;
    while i < KEYWORD_COUNT {
        let letter = (KEYWORD_DEFS[i].0.as_bytes()[0] - b'A') as usize;
        if buckets[letter].1 == 0 {
            buckets[letter].0 = i as u8;
        }
        buckets[letter].1 += 1;
        i += 1;
    }
    buckets
}

const fn build_str_lut() -> [&'static str; VOCAB_LUT_LEN] {
    let mut lut = [""; VOCAB_LUT_LEN];
    let mut i = 0usize;
    while i < KEYWORD_COUNT {
        let (s, id, _) = KEYWORD_DEFS[i];
        let idx = id as usize;
        assert!(idx >= 1 && idx <= KEYWORD_COUNT);
        assert!(lut[idx].is_empty());
        lut[idx] = s;
        i += 1;
    }
    lut
}

const fn build_class_lut() -> [u8; VOCAB_LUT_LEN] {
    let mut lut = [0u8; VOCAB_LUT_LEN];
    let mut i = 0usize;
    while i < KEYWORD_COUNT {
        let (_, id, class) = KEYWORD_DEFS[i];
        assert!(class != 0);
        lut[id as usize] = class;
        i += 1;
    }
    lut
}

const fn build_max_keyword_len() -> usize {
    let mut max_len = 0usize;
    let mut i = 0usize;
    while i < KEYWORD_COUNT {
        let len = KEYWORD_DEFS[i].0.len();
        if len > max_len {
            max_len = len;
        }
        i += 1;
    }
    max_len
}

const KEYWORD_ENTRIES_ARR: [(&[u8], KeywordId); KEYWORD_COUNT] = build_entries();
const MAX_KEYWORD_LEN: usize = build_max_keyword_len();

pub const KEYWORD_ENTRIES: &[(&[u8], KeywordId)] = &KEYWORD_ENTRIES_ARR;
pub const KEYWORD_BUCKET_LUT: [(u8, u8); 26] = build_bucket_lut();
pub const KEYWORD_STR_LUT: [&str; VOCAB_LUT_LEN] = build_str_lut();
pub const KEYWORD_CLASS_LUT: [u8; VOCAB_LUT_LEN] = build_class_lut();

#[inline(always)]
pub const fn keyword_class(kw: KeywordId) -> u8 {
    KEYWORD_CLASS_LUT[kw as usize]
}

#[inline(always)]
pub const fn keyword_str(kw: KeywordId) -> &'static str {
    KEYWORD_STR_LUT[kw as usize]
}

#[inline(never)]
pub fn lookup_keyword_lut_asm(raw: &[u8]) -> Option<KeywordId> {
    let len = raw.len();
    if !(2..=MAX_KEYWORD_LEN).contains(&len) {
        return None;
    }
    let &b0 = raw.first()?;
    let first = (b0 | 0x20).wrapping_sub(b'a');
    let &(start, count) = KEYWORD_BUCKET_LUT.get(first as usize)?;
    let bucket = KEYWORD_ENTRIES.get(start as usize..(start as usize + count as usize))?;
    for &(kw_bytes, kw_id) in bucket {
        if kw_bytes.len() == len
            && raw
                .iter()
                .zip(kw_bytes.iter())
                .all(|(&a, &b)| a.to_ascii_uppercase() == b)
        {
            return Some(kw_id);
        }
    }
    None
}

#[inline(always)]
const fn splitmix64_mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline(always)]
pub const fn fast_hash_u64(x: u64) -> u64 {
    splitmix64_mix(x)
}

#[inline(never)]
pub fn fast_hash_u64_asm(x: u64) -> u64 {
    fast_hash_u64(x)
}

#[inline(always)]
pub const fn fast_range(hash: u64, buckets: u64) -> u64 {
    (((hash as u128).wrapping_mul(buckets as u128)) >> 64) as u64
}

#[inline(never)]
pub fn fast_range_asm(hash: u64, buckets: u64) -> u64 {
    fast_range(hash, buckets)
}

#[inline(always)]
pub fn fast_hash_bytes(data: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(target_feature = "sse4.2")]
        {
            // SAFETY: target_feature = "sse4.2" is enabled at compile time.
            return unsafe { fast_hash_bytes_sse42(data) };
        }
        #[cfg(not(target_feature = "sse4.2"))]
        {
            if std::arch::is_x86_feature_detected!("sse4.2") {
                // SAFETY: runtime detection confirmed SSE4.2 availability.
                return unsafe { fast_hash_bytes_sse42(data) };
            }
            fast_hash_bytes_software(data)
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        fast_hash_bytes_software(data)
    }
}

#[inline(never)]
pub fn fast_hash_bytes_asm(data: &[u8]) -> u64 {
    fast_hash_bytes(data)
}

#[cfg(target_arch = "x86_64")]
#[inline]
#[target_feature(enable = "sse4.2")]
unsafe fn fast_hash_bytes_sse42(data: &[u8]) -> u64 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
    let len = data.len() as u64;
    let mut h1 = len ^ GOLDEN;
    let mut h2 = len.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ 0x517C_C1B7_2722_0A95;

    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        h1 = _mm_crc32_u64(h1, word);
        h2 = _mm_crc32_u64(h2, word.wrapping_mul(GOLDEN));
    }

    let mut c1 = h1 as u32;
    let mut c2 = h2 as u32;
    for &b in remainder {
        c1 = _mm_crc32_u8(c1, b);
        c2 = _mm_crc32_u8(c2, b.wrapping_mul(0x9E) ^ 0xA5);
    }

    let combined = ((c1 as u64) << 32) | (c2 as u64);
    splitmix64_mix(combined.wrapping_mul(GOLDEN) ^ len)
}

#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]
fn fast_hash_bytes_software(data: &[u8]) -> u64 {
    const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
    let len = data.len() as u64;
    let c1 = crate::crc32c_append(len as u32, data);
    let mut h2 = len.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ 0x517C_C1B7_2722_0A95;

    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        h2 = (h2.rotate_left(5) ^ word).wrapping_mul(GOLDEN);
    }
    for &b in remainder {
        h2 = (h2.rotate_left(5) ^ (b as u64)).wrapping_mul(GOLDEN);
    }

    let combined = ((c1 as u64) << 32) ^ h2;
    splitmix64_mix(combined.wrapping_mul(GOLDEN) ^ len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vocab_lut_bijection_and_classes() {
        assert_eq!(KEYWORD_ENTRIES.len(), KEYWORD_COUNT);
        assert_eq!(KEYWORD_STR_LUT[KeywordId::Invalid as usize], "");
        assert_eq!(KEYWORD_CLASS_LUT[KeywordId::Invalid as usize], 0);

        let mut covered = 0usize;
        for (letter_idx, &(start, count)) in KEYWORD_BUCKET_LUT.iter().enumerate() {
            let expected_first = b'A' + letter_idx as u8;
            let start = start as usize;
            let count = count as usize;
            assert!(start + count <= KEYWORD_ENTRIES.len());
            for &(kw_bytes, kw_id) in &KEYWORD_ENTRIES[start..start + count] {
                assert_eq!(kw_bytes[0], expected_first);
                assert_eq!(keyword_str(kw_id).as_bytes(), kw_bytes);
                assert_ne!(keyword_class(kw_id), 0);
            }
            covered += count;
        }
        assert_eq!(covered, KEYWORD_COUNT);

        for (id, &canonical) in KEYWORD_STR_LUT
            .iter()
            .enumerate()
            .take(KEYWORD_COUNT + 1)
            .skip(1)
        {
            assert!(!canonical.is_empty());

            let upper = lookup_keyword_lut_asm(canonical.as_bytes()).unwrap();
            assert_eq!(upper as usize, id);

            let lower_str = canonical.to_ascii_lowercase();
            assert_eq!(lookup_keyword_lut_asm(lower_str.as_bytes()), Some(upper));

            let mixed: Vec<u8> = canonical
                .bytes()
                .enumerate()
                .map(|(i, b)| {
                    if i % 2 == 1 {
                        b.to_ascii_lowercase()
                    } else {
                        b
                    }
                })
                .collect();
            assert_eq!(lookup_keyword_lut_asm(&mixed), Some(upper));
        }

        for unused in (KEYWORD_COUNT + 1)..VOCAB_LUT_LEN {
            assert_eq!(KEYWORD_STR_LUT[unused], "");
            assert_eq!(KEYWORD_CLASS_LUT[unused], 0);
        }

        for non_kw in [
            b"".as_slice(),
            b"a",
            b"select_",
            b"users",
            b"123",
            b"_select",
            b"materialized_view",
            b"\xffselect",
        ] {
            assert_eq!(lookup_keyword_lut_asm(non_kw), None);
        }

        assert_ne!(keyword_class(KeywordId::Select) & KW_CLASS_DML, 0);
        assert_ne!(keyword_class(KeywordId::Create) & KW_CLASS_DDL, 0);
        assert_ne!(keyword_class(KeywordId::Uuid) & KW_CLASS_TYPE, 0);
        assert_eq!(
            keyword_class(KeywordId::BigSerial),
            KW_CLASS_TYPE | KW_CLASS_AUTO_ID
        );
        assert_eq!(
            keyword_class(KeywordId::Snowflake),
            KW_CLASS_TYPE | KW_CLASS_AUTO_ID
        );
        assert_eq!(
            keyword_class(KeywordId::Uuid7),
            KW_CLASS_TYPE | KW_CLASS_AUTO_ID
        );
        assert_eq!(
            keyword_class(KeywordId::Uuid4),
            KW_CLASS_TYPE | KW_CLASS_AUTO_ID
        );
        assert_eq!(
            keyword_class(KeywordId::Ulid),
            KW_CLASS_TYPE | KW_CLASS_AUTO_ID
        );
        assert_ne!(keyword_class(KeywordId::Rollback) & KW_CLASS_TX, 0);
        assert_ne!(keyword_class(KeywordId::Where) & KW_CLASS_CLAUSE, 0);
        assert_ne!(keyword_class(KeywordId::Count) & KW_CLASS_AGG, 0);
        assert_ne!(keyword_class(KeywordId::Grant) & KW_CLASS_ADMIN, 0);
    }

    #[test]
    fn fast_hash_and_lemire_range() {
        for buckets in [3u64, 6, 12, 17, 100] {
            let mut seen = vec![false; buckets as usize];
            for i in 0u64..4096 {
                let h = fast_hash_u64_asm(i);
                let idx = fast_range_asm(h, buckets);
                assert!(idx < buckets);
                seen[idx as usize] = true;
            }
            assert!(seen.iter().all(|&hit| hit));
            assert!(fast_range_asm(u64::MAX, buckets) < buckets);
            assert_eq!(fast_range_asm(0, buckets), 0);
        }
        assert_eq!(fast_range_asm(u64::MAX, 0), 0);

        let mut u64_flips = 0u32;
        for i in 0u64..256 {
            let h0 = fast_hash_u64_asm(i);
            let h1 = fast_hash_u64_asm(i ^ 1);
            assert_ne!(h0, h1);
            u64_flips += (h0 ^ h1).count_ones();
        }
        let avg_u64_flips = u64_flips as f64 / 256.0;
        assert!(
            (24.0..=40.0).contains(&avg_u64_flips),
            "avg_u64_flips={avg_u64_flips}"
        );

        let mut byte_flips = 0u32;
        let samples = 256usize;
        for i in 0..samples {
            let mut a = [0u8; 24];
            a[..8].copy_from_slice(&(i as u64).to_le_bytes());
            a[8..16].copy_from_slice(b"zenon_kv");
            a[16..24].copy_from_slice(&((i as u64).wrapping_mul(31)).to_le_bytes());
            let mut b = a;
            b[i % 24] ^= 1 << (i % 8);
            let ha = fast_hash_bytes_asm(&a);
            let hb = fast_hash_bytes_asm(&b);
            assert_ne!(ha, hb);
            byte_flips += (ha ^ hb).count_ones();
        }
        let avg_byte_flips = byte_flips as f64 / samples as f64;
        assert!(
            (24.0..=40.0).contains(&avg_byte_flips),
            "avg_byte_flips={avg_byte_flips}"
        );

        assert_ne!(fast_hash_bytes_asm(b""), fast_hash_bytes_asm(b"\0"));
        assert_ne!(fast_hash_bytes_asm(b"abc"), fast_hash_bytes_asm(b"abd"));
        assert_eq!(
            fast_hash_bytes_asm(b"SELECT * FROM users"),
            fast_hash_bytes_asm(b"SELECT * FROM users")
        );
        let sw = fast_hash_bytes_software(b"SELECT * FROM users");
        assert_ne!(sw, fast_hash_bytes_software(b"SELECT * FROM userz"));
    }
}
