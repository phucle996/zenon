use std::cmp::Ordering;

use zenon_core::{TxId, pack_be_u64_prefix};

use super::simd::{
    compare_prefix, extract_head_i32, lcp_len, scalar_lower_bound_16, simd_lower_bound_16,
};
use super::*;

#[test]
fn simd_head_bounds() {
    let mut heads = [i32::MAX; 16];
    for (i, slot) in heads.iter_mut().enumerate() {
        *slot = ((i as u32 * 100) ^ 0x8000_0000) as i32;
    }
    for len in 0..=16 {
        for probe in [0u32, 1, 100, 150, 700, 1500, 1600, u32::MAX] {
            let needle = (probe ^ 0x8000_0000) as i32;
            assert_eq!(
                simd_lower_bound_16(&heads, len, needle),
                scalar_lower_bound_16(&heads, len, needle)
            );
        }
    }
    let dup = [
        0,
        0,
        5,
        5,
        5,
        9,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
    ];
    assert_eq!(simd_lower_bound_16(&dup, 6, 5), 2);
    assert_eq!(simd_lower_bound_16(&dup, 6, 6), 5);
    assert_eq!(simd_lower_bound_16(&dup, 6, 0), 0);
    assert_eq!(simd_lower_bound_16(&dup, 6, -1), 0);
    assert_eq!(simd_lower_bound_16(&dup, 6, 10), 6);
}

#[test]
fn prefix_helpers() {
    assert_eq!(
        lcp_len(b"https://api.velda.dev/a", b"https://api.velda.dev/b"),
        22
    );
    assert_eq!(lcp_len(b"abc", b"abd"), 2);
    assert_eq!(lcp_len(b"abc", b"abc\0"), 3);
    let p_short = b"abc";
    assert_eq!(
        compare_prefix(b"ab", pack_be_u64_prefix(p_short), 3, p_short),
        Ordering::Less
    );
    assert_eq!(
        compare_prefix(b"abc", pack_be_u64_prefix(p_short), 3, p_short),
        Ordering::Equal
    );
    assert_eq!(
        compare_prefix(b"abcd", pack_be_u64_prefix(p_short), 3, p_short),
        Ordering::Equal
    );
    assert_eq!(
        compare_prefix(b"abd", pack_be_u64_prefix(p_short), 3, p_short),
        Ordering::Greater
    );
    assert!(extract_head_i32(b"abcd", 0) < extract_head_i32(b"abce", 0));
}

#[test]
fn flat_index_order_split_merge() {
    let mut tree = HotBTree::new();
    let mut undo = UndoLog::new();
    let snap = Snapshot {
        read_ts: TxId(10_000),
        active_txs: vec![],
    };

    for i in 0u64..1200 {
        let k = format!("https://api.velda.dev/v1/users/u_{i:06}").into_bytes();
        let v = format!("row_{i}").into_bytes();
        tree.put_version(&k, &v, TxId(i + 1), &mut undo).unwrap();
    }
    for i in (0u64..600).rev() {
        let k = format!("https://api.velda.dev/v1/admins/a_{i:06}").into_bytes();
        let v = format!("adm_{i}").into_bytes();
        tree.put_version(&k, &v, TxId(2000 + i), &mut undo).unwrap();
    }
    assert_eq!(tree.len(), 1800);

    let mut prev_k: Option<Vec<u8>> = None;
    let mut seen = 0usize;
    for (k, _, _) in tree.scan_raw() {
        if let Some(pk) = prev_k.as_deref() {
            assert!(pk < k);
        }
        prev_k = Some(k.to_vec());
        seen += 1;
    }
    assert_eq!(seen, 1800);

    let range = tree.scan_visible(
        Some(b"https://api.velda.dev/v1/users/u_000100"),
        Some(b"https://api.velda.dev/v1/users/u_000110"),
        &snap,
        &undo,
    );
    assert_eq!(range.len(), 10);
    assert_eq!(range[0].1, b"row_100");
    assert_eq!(range[9].1, b"row_109");

    let (split_key, right) = tree.split_at_mid().unwrap();
    assert_eq!(tree.len() + right.len(), 1800);
    assert!(tree.scan_raw().all(|(k, _, _)| k < split_key.as_slice()));
    assert!(right.scan_raw().all(|(k, _, _)| k >= split_key.as_slice()));

    tree.merge_from(right);
    assert_eq!(tree.len(), 1800);
    assert_eq!(
        tree.get_visible(b"https://api.velda.dev/v1/users/u_001199", &snap, &undo),
        Some(b"row_1199".as_slice())
    );
}

#[test]
fn memory_reclaim_abort_and_clear() {
    let mut tree = HotBTree::new();
    let mut undo = UndoLog::new();
    for i in 0u64..1000 {
        tree.write_intent(&i.to_be_bytes(), Some(&[0xAB; 48]), TxId(i + 1), &mut undo)
            .unwrap();
    }
    for i in 1u64..1000 {
        tree.resolve_intent_abort(&i.to_be_bytes(), TxId(i + 1), &undo)
            .unwrap();
    }
    let st = tree.memory_stats();
    assert_eq!(st.live_entries, 1);
    assert_eq!(st.empty_leaves, 0);
    assert_eq!(st.leaf_count, 1);
    assert_eq!(st.leaf_struct_bytes, 768);
    assert!(st.total_allocated_bytes < 4096);

    tree.clear();
    assert_eq!(tree.memory_stats().total_allocated_bytes, 0);
}
