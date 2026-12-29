use zenon_core::{Value, encode_index_key_into, encode_index_range_bounds};

use super::*;

fn enc_composite(tenant: i64, ts: i64) -> (Vec<u8>, Vec<u8>) {
    let mut ik = Vec::with_capacity(18);
    let mut pk = Vec::with_capacity(10);
    encode_index_key_into(
        &[Value::Int64(tenant), Value::Int64(ts)],
        &[false, false],
        &mut ik,
    );
    encode_index_key_into(&[Value::Int64(ts)], &[false], &mut pk);
    (ik, pk)
}

#[test]
fn split_merge_height_growth_and_collapse() {
    let mut map = OrderedIndexMap::default();
    let n = 5000i64;
    for i in (0..n).rev() {
        let (ik, pk) = enc_composite(i / 200, i);
        map.insert(&ik, &pk);
    }
    assert_eq!(map.len(), n as usize);
    assert!(map.height() >= 3);
    let leaves_before = map.leaf_count();
    assert!(leaves_before > 64);

    let mut prev = Vec::new();
    let mut seen = 0usize;
    map.scan_range_pks(&[], None, false, |pk| {
        if seen > 0 {
            assert!(prev.as_slice() < pk);
        }
        seen += 1;
        prev.clear();
        prev.extend_from_slice(pk);
        true
    });
    assert_eq!(seen, n as usize);

    for i in 0..(n - 20) {
        let (ik, pk) = enc_composite(i / 200, i);
        map.remove(&ik, &pk);
    }
    assert_eq!(map.len(), 20);
    assert_eq!(map.height(), 1);
    assert_eq!(map.leaf_count(), 1);

    for i in (n - 20)..n {
        let (ik, pk) = enc_composite(i / 200, i);
        map.remove(&ik, &pk);
    }
    assert!(map.is_empty());
    assert_eq!(map.height(), 0);
    assert_eq!(map.leaf_count(), 0);
}

#[test]
fn prefix_shrink_on_out_of_prefix_insert() {
    let mut entries = Vec::new();
    for i in 10..40i64 {
        let (ik, pk) = enc_composite(7, i);
        entries.push(OrderedIndexEntry {
            idx_key: ik.into_boxed_slice(),
            pk_bytes: pk.into_boxed_slice(),
        });
    }
    let mut map = OrderedIndexMap::from_entries(entries);
    assert_eq!(map.height(), 1);
    let (k_low, p_low) = enc_composite(1, 5);
    let (k_high, p_high) = enc_composite(99, 50);
    map.insert(&k_low, &p_low);
    map.insert(&k_high, &p_high);
    assert_eq!(map.len(), 32);

    let mut pks = Vec::new();
    map.scan_range_pks(&[], None, false, |pk| {
        pks.push(pk.to_vec());
        true
    });
    assert_eq!(pks.len(), 32);
    assert_eq!(pks[0], p_low);
    assert_eq!(pks[31], p_high);
}

#[test]
fn cow_snapshot_isolation_across_splits_and_merges() {
    let mut entries = Vec::with_capacity(6000);
    for i in 0..6000i64 {
        let (ik, pk) = enc_composite(i / 100, i);
        entries.push(OrderedIndexEntry {
            idx_key: ik.into_boxed_slice(),
            pk_bytes: pk.into_boxed_slice(),
        });
    }
    let snap = OrderedIndexMap::from_entries(entries);
    let mut single_mut = snap.clone();
    let (k_one, p_one) = enc_composite(999, 99999);
    single_mut.insert(&k_one, &p_one);
    if let (Some(OrderedIndexNode::Internal(s_root)), Some(OrderedIndexNode::Internal(m_root))) =
        (snap.root.as_deref(), single_mut.root.as_deref())
    {
        assert!(Arc::ptr_eq(&s_root.children[0], &m_root.children[0]));
    }

    let mut mutated = snap.clone();

    for i in 6000..7000i64 {
        let (ik, pk) = enc_composite(i / 100, i);
        mutated.insert(&ik, &pk);
    }
    for i in 0..5900i64 {
        let (ik, pk) = enc_composite(i / 100, i);
        mutated.remove(&ik, &pk);
    }

    assert_eq!(snap.len(), 6000);
    assert_eq!(mutated.len(), 1100);
    let mut snap_count = 0usize;
    snap.scan_range_pks(&[], None, false, |_| {
        snap_count += 1;
        true
    });
    assert_eq!(snap_count, 6000);
}

#[test]
fn range_scan_forward_reverse_and_bounds() {
    let mut map = OrderedIndexMap::default();
    for i in 0..500i64 {
        let (ik, pk) = enc_composite(i / 50, i);
        map.insert(&ik, &pk);
    }
    let (lo, hi) = encode_index_range_bounds(
        &[Value::Int64(3)],
        Some(zenon_core::ColType::Int64),
        Some(&zenon_core::IndexRangeBound {
            value: Value::Int64(160),
            inclusive: true,
        }),
        Some(&zenon_core::IndexRangeBound {
            value: Value::Int64(175),
            inclusive: false,
        }),
        &[false, false],
    )
    .unwrap();

    let mut fwd = Vec::new();
    map.scan_range_pks(&lo, hi.as_deref(), false, |pk| {
        fwd.push(pk.to_vec());
        true
    });
    assert_eq!(fwd.len(), 15);

    let mut rev = Vec::new();
    map.scan_range_pks(&lo, hi.as_deref(), true, |pk| {
        rev.push(pk.to_vec());
        true
    });
    rev.reverse();
    assert_eq!(fwd, rev);

    let mut limited = Vec::new();
    map.scan_range_pks(&lo, hi.as_deref(), true, |pk| {
        limited.push(pk.to_vec());
        limited.len() < 4
    });
    assert_eq!(limited.len(), 4);
    assert_eq!(limited[0], fwd[14]);
    assert_eq!(limited[3], fwd[11]);

    let dup_key = enc_composite(42, 1000).0;
    for pk_i in 0..150i64 {
        let pk = enc_composite(0, pk_i).1;
        map.insert(&dup_key, &pk);
    }
    let dup_hi = zenon_core::next_prefix_bytes(&dup_key);
    let mut dup_fwd = Vec::new();
    map.scan_range_pks(&dup_key, dup_hi.as_deref(), false, |pk| {
        dup_fwd.push(pk.to_vec());
        true
    });
    let mut dup_rev = Vec::new();
    map.scan_range_pks(&dup_key, dup_hi.as_deref(), true, |pk| {
        dup_rev.push(pk.to_vec());
        true
    });
    dup_rev.reverse();
    assert_eq!(dup_fwd.len(), 150);
    assert_eq!(dup_fwd, dup_rev);
}
