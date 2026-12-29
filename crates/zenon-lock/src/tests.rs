use zenon_core::{
    LockOwner, NamespaceId, ProducerId, RowLockMode, RowLockPolicy, TableId, TxId,
};

use crate::*;

/// Verifies row lock modes, NoWait/SkipLocked conflict policies, RowLockBits sync,
/// and Snapshot Isolation SerializationFailure wakeup when a row is modified.
#[test]
fn row_modes_si_wakeup() {
    let mut lm = LockManager::new();
    let ns = NamespaceId(1);
    let tx1 = LockOwner::Tx(TxId(1));
    let tx2 = LockOwner::Tx(TxId(2));
    let pk = b"k1";

    let r1 = lm.acquire_row(RowLockReq {
        ns_id: ns,
        table_id: TableId(10),
        pk,
        owner: tx1,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 100,
        timeout_ms: 5_000,
    });
    assert!(matches!(
        r1,
        LockAcquireOutcome::Acquired {
            row_bits: Some(RowLockBits {
                locked_ex: true,
                locked_sh: false,
                has_waiters: false
            }),
            ..
        }
    ));

    assert_eq!(
        lm.acquire_row(RowLockReq {
            ns_id: ns,
            table_id: TableId(10),
            pk,
            owner: tx2,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::NoWait,
            now_ns: 100,
            timeout_ms: 0,
        }),
        LockAcquireOutcome::Conflict
    );
    assert_eq!(
        lm.acquire_row(RowLockReq {
            ns_id: ns,
            table_id: TableId(10),
            pk,
            owner: tx2,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::SkipLocked,
            now_ns: 100,
            timeout_ms: 0,
        }),
        LockAcquireOutcome::Skipped
    );

    let q = lm.acquire_row(RowLockReq {
        ns_id: ns,
        table_id: TableId(10),
        pk,
        owner: tx2,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 100,
        timeout_ms: 5_000,
    });
    assert!(matches!(
        q,
        LockAcquireOutcome::Queued {
            row_bits: Some(RowLockBits {
                locked_ex: true,
                has_waiters: true,
                ..
            }),
            ..
        }
    ));

    let modified = [(TableId(10), pk.to_vec())];
    let rel = lm.release_owner(tx1, &modified);
    assert_eq!(rel.wakeups.len(), 1);
    assert_eq!(rel.wakeups[0].kind, LockWakeupKind::SerializationFailure);
    assert_eq!(rel.row_updates[0].bits, RowLockBits::default());
    assert!(lm.is_empty());
}

/// Verifies UUID 16-byte u128 inline PKs and >16-byte arena PKs have exact key matching
/// with zero cross-key collision across LUT growth and shrink cycles.
#[test]
fn uuid_and_long_pk_lut_scale() {
    let mut lm = LockManager::new();
    let ns = NamespaceId(3);
    let tx1 = LockOwner::Tx(TxId(10));
    let tx2 = LockOwner::Tx(TxId(11));

    for i in 0..400u128 {
        let uuid_pk = (0x0195_ABCD_0000_0000_0000_0000_0000_0000u128 | i).to_be_bytes();
        assert!(matches!(
            lm.acquire_row(RowLockReq {
                ns_id: ns,
                table_id: TableId(5),
                pk: &uuid_pk,
                owner: tx1,
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::NoWait,
                now_ns: 0,
                timeout_ms: 0,
            }),
            LockAcquireOutcome::Acquired { .. }
        ));
    }

    let long_a = b"composite_tenant_alpha_order_000000000001";
    let long_b = b"composite_tenant_alpha_order_000000000002";
    assert!(matches!(
        lm.acquire_row(RowLockReq {
            ns_id: ns,
            table_id: TableId(5),
            pk: long_a,
            owner: tx1,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::NoWait,
            now_ns: 0,
            timeout_ms: 0,
        }),
        LockAcquireOutcome::Acquired { .. }
    ));
    assert!(matches!(
        lm.acquire_row(RowLockReq {
            ns_id: ns,
            table_id: TableId(5),
            pk: long_b,
            owner: tx2,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::NoWait,
            now_ns: 0,
            timeout_ms: 0,
        }),
        LockAcquireOutcome::Acquired { .. }
    ));
    assert_eq!(
        lm.acquire_row(RowLockReq {
            ns_id: ns,
            table_id: TableId(5),
            pk: long_a,
            owner: tx2,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::NoWait,
            now_ns: 0,
            timeout_ms: 0,
        }),
        LockAcquireOutcome::Conflict
    );

    let r1 = lm.release_owner(tx1, &[]);
    assert_eq!(r1.row_updates.len(), 401);
    let r2 = lm.release_owner(tx2, &[]);
    assert_eq!(r2.row_updates.len(), 1);
    assert!(lm.is_empty());
}

/// Verifies cross-namespace wait-for cycle detection between a row lock and an advisory lock.
#[test]
fn cross_ns_deadlock() {
    let mut lm = LockManager::new();
    let tx1 = LockOwner::Tx(TxId(1));
    let tx2 = LockOwner::Tx(TxId(2));
    let row_k = LockKey::row(NamespaceId(1), TableId(1), b"a");
    let adv_k = LockKey::advisory(NamespaceId(2), 99);

    assert!(matches!(
        lm.acquire(LockRequest {
            owner: tx1,
            key: row_k.clone(),
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 0,
            timeout_ms: 1000,
            lease_ms: 0,
            auto_grant_on_wake: false,
        }),
        LockAcquireOutcome::Acquired { .. }
    ));
    assert!(matches!(
        lm.acquire(LockRequest {
            owner: tx2,
            key: adv_k.clone(),
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 0,
            timeout_ms: 1000,
            lease_ms: 0,
            auto_grant_on_wake: true,
        }),
        LockAcquireOutcome::Acquired { .. }
    ));
    assert!(matches!(
        lm.acquire(LockRequest {
            owner: tx1,
            key: adv_k,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 0,
            timeout_ms: 1000,
            lease_ms: 0,
            auto_grant_on_wake: true,
        }),
        LockAcquireOutcome::Queued { .. }
    ));
    assert_eq!(
        lm.acquire(LockRequest {
            owner: tx2,
            key: row_k,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 0,
            timeout_ms: 1000,
            lease_ms: 0,
            auto_grant_on_wake: false,
        }),
        LockAcquireOutcome::Deadlock
    );
}

/// Verifies producer grace lease expiry, monotonic fence tokens, and auto-grant wakeup.
#[test]
fn producer_grace_and_fencing() {
    let mut lm = LockManager::new();
    let ns = NamespaceId(7);
    let p1 = ProducerId::new("pod-a").unwrap();
    let p2 = ProducerId::new("pod-b").unwrap();
    let o1 = LockOwner::Producer {
        ns_id: ns,
        producer_id: p1,
    };
    let o2 = LockOwner::Producer {
        ns_id: ns,
        producer_id: p2,
    };

    lm.on_producer_connect(ns, p1);
    lm.on_producer_connect(ns, p1);
    let f1 = match lm.acquire_advisory(AdvisoryLockReq {
        ns_id: ns,
        key: 42,
        owner: o1,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 1_000,
        timeout_ms: 5_000,
        lease_ms: 100,
        auto_grant_on_wake: true,
    }) {
        LockAcquireOutcome::Acquired { fence_token, .. } => fence_token,
        other => panic!("expected acquired, got {other:?}"),
    };

    assert!(lm.on_producer_disconnect(ns, p1, 2_000).wakeups.is_empty());
    assert!(lm.on_producer_disconnect(ns, p1, 3_000).wakeups.is_empty());

    assert!(matches!(
        lm.acquire_advisory(AdvisoryLockReq {
            ns_id: ns,
            key: 42,
            owner: o2,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 3_000,
            timeout_ms: 5_000,
            lease_ms: 100,
            auto_grant_on_wake: true,
        }),
        LockAcquireOutcome::Queued { .. }
    ));

    assert!(lm.sweep_expired(50_000_000).wakeups.is_empty());

    let exp = lm.sweep_expired(200_000_000);
    assert_eq!(exp.wakeups.len(), 2);
    assert!(matches!(
        exp.wakeups[0].kind,
        LockWakeupKind::Revoked { fence_token, .. } if fence_token == f1
    ));
    match &exp.wakeups[1].kind {
        LockWakeupKind::Granted { fence_token, .. } => assert!(*fence_token > f1),
        other => panic!("expected Granted, got {other:?}"),
    }
}

/// Verifies active-only namespace slab allocation, fail-fast hibernate while locked,
/// full RAM reclaim on hibernate/drop, and WaiterId ABA cancel immunity.
#[test]
fn ns_lifecycle_and_waiter_aba() {
    let mut lm = LockManager::new();
    let ns = NamespaceId(99_999);
    let tx1 = LockOwner::Tx(TxId(1));
    let tx2 = LockOwner::Tx(TxId(2));
    let tx3 = LockOwner::Tx(TxId(3));

    assert!(!lm.is_namespace_active(ns));
    lm.activate_namespace(ns);
    assert!(lm.is_namespace_active(ns));
    assert_eq!(lm.active_namespace_count(), 1);

    assert!(matches!(
        lm.acquire_row(RowLockReq {
            ns_id: ns,
            table_id: TableId(2),
            pk: &42u64.to_be_bytes(),
            owner: tx1,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 0,
            timeout_ms: 1_000,
        }),
        LockAcquireOutcome::Acquired { .. }
    ));
    assert!(!lm.hibernate_namespace(ns));

    let w1 = match lm.acquire_row(RowLockReq {
        ns_id: ns,
        table_id: TableId(2),
        pk: &42u64.to_be_bytes(),
        owner: tx2,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 0,
        timeout_ms: 1_000,
    }) {
        LockAcquireOutcome::Queued { waiter_id, .. } => waiter_id,
        other => panic!("expected queued, got {other:?}"),
    };
    assert!(lm.cancel_waiter(w1).is_some());

    let w2 = match lm.acquire_row(RowLockReq {
        ns_id: ns,
        table_id: TableId(2),
        pk: &42u64.to_be_bytes(),
        owner: tx3,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 0,
        timeout_ms: 1_000,
    }) {
        LockAcquireOutcome::Queued { waiter_id, .. } => waiter_id,
        other => panic!("expected queued, got {other:?}"),
    };
    assert_ne!(w1, w2);
    assert!(lm.cancel_waiter(w1).is_none());
    assert!(lm.cancel_waiter(w2).is_some());

    let _ = lm.release_owner(tx1, &[]);
    assert!(lm.hibernate_namespace(ns));
    assert!(!lm.is_namespace_active(ns));
    assert_eq!(lm.active_namespace_count(), 0);
}
