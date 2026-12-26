use hashbrown::HashSet;
use zenon_core::{
    LockOwner, NamespaceId, ProducerId, RowLockMode, RowLockPolicy, TableId, TxId,
};

use crate::*;

#[test]
fn row_lock_modes_and_si_wakeup() {
    let mut lm = LockManager::new();
    let tx1 = LockOwner::Tx(TxId(1));
    let tx2 = LockOwner::Tx(TxId(2));
    let k = LockKey::row(TableId(10), b"k1");

    let r1 = lm.acquire(LockRequest {
        owner: tx1,
        key: k.clone(),
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 100,
        timeout_ms: 5_000,
        lease_ms: 0,
        auto_grant_on_wake: false,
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
        lm.acquire(LockRequest {
            owner: tx2,
            key: k.clone(),
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::NoWait,
            now_ns: 100,
            timeout_ms: 0,
            lease_ms: 0,
            auto_grant_on_wake: false,
        }),
        LockAcquireOutcome::Conflict
    );
    assert_eq!(
        lm.acquire(LockRequest {
            owner: tx2,
            key: k.clone(),
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::SkipLocked,
            now_ns: 100,
            timeout_ms: 0,
            lease_ms: 0,
            auto_grant_on_wake: false,
        }),
        LockAcquireOutcome::Skipped
    );

    let q = lm.acquire(LockRequest {
        owner: tx2,
        key: k,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::Wait,
        now_ns: 100,
        timeout_ms: 5_000,
        lease_ms: 0,
        auto_grant_on_wake: false,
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

    let mut modified = HashSet::new();
    modified.insert((TableId(10), b"k1".to_vec()));
    let rel = lm.release_owner(tx1, &modified);
    assert_eq!(rel.wakeups.len(), 1);
    assert_eq!(rel.wakeups[0].kind, LockWakeupKind::SerializationFailure);
    assert_eq!(rel.row_updates[0].bits, RowLockBits::default());
    assert!(lm.is_empty());
}

#[test]
fn cross_deadlock_detection() {
    let mut lm = LockManager::new();
    let tx1 = LockOwner::Tx(TxId(1));
    let tx2 = LockOwner::Tx(TxId(2));
    let row_k = LockKey::row(TableId(1), b"a");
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

#[test]
fn producer_lock_grace_lease_and_fencing() {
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
    let key = LockKey::advisory(ns, 42);

    lm.on_producer_connect(ns, p1);
    lm.on_producer_connect(ns, p1);
    let f1 = match lm.acquire(LockRequest {
        owner: o1,
        key: key.clone(),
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
        lm.acquire(LockRequest {
            owner: o2,
            key,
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
