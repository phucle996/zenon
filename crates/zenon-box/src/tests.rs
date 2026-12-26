use std::fs;

use crate::*;
use zenon_core::{
    BoxId, BoxMode, BoxOpKind, BoxRuleAction, BoxRuleDef, BoxRuleId, BoxRuleTrigger, BoxSchema,
    Lsn, NamespaceId, ProducerId, TableId,
};

fn sample_schema(id: u32, mode: BoxMode, dedup: bool, ttl_ms: u64) -> BoxSchema {
    BoxSchema {
        id: BoxId(id),
        ns_id: NamespaceId(1),
        name: format!("b{id}"),
        mode,
        ttl_ms,
        max_bytes: 1024 * 1024,
        dedup,
    }
}

#[test]
fn slab_push_claim_ack_dedup_and_lease() {
    let mut store = BoxStore::new();
    let bid = BoxId(1);
    store.create_box(sample_schema(1, BoxMode::Queue, true, 0));

    let seq1 = store.alloc_seq(bid).unwrap();
    assert!(
        store
            .push_committed(
                bid,
                BoxPushInput {
                    seq: seq1,
                    created_ms: 1_000,
                    source_table: TableId(5),
                    op: BoxOpKind::Insert,
                    key: b"k1",
                    payload: b"\x01\x02\x03",
                },
                Lsn(1),
                None,
            )
            .unwrap()
    );
    let seq_dup = store.alloc_seq(bid).unwrap();
    assert!(
        !store
            .push_committed(
                bid,
                BoxPushInput {
                    seq: seq_dup,
                    created_ms: 1_001,
                    source_table: TableId(5),
                    op: BoxOpKind::Insert,
                    key: b"k1",
                    payload: b"dup",
                },
                Lsn(2),
                None,
            )
            .unwrap()
    );

    let w1 = ProducerId::new("w1").unwrap();
    let w2 = ProducerId::new("w2").unwrap();
    let c1 = store.claim(bid, w1, 10, 50, 10_000_000, 1_005).unwrap();
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].payload, b"\x01\x02\x03");
    assert!(
        store
            .claim(bid, w2, 10, 50, 20_000_000, 1_015)
            .unwrap()
            .is_empty()
    );

    let awakened = store.sweep_expired(70_000_000, 1_070, None);
    assert_eq!(awakened, vec![bid]);
    let c2 = store.claim(bid, w2, 10, 50, 70_000_000, 1_070).unwrap();
    assert_eq!(c2.len(), 1);

    assert!(store.ack(bid, seq1, Lsn(3), None, 1_075).unwrap());
    assert_eq!(store.stats(bid).unwrap().live_records, 0);
    assert_eq!(store.stats(bid).unwrap().slab_count, 0);
}

#[test]
fn checkpoint_and_wal_replay_recovery() {
    let dir = std::env::temp_dir().join(format!("zenon_box_ckpt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let schema = sample_schema(7, BoxMode::Queue, true, 0);
    let bid = schema.id;
    let mut store = BoxStore::new();
    store.create_box(schema.clone());

    let rec1 = BoxWalPush {
        box_id: bid,
        seq: 1,
        created_ms: 100,
        source_table: TableId(0),
        op: BoxOpKind::Manual,
        key: b"a".to_vec(),
        payload: b"p1".to_vec(),
    };
    let rec2 = BoxWalPush {
        box_id: bid,
        seq: 2,
        created_ms: 200,
        source_table: TableId(0),
        op: BoxOpKind::Manual,
        key: b"b".to_vec(),
        payload: b"p2".to_vec(),
    };

    let mut enc = encode_wal_box_push(&rec1);
    assert_eq!(decode_wal_box_push(&enc).unwrap(), rec1);
    enc = encode_wal_box_ack(bid, 1);
    assert_eq!(decode_wal_box_ack(&enc).unwrap(), (bid, 1));

    store
        .push_committed(
            bid,
            BoxPushInput {
                seq: rec1.seq,
                created_ms: rec1.created_ms,
                source_table: rec1.source_table,
                op: rec1.op,
                key: &rec1.key,
                payload: &rec1.payload,
            },
            Lsn(10),
            Some(&dir),
        )
        .unwrap();
    let ckpts = store.checkpoint_all(&dir, Lsn(10), 100).unwrap();
    assert_eq!(ckpts, vec![(bid, Lsn(10))]);

    let mut recovered = BoxStore::new();
    recovered.load_from_disk(&dir, &[schema]).unwrap();
    recovered.replay_wal_push(&rec1, Lsn(10));
    recovered.replay_wal_push(&rec2, Lsn(11));
    recovered.replay_wal_ack(bid, 1, Lsn(12), Some(&dir));

    let rows = recovered.peek(bid, 10, 250).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seq, 2);
    assert_eq!(rows[0].payload, b"p2");
    assert!(recovered.check_dedup(bid, b"b", 250).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rule_dag_cycle_rejection() {
    let r1 = BoxRuleDef {
        id: BoxRuleId(1),
        ns_id: NamespaceId(1),
        name: "t1_to_b1".into(),
        trigger: BoxRuleTrigger::TableWrite {
            table_id: TableId(1),
            on_insert: true,
            on_update: false,
            on_delete: false,
        },
        action: BoxRuleAction::PushIntoBox {
            box_id: BoxId(1),
            key_col: None,
            payload_col: None,
        },
    };
    let r2 = BoxRuleDef {
        id: BoxRuleId(2),
        ns_id: NamespaceId(1),
        name: "b1_to_t2".into(),
        trigger: BoxRuleTrigger::BoxPush { box_id: BoxId(1) },
        action: BoxRuleAction::ApplyIntoTable {
            table_id: TableId(2),
            on_conflict_nothing: true,
            consume: true,
        },
    };
    let r_cycle = BoxRuleDef {
        id: BoxRuleId(3),
        ns_id: NamespaceId(1),
        name: "b1_to_t1_cycle".into(),
        trigger: BoxRuleTrigger::BoxPush { box_id: BoxId(1) },
        action: BoxRuleAction::ApplyIntoTable {
            table_id: TableId(1),
            on_conflict_nothing: false,
            consume: true,
        },
    };
    assert!(validate_rule_no_cycle(&[], &r1).is_ok());
    assert!(validate_rule_no_cycle(std::slice::from_ref(&r1), &r2).is_ok());
    assert!(validate_rule_no_cycle(&[r1, r2], &r_cycle).is_err());
}
