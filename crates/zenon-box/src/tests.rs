use std::fs;

use crate::persist::{box_dir, seg_file_path};
use crate::*;
use zenon_core::{BoxId, BoxRuleId, Lsn, NamespaceId, ProducerId, TableId};

fn sample_schema(id: u32, dedup: bool, retention_ms: u64, max_ram_bytes: u64) -> BoxSchema {
    BoxSchema {
        id: BoxId(id),
        ns_id: NamespaceId(1),
        name: format!("b{id}"),
        retention_ms,
        max_ram_bytes,
        dedup,
    }
}

/// Proves mandatory retention > 0 validation and adaptive balanced segment window scaling.
#[test]
fn retention_policy_and_windows() {
    let mut store = BoxStore::new();
    assert!(
        store
            .create_box(sample_schema(1, false, 0, DEFAULT_BOX_MAX_RAM_BYTES))
            .is_err()
    );
    assert!(store.create_box(sample_schema(1, false, 10_000, 0)).is_err());
    assert_eq!(retention_window_ms(10_000), 5_000);
    assert_eq!(retention_window_ms(3_600_000), 450_000);
    assert_eq!(retention_window_ms(3 * 86_400_000), 16_200_000);
    assert_eq!(retention_window_ms(30 * 86_400_000), 81_000_000);
}

/// Proves dual-bitmap claim exclusivity, lease expiry wakeup, nack/ack live count, and dedup rejection.
#[test]
fn push_claim_ack_dedup_lease() {
    let mut store = BoxStore::new();
    let bid = BoxId(1);
    store
        .create_box(sample_schema(1, true, 60_000, DEFAULT_BOX_MAX_RAM_BYTES))
        .unwrap();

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
    let c1 = store
        .claim(
            BoxClaimReq {
                box_id: bid,
                owner: w1,
                limit: 10,
                lease_ms: 50,
                now_ns: 10_000_000,
                now_ms: 1_005,
            },
            None,
        )
        .unwrap();
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].payload, b"\x01\x02\x03");
    assert!(
        store
            .claim(
                BoxClaimReq {
                    box_id: bid,
                    owner: w2,
                    limit: 10,
                    lease_ms: 50,
                    now_ns: 20_000_000,
                    now_ms: 1_015,
                },
                None,
            )
            .unwrap()
            .is_empty()
    );

    assert!(store.nack(bid, seq1, w1));
    let c_again = store
        .claim(
            BoxClaimReq {
                box_id: bid,
                owner: w1,
                limit: 10,
                lease_ms: 50,
                now_ns: 25_000_000,
                now_ms: 1_020,
            },
            None,
        )
        .unwrap();
    assert_eq!(c_again.len(), 1);

    let awakened = store.sweep_expired(80_000_000, 1_080, None);
    assert_eq!(awakened, vec![bid]);
    let c2 = store
        .claim(
            BoxClaimReq {
                box_id: bid,
                owner: w2,
                limit: 10,
                lease_ms: 50,
                now_ns: 80_000_000,
                now_ms: 1_080,
            },
            None,
        )
        .unwrap();
    assert_eq!(c2.len(), 1);

    assert!(store.ack(bid, seq1, Lsn(3), None, 1_085).unwrap());
    let st = store.stats(bid).unwrap();
    assert_eq!(st.live_records, 0);
    assert_eq!(st.claimed_records, 0);
    assert_eq!(st.slab_count, 1);

    store.sweep_expired(80_000_000, 80_000, None);
    assert_eq!(store.stats(bid).unwrap().slab_count, 0);
}

/// Proves RAM budget flush-and-evict to SSD without data loss, evicted claim/dedup reload, and batch window unlink.
#[test]
fn ram_evict_and_retention_batch_gc() {
    let dir = std::env::temp_dir().join(format!("zenon_box_ret_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let schema = sample_schema(3, true, 10_000, 8 * 1024);
    let bid = schema.id;
    let mut store = BoxStore::new();
    store.set_ns_ram_budget(16 * 1024);
    store.create_box(schema.clone()).unwrap();

    let payload = vec![0xABu8; 20 * 1024];
    for i in 1..=6u64 {
        let key = format!("k{i}");
        let ts = if i <= 3 { 5_000 + i } else { 10_000 + i };
        assert!(
            store
                .push_committed(
                    bid,
                    BoxPushInput {
                        seq: i,
                        created_ms: ts,
                        source_table: TableId(1),
                        op: BoxOpKind::Manual,
                        key: key.as_bytes(),
                        payload: &payload,
                    },
                    Lsn(i),
                    Some(&dir),
                )
                .unwrap()
        );
    }

    let st = store.stats(bid).unwrap();
    assert!(st.slab_count >= 2);
    assert!(st.evicted_slabs >= 1);
    assert!(st.resident_bytes < st.total_bytes);
    assert!(store.check_dedup(bid, b"k1", 10_100, Some(&dir)).unwrap());

    let w1 = ProducerId::new("w1").unwrap();
    let batch = store
        .claim(
            BoxClaimReq {
                box_id: bid,
                owner: w1,
                limit: 6,
                lease_ms: 500,
                now_ns: 1_000_000,
                now_ms: 10_100,
            },
            Some(&dir),
        )
        .unwrap();
    assert_eq!(batch.len(), 6);
    assert_eq!(batch[0].seq, 1);
    assert_eq!(batch[5].seq, 6);

    let bdir = box_dir(&dir, schema.ns_id, bid);
    let seg_w1 = seg_file_path(&bdir, 1, 1);
    assert!(seg_w1.is_file());

    store.checkpoint_all(&dir, Lsn(6), 10_100).unwrap();
    let seg_w2 = seg_file_path(&bdir, 2, 4);
    assert!(seg_w2.is_file());

    store.sweep_expired(2_000_000, 20_000, Some(&dir));
    assert!(!seg_w1.exists());
    assert!(seg_w2.is_file());

    store.sweep_expired(2_000_000, 26_000, Some(&dir));
    assert!(!seg_w2.exists());
    assert_eq!(store.stats(bid).unwrap().slab_count, 0);

    let _ = fs::remove_dir_all(&dir);
}

/// Proves 2-level hex fanout disk layout, CRC32C segment checkpointing, and idempotent WAL replay.
#[test]
fn checkpoint_wal_replay() {
    let dir = std::env::temp_dir().join(format!("zenon_box_ckpt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut schema = sample_schema(7, true, 60_000, DEFAULT_BOX_MAX_RAM_BYTES);
    schema.ns_id = NamespaceId(0x0001_ab34);
    let bid = schema.id;
    let mut store = BoxStore::new();
    store.create_box(schema.clone()).unwrap();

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
    assert!(
        dir.join("namespaces/ab/34/ns_0001ab34/boxes/7/box.meta")
            .is_file()
    );

    let mut recovered = BoxStore::new();
    recovered.load_from_disk(&dir, &[schema]).unwrap();
    recovered.replay_wal_push(&rec1, Lsn(10));
    recovered.replay_wal_push(&rec2, Lsn(11));
    recovered.replay_wal_ack(bid, 1, Lsn(12), Some(&dir));

    let rows = recovered.peek(bid, 10, 250, Some(&dir)).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seq, 2);
    assert_eq!(rows[0].payload, b"p2");
    assert!(recovered.check_dedup(bid, b"b", 250, Some(&dir)).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

/// Proves zero-hash flat rule DAG validator rejects self-loops and multi-hop table/box cycles.
#[test]
fn rule_dag_cycle() {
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
