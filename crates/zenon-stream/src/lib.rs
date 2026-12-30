pub mod cdc;
pub mod identity;
pub mod notify;
pub mod tap;
pub mod watch;
pub mod wire;

pub use cdc::{record_batch, sink};
pub use identity::{AttachState, ClientSessionKey, ConnStreamTarget, ProducerId, fnv1a_64};
pub use notify::{
    ListenOpenReq, MAX_NOTIFY_PAYLOAD_BYTES, NotifyDeliveryMode, NotifyEngine, NotifyOutbound,
    StageNotifyReq,
};
pub use record_batch::{
    CdcRecordMeta, DecodedBatchRecord, DecodedRecordBatch, KAFKA_RECORD_BATCH_MAGIC_V2,
    decode_record_batch_v2, encode_kafka_produce_v3_multi, encode_record_batch_v2,
    encode_wal_change_json_into,
};
pub use sink::{
    CdcSinkConfigSpec, CdcSinkTransport, OneWaySinkDispatcher, OutboundSinkSpec, SinkKind,
    encode_http_webhook, encode_kafka_produce_v3, encode_nats_pub, encode_wal_http_webhook_into,
    encode_wal_nats_pub_into,
};
pub use tap::{
    CommitOpKind, CommitTapConsumer, CommitTapEvent, CommitTapProducer, MAX_PK_HINT_LEN,
    commit_tap_channel,
};
pub use watch::{
    WatchConfig, WatchDeliveryMode, WatchEngine, WatchGranularity, WatchOpenReq, WatchOpenStatus,
    WatchOutbound,
};
pub use wire::{
    WireListenOpen, WireNotifyPush, WireNotifySend, WireWatchAck, WireWatchEvent, WireWatchGap,
    WireWatchOpen,
};

#[cfg(test)]
mod tests {
    use zenon_core::{BucketId, Lsn, NamespaceId, TableId, TxId, ZenonError, crc32c};
    use zenon_identity::{ActorContext, IdentityEngine, PermMask, RoleId, UserId};

    use super::*;

    fn setup_two_ns_identity() -> (IdentityEngine, UserId, UserId) {
        let engine = IdentityEngine::new_with_root("root-secret", None).unwrap();
        let root = ActorContext::root();
        let (r1, _) = engine
            .create_role(
                &root,
                "ns1_stream_role",
                Some(100),
                PermMask::SELECT | PermMask::WATCH | PermMask::LISTEN | PermMask::NOTIFY,
            )
            .unwrap();
        let (r2, _) = engine
            .create_role(
                &root,
                "ns2_stream_role",
                Some(100),
                PermMask::SELECT | PermMask::WATCH | PermMask::LISTEN | PermMask::NOTIFY,
            )
            .unwrap();
        let (u_a, _) = engine.create_user(&root, "user_a", "pass_a", r1).unwrap();
        let (u_b, _) = engine.create_user(&root, "user_b", "pass_b", r2).unwrap();
        engine.transfer_namespace_owner(&root, "user_a", 1).unwrap();
        engine.transfer_namespace_owner(&root, "user_b", 2).unwrap();
        let _ = RoleId::ROOT;
        (engine, u_a, u_b)
    }

    /// WATCH and LISTEN/NOTIFY enforce strict namespace isolation and rollback cleans staged notices.
    #[test]
    fn namespace_isolation_watch_and_notify() {
        let (id_eng, u_a, u_b) = setup_two_ns_identity();
        let snap = id_eng.snapshot();

        let mut watch = WatchEngine::new(WatchConfig::default());
        let mut out = Vec::new();
        let node_a = ProducerId::new("node-a").unwrap();
        let node_b = ProducerId::new("node-b").unwrap();

        let denied = watch.open_or_resume(
            WatchOpenReq {
                ns_id: NamespaceId(2),
                user_id: u_a,
                producer_id: node_a,
                target: ConnStreamTarget {
                    conn_id: 1,
                    stream_id: 1,
                },
                table_id: TableId(10),
                mode: WatchDeliveryMode::Broadcast,
                granularity: WatchGranularity::OrderedDelta,
                resume_from_lsn: None,
            },
            &snap,
            &mut out,
        );
        assert!(denied.is_err());

        watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_a,
                    target: ConnStreamTarget {
                        conn_id: 10,
                        stream_id: 1,
                    },
                    table_id: TableId(10),
                    mode: WatchDeliveryMode::Broadcast,
                    granularity: WatchGranularity::OrderedDelta,
                    resume_from_lsn: None,
                },
                &snap,
                &mut out,
            )
            .unwrap();
        watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(2),
                    user_id: u_b,
                    producer_id: node_b,
                    target: ConnStreamTarget {
                        conn_id: 20,
                        stream_id: 1,
                    },
                    table_id: TableId(10),
                    mode: WatchDeliveryMode::Broadcast,
                    granularity: WatchGranularity::OrderedDelta,
                    resume_from_lsn: None,
                },
                &snap,
                &mut out,
            )
            .unwrap();

        let ev = CommitTapEvent::new(
            NamespaceId(1),
            TableId(10),
            BucketId(0),
            Lsn(5),
            1000,
            CommitOpKind::Insert,
            node_a,
        )
        .with_pk_hint(b"pk1");
        watch.ingest_commit(&ev, &snap, &mut out);
        assert_eq!(out.len(), 1);
        match &out[0] {
            WatchOutbound::Event { target, ns_id, .. } => {
                assert_eq!(target.conn_id, 10);
                assert_eq!(*ns_id, NamespaceId(1));
            }
            other => panic!("unexpected outbound: {other:?}"),
        }

        let mut notify = NotifyEngine::new(30_000_000_000);
        notify
            .open_or_resume_listener(
                ListenOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_a,
                    target: ConnStreamTarget {
                        conn_id: 10,
                        stream_id: 2,
                    },
                    channel: "orders",
                    mode: NotifyDeliveryMode::Broadcast,
                },
                &snap,
            )
            .unwrap();
        notify
            .open_or_resume_listener(
                ListenOpenReq {
                    ns_id: NamespaceId(2),
                    user_id: u_b,
                    producer_id: node_b,
                    target: ConnStreamTarget {
                        conn_id: 20,
                        stream_id: 2,
                    },
                    channel: "orders",
                    mode: NotifyDeliveryMode::Broadcast,
                },
                &snap,
            )
            .unwrap();

        assert!(
            notify
                .stage_tx_notify(
                    StageNotifyReq {
                        tx_id: TxId(1),
                        ns_id: NamespaceId(1),
                        user_id: u_b,
                        producer: node_b,
                        channel: "orders",
                        payload: b"hack",
                    },
                    &snap,
                )
                .is_err()
        );

        notify
            .stage_tx_notify(
                StageNotifyReq {
                    tx_id: TxId(2),
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer: node_a,
                    channel: "orders",
                    payload: b"aborted",
                },
                &snap,
            )
            .unwrap();
        assert_eq!(notify.rollback_tx(TxId(2)), 1);

        notify
            .stage_tx_notify(
                StageNotifyReq {
                    tx_id: TxId(3),
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer: node_a,
                    channel: "orders",
                    payload: b"paid",
                },
                &snap,
            )
            .unwrap();
        let mut n_out = Vec::new();
        assert_eq!(
            notify.commit_tx(TxId(3), Lsn(6), 1001, &snap, &mut n_out),
            1
        );
        match &n_out[0] {
            NotifyOutbound::Push {
                target,
                ns_id,
                producer,
                payload,
                ..
            } => {
                assert_eq!(target.conn_id, 10);
                assert_eq!(*ns_id, NamespaceId(1));
                assert_eq!(*producer, node_a);
                assert_eq!(payload.as_slice(), b"paid");
            }
            other => panic!("unexpected notify outbound: {other:?}"),
        }
    }

    /// Group failover, LSN replay, and gap detection preserve delivery across reconnects.
    #[test]
    fn resumable_node_replay_gap_and_group_failover() {
        let (id_eng, u_a, _u_b) = setup_two_ns_identity();
        let snap = id_eng.snapshot();
        let (tap_tx, tap_rx) = commit_tap_channel(128);

        let mut watch = WatchEngine::new(WatchConfig {
            replay_max_events_per_ns: 16,
            resume_ttl_ns: 60_000_000_000,
        });
        let node_a = ProducerId::new("worker-a").unwrap();
        let node_b = ProducerId::new("worker-b").unwrap();
        let group = ProducerId::new("billing-grp").unwrap();
        let mut out = Vec::new();

        watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_a,
                    target: ConnStreamTarget {
                        conn_id: 100,
                        stream_id: 1,
                    },
                    table_id: TableId(7),
                    mode: WatchDeliveryMode::Group(group),
                    granularity: WatchGranularity::OrderedDelta,
                    resume_from_lsn: None,
                },
                &snap,
                &mut out,
            )
            .unwrap();
        watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_b,
                    target: ConnStreamTarget {
                        conn_id: 200,
                        stream_id: 1,
                    },
                    table_id: TableId(7),
                    mode: WatchDeliveryMode::Group(group),
                    granularity: WatchGranularity::OrderedDelta,
                    resume_from_lsn: None,
                },
                &snap,
                &mut out,
            )
            .unwrap();

        assert!(
            tap_tx.try_publish(
                CommitTapEvent::new(
                    NamespaceId(1),
                    TableId(7),
                    BucketId(2),
                    Lsn(10),
                    500,
                    CommitOpKind::Insert,
                    node_a,
                )
                .with_pk_hint(b"k10")
            )
        );
        let mut drained = Vec::new();
        assert_eq!(tap_rx.drain_into(&mut drained, 16), 1);
        watch.ingest_commit(&drained[0], &snap, &mut out);
        assert_eq!(out.len(), 1);
        watch.ack_lsn(
            ClientSessionKey {
                ns_id: NamespaceId(1),
                user_id: u_a,
                producer_id: node_a,
            },
            TableId(7),
            WatchDeliveryMode::Group(group),
            10,
        );

        out.clear();
        assert_eq!(watch.detach_connection(100, 1_000), 1);
        for lsn in 11u64..=15 {
            let ev = CommitTapEvent::new(
                NamespaceId(1),
                TableId(7),
                BucketId(2),
                Lsn(lsn),
                500 + lsn,
                CommitOpKind::Update,
                node_b,
            )
            .with_pk_hint(b"k");
            watch.ingest_commit(&ev, &snap, &mut out);
        }
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|m| matches!(
            m,
            WatchOutbound::Event { target, .. } if target.conn_id == 200
        )));

        out.clear();
        let st = watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_a,
                    target: ConnStreamTarget {
                        conn_id: 300,
                        stream_id: 9,
                    },
                    table_id: TableId(7),
                    mode: WatchDeliveryMode::Group(group),
                    granularity: WatchGranularity::OrderedDelta,
                    resume_from_lsn: None,
                },
                &snap,
                &mut out,
            )
            .unwrap();
        assert_eq!(st, WatchOpenStatus::Resumed { replayed: 5 });
        assert_eq!(out.len(), 5);

        out.clear();
        watch.detach_connection(300, 2_000);
        for lsn in 16u64..=45 {
            let ev = CommitTapEvent::new(
                NamespaceId(1),
                TableId(7),
                BucketId(0),
                Lsn(lsn),
                600 + lsn,
                CommitOpKind::Insert,
                node_b,
            )
            .with_pk_hint(b"k");
            watch.ingest_commit(&ev, &snap, &mut out);
        }
        out.clear();
        let gap = watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_a,
                    target: ConnStreamTarget {
                        conn_id: 400,
                        stream_id: 1,
                    },
                    table_id: TableId(7),
                    mode: WatchDeliveryMode::Group(group),
                    granularity: WatchGranularity::OrderedDelta,
                    resume_from_lsn: Some(10),
                },
                &snap,
                &mut out,
            )
            .unwrap();
        assert!(matches!(gap, WatchOpenStatus::ResumedWithGap { .. }));
        assert!(matches!(out[0], WatchOutbound::GapDetected { .. }));
    }

    /// Coalesced flush, live identity-epoch revocation, and WireWatchEvent roundtrip hold.
    #[test]
    fn live_revocation_and_wire_roundtrip() {
        let (id_eng, u_a, _) = setup_two_ns_identity();
        let snap1 = id_eng.snapshot();
        let mut watch = WatchEngine::new(WatchConfig::default());
        let mut out = Vec::new();
        let node_a = ProducerId::new("edge-pod-1").unwrap();

        watch
            .open_or_resume(
                WatchOpenReq {
                    ns_id: NamespaceId(1),
                    user_id: u_a,
                    producer_id: node_a,
                    target: ConnStreamTarget {
                        conn_id: 77,
                        stream_id: 3,
                    },
                    table_id: TableId(1),
                    mode: WatchDeliveryMode::Broadcast,
                    granularity: WatchGranularity::Coalesced,
                    resume_from_lsn: None,
                },
                &snap1,
                &mut out,
            )
            .unwrap();

        for lsn in 1u64..=100 {
            let ev = CommitTapEvent::new(
                NamespaceId(1),
                TableId(1),
                BucketId(1),
                Lsn(lsn),
                lsn,
                CommitOpKind::Update,
                node_a,
            )
            .with_pk_hint(b"pk");
            watch.ingest_commit(&ev, &snap1, &mut out);
        }
        assert!(out.is_empty());
        watch.flush_coalesced(&mut out);
        assert_eq!(out.len(), 1);
        match &out[0] {
            WatchOutbound::Event {
                lsn,
                coalesced_count,
                ..
            } => {
                assert_eq!(*lsn, Lsn(100));
                assert_eq!(*coalesced_count, 100);
            }
            other => panic!("unexpected: {other:?}"),
        }

        out.clear();
        id_eng.purge_namespace(1).unwrap();
        let snap2 = id_eng.snapshot();
        assert_eq!(watch.reconcile_identity_epoch(&snap2, &mut out), 1);
        assert!(matches!(out[0], WatchOutbound::Revoked { .. }));
        assert_eq!(watch.active_subscription_count(), 0);

        let w = WireWatchEvent {
            table_id: TableId(1),
            bucket_id: BucketId(4),
            lsn: Lsn(100),
            hlc_ts: 9999,
            op: CommitOpKind::Update,
            coalesced_count: 100,
            producer: node_a,
        };
        let mut buf = Vec::new();
        w.encode_into(&mut buf);
        assert_eq!(WireWatchEvent::decode(&buf).unwrap(), w);
    }

    /// Kafka RecordBatch v2 encode/decode preserves offsets, keys, JSON values, headers, and Produce v3 framing.
    #[test]
    fn kafka_record_batch_v2() {
        use zenon_wal::{WalChangeOp, WalChangeRecord};

        let mut rec1 = WalChangeRecord {
            lsn: Lsn(42),
            hlc_ts: 1_700_000_000_000_000,
            ns_id: NamespaceId(2),
            table_id: TableId(5),
            bucket_id: BucketId(3),
            op: WalChangeOp::Insert,
            producer_len: 0,
            producer: [0u8; 32],
            pk: vec![0x01],
            before: None,
            after: Some(vec![0xAA]),
        };
        rec1.set_producer(b"svc-1");
        let mut rec2 = WalChangeRecord {
            lsn: Lsn(43),
            hlc_ts: 1_700_000_005_000_000,
            ns_id: NamespaceId(2),
            table_id: TableId(5),
            bucket_id: BucketId(3),
            op: WalChangeOp::Update,
            producer_len: 0,
            producer: [0u8; 32],
            pk: vec![0x01, 0x02],
            before: Some(vec![0xAA]),
            after: Some(vec![0xBB]),
        };
        rec2.set_producer(b"svc-1");

        let meta = CdcRecordMeta {
            namespace: "pulse",
            table: "posts",
            schema: None,
        };
        let mut body = Vec::new();
        let mut rec_scratch = Vec::new();
        let mut rb = Vec::new();
        encode_record_batch_v2(
            &[(&rec1, meta), (&rec2, meta)],
            &mut body,
            &mut rec_scratch,
            &mut rb,
        );

        let decoded = decode_record_batch_v2(&rb).unwrap();
        assert_eq!(decoded.base_offset, 42);
        assert_eq!(decoded.records.len(), 2);
        assert_eq!(decoded.records[0].offset, 42);
        assert_eq!(decoded.records[1].offset, 43);
        assert_eq!(decoded.records[1].key, vec![0x01, 0x02]);
        assert_eq!(
            decoded.records[1].headers,
            vec![
                ("namespace".into(), b"pulse".to_vec()),
                ("table".into(), b"posts".to_vec()),
                ("op".into(), b"update".to_vec()),
                ("lsn".into(), b"43".to_vec()),
                ("producer".into(), b"svc-1".to_vec()),
            ]
        );
        let json = std::str::from_utf8(&decoded.records[1].value).unwrap();
        assert!(json.contains("\"namespace\":\"pulse\""));
        assert!(json.contains("\"table\":\"posts\""));
        assert!(json.contains("\"op\":\"update\""));
        assert!(json.contains("\"before\":\"aa\""));
        assert!(json.contains("\"after\":\"bb\""));

        let mut frame = Vec::new();
        encode_kafka_produce_v3_multi("pulse-cdc", "svc-1", 43, true, &[(3, &rb)], &mut frame);
        let frame_len = u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
        assert_eq!(frame_len, frame.len() - 4);
    }

    /// Forged RecordBatch v2 `rec_count` and zero-length record bodies are rejected without OOM or panic.
    #[test]
    fn record_batch_oom_and_zero_len_rejected() {
        let mut forged = vec![0u8; 61];
        forged[8..12].copy_from_slice(&49i32.to_be_bytes());
        forged[16] = KAFKA_RECORD_BATCH_MAGIC_V2;
        forged[57..61].copy_from_slice(&i32::MAX.to_be_bytes());
        let crc = crc32c(&forged[21..61]);
        forged[17..21].copy_from_slice(&crc.to_be_bytes());
        assert!(matches!(
            decode_record_batch_v2(&forged),
            Err(ZenonError::Corruption(_))
        ));

        let mut zero_rec = vec![0u8; 68];
        zero_rec[8..12].copy_from_slice(&56i32.to_be_bytes());
        zero_rec[16] = KAFKA_RECORD_BATCH_MAGIC_V2;
        zero_rec[57..61].copy_from_slice(&1i32.to_be_bytes());
        zero_rec[61] = 0;
        let crc2 = crc32c(&zero_rec[21..68]);
        zero_rec[17..21].copy_from_slice(&crc2.to_be_bytes());
        assert!(matches!(
            decode_record_batch_v2(&zero_rec),
            Err(ZenonError::Corruption(_))
        ));
    }

    /// HTTP webhook and NATS PUB encoders strip CR/LF from headers, paths, and subjects to prevent smuggling.
    #[test]
    fn sink_crlf_sanitization() {
        use zenon_wal::{WalChangeOp, WalChangeRecord};

        let mut rec = WalChangeRecord {
            lsn: Lsn(1),
            hlc_ts: 1_000_000,
            ns_id: NamespaceId(1),
            table_id: TableId(1),
            bucket_id: BucketId(0),
            op: WalChangeOp::Insert,
            producer_len: 0,
            producer: [0u8; 32],
            pk: vec![1],
            before: None,
            after: None,
        };
        rec.set_producer(b"svc\r\nX-Evil: 1");
        let meta = CdcRecordMeta {
            namespace: "ns\r\nInjected: yes",
            table: "tbl\nBad",
            schema: None,
        };
        let mut body = Vec::new();
        let mut http = Vec::new();
        encode_wal_http_webhook_into("host:80", "/hook\r\nEvil", &rec, meta, &mut body, &mut http);
        let http_s = std::str::from_utf8(&http).unwrap();
        assert!(!http_s.contains("\r\nInjected:"));
        assert!(!http_s.contains("\r\nX-Evil:"));
        assert!(http_s.starts_with("POST /hookEvil HTTP/1.1\r\n"));

        let mut nats = Vec::new();
        encode_wal_nats_pub_into("sub\r\nPUB evil 0", &rec, meta, &mut body, &mut nats);
        let nats_s = std::str::from_utf8(&nats).unwrap();
        assert!(nats_s.starts_with("PUB subPUB evil 0 "));
    }
}
