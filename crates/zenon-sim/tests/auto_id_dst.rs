use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::thread;

use zenon_core::{
    AutoIdKind, ColDef, ColType, DbId, NamespaceId, TableId, TableSchema, TabletId, TxId, UlidGen,
    Uuid4Gen, Uuid7Gen, Value, ZENON_EPOCH_MS, decode_ulid_26_asm, encode_key_into,
    encode_tuple_into, encode_ulid_26_asm, format_ulid_string, format_uuid_string,
    next_snowflake_asm, parse_ulid_str, parse_uuid_str,
};
use zenon_sim::SimRng;
use zenon_storage::{
    ColdPaxTablet, HotSealRow, PaxColumn, RowVersionMeta, decode_cold_pax_tablet,
    encode_cold_pax_tablet,
};
use zenon_transport::{
    WireColDesc, WireColType, WireValue, decode_columnar_chunk, decode_row_chunk,
    encode_columnar_chunk, encode_row_chunk,
};

#[test]
fn auto_id_clock_fuzz() {
    const SEEDS: u64 = 200;
    const FUZZ_CASES: usize = 500;

    let mut rng = SimRng::new(0x5A45_4E13_0000_0020);
    let mut total_snowflakes = 0usize;
    let mut total_uuid7 = 0usize;
    let mut total_ulid = 0usize;
    let mut uuid4_set: HashSet<[u8; 16]> = HashSet::with_capacity(4_096);

    let shared_state = Arc::new(AtomicU64::new(0));
    let burst_ms = ZENON_EPOCH_MS + 50_000;
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let st = Arc::clone(&shared_state);
        handles.push(thread::spawn(move || {
            let mut local = Vec::with_capacity(1_500);
            for i in 0..1_500u64 {
                let ts = if i % 7 == 0 {
                    burst_ms.saturating_sub(1_234)
                } else {
                    burst_ms
                };
                local.push(next_snowflake_asm(&st, ts, 77));
            }
            local
        }));
    }
    let mut burst_all = HashSet::with_capacity(6_000);
    for h in handles {
        for id in h.join().unwrap() {
            assert!(id > 0);
            assert_eq!(((id as u64) >> 12) & 0x03FF, 77);
            assert!(burst_all.insert(id));
        }
    }
    assert_eq!(burst_all.len(), 6_000);
    total_snowflakes += 6_000;

    let mut prev_u7 = Uuid7Gen::next_at(ZENON_EPOCH_MS + 100_000);
    let mut prev_u7_str = format_uuid_string(&prev_u7);
    assert_eq!(prev_u7[6] >> 4, 7);
    assert_eq!(prev_u7[8] >> 6, 0b10);

    let mut prev_ulid = UlidGen::next_at(ZENON_EPOCH_MS + 100_000);
    let mut prev_ulid_str = format_ulid_string(&prev_ulid);

    for _ in 0..4_500 {
        let u7 = Uuid7Gen::next_at(ZENON_EPOCH_MS + 100_000);
        assert_eq!(u7[6] >> 4, 7);
        assert_eq!(u7[8] >> 6, 0b10);
        assert!(u7 > prev_u7);
        let u7_s = format_uuid_string(&u7);
        assert!(u7_s > prev_u7_str);
        prev_u7 = u7;
        prev_u7_str = u7_s;
        total_uuid7 += 1;
    }

    for seed in 0..SEEDS {
        let base_ms = ZENON_EPOCH_MS + 500_000 + seed * 100_000;

        let node_ids: [u16; 8] = [0, 1, 7, 42, 127, 256, 511, 1023];
        let mut cross_node_ids: HashSet<i64> = HashSet::with_capacity(8 * 24);
        for &nid in &node_ids {
            let state = AtomicU64::new(0);
            let mut prev = next_snowflake_asm(&state, base_ms, nid);
            assert!(prev > 0);
            assert!(cross_node_ids.insert(prev));
            total_snowflakes += 1;

            let steps = if seed == 0 && nid == 0 { 5_120 } else { 23 };
            for step in 0..steps {
                let ts = match step % 3 {
                    0 => base_ms,
                    1 => base_ms.saturating_sub(1 + (rng.next_u64() % 60_000)),
                    _ => base_ms + (rng.next_u64() % 5),
                };
                let cur = next_snowflake_asm(&state, ts, nid);
                assert!(cur > 0);
                assert!(cur > prev);
                assert_eq!(((cur as u64) >> 12) & 0x03FF, u64::from(nid));
                assert!(cross_node_ids.insert(cur));
                prev = cur;
                total_snowflakes += 1;
            }
        }

        for step in 0..16 {
            let ts = if step % 2 == 0 {
                base_ms.saturating_sub(1 + (rng.next_u64() % 60_000))
            } else {
                base_ms + (step as u64)
            };

            let u7 = Uuid7Gen::next_at(ts);
            assert_eq!(u7[6] >> 4, 7);
            assert_eq!(u7[8] >> 6, 0b10);
            assert!(u7 > prev_u7);
            let u7_s = format_uuid_string(&u7);
            assert!(u7_s > prev_u7_str);
            assert_eq!(parse_uuid_str(&u7_s), Some(u7));
            prev_u7 = u7;
            prev_u7_str = u7_s;
            total_uuid7 += 1;

            let ul = UlidGen::next_at(ts);
            assert!(ul > prev_ulid);
            let ul_s = format_ulid_string(&ul);
            assert!(ul_s > prev_ulid_str);
            assert_eq!(parse_ulid_str(&ul_s), Some(ul));
            prev_ulid = ul;
            prev_ulid_str = ul_s;
            total_ulid += 1;
        }

        for _ in 0..16 {
            let u4 = Uuid4Gen::next_id();
            assert_eq!(u4[6] >> 4, 4);
            assert_eq!(u4[8] >> 6, 0b10);
            assert!(uuid4_set.insert(u4));
        }
    }

    let overflow_first_chars = b"89ABCDEFGHJKMNPQRSTVWXYZ";
    for case in 0..FUZZ_CASES {
        let mut raw = [0u8; 16];
        let lo = rng.next_u64().to_le_bytes();
        let hi = rng.next_u64().to_le_bytes();
        raw[0..8].copy_from_slice(&lo);
        raw[8..16].copy_from_slice(&hi);

        let uuid_str = format_uuid_string(&raw);
        assert_eq!(parse_uuid_str(&uuid_str), Some(raw));
        assert_eq!(parse_uuid_str(&uuid_str.to_ascii_uppercase()), Some(raw));
        let compact: String = uuid_str.chars().filter(|&c| c != '-').collect();
        assert_eq!(parse_uuid_str(&compact), Some(raw));

        let mut ulid_buf = [0u8; 26];
        encode_ulid_26_asm(&raw, &mut ulid_buf);
        assert_eq!(decode_ulid_26_asm(&ulid_buf), Some(raw));
        let ulid_str = format_ulid_string(&raw);
        assert_eq!(parse_ulid_str(&ulid_str), Some(raw));

        match case % 6 {
            0 => {
                let mut aliased = ulid_buf;
                for b in &mut aliased {
                    if *b == b'0' {
                        *b = if case % 12 == 0 { b'O' } else { b'o' };
                    } else if *b == b'1' {
                        *b = match (rng.next_u64() % 4) as u8 {
                            0 => b'I',
                            1 => b'i',
                            2 => b'L',
                            _ => b'l',
                        };
                    }
                }
                assert_eq!(decode_ulid_26_asm(&aliased), Some(raw));
            }
            1 => {
                let mut bad_ulid = ulid_buf;
                bad_ulid[0] =
                    overflow_first_chars[(rng.next_u64() as usize) % overflow_first_chars.len()];
                assert_eq!(decode_ulid_26_asm(&bad_ulid), None);
            }
            2 => {
                let mut bad_ulid = ulid_buf;
                let pos = (rng.next_u64() as usize) % 26;
                bad_ulid[pos] = match case % 3 {
                    0 => b'U',
                    1 => b'u',
                    _ => b'!',
                };
                assert_eq!(decode_ulid_26_asm(&bad_ulid), None);
            }
            3 => {
                let mut bad_uuid = uuid_str.into_bytes();
                let hyph = [8usize, 13, 18, 23][(rng.next_u64() as usize) % 4];
                bad_uuid[hyph] = b'_';
                assert_eq!(
                    parse_uuid_str(std::str::from_utf8(&bad_uuid).unwrap()),
                    None
                );
            }
            4 => {
                let mut bad_uuid = uuid_str.into_bytes();
                let hex_positions = [0usize, 5, 10, 15, 20, 25, 30, 35];
                let pos = hex_positions[(rng.next_u64() as usize) % hex_positions.len()];
                bad_uuid[pos] = b'g';
                assert_eq!(
                    parse_uuid_str(std::str::from_utf8(&bad_uuid).unwrap()),
                    None
                );
            }
            _ => {
                let cut_u = (rng.next_u64() as usize) % 31;
                assert_eq!(parse_uuid_str(&uuid_str[..cut_u]), None);
                let cut_l = (rng.next_u64() as usize) % 26;
                assert_eq!(parse_ulid_str(&ulid_str[..cut_l]), None);
            }
        }
    }

    println!(
        "[phase13_auto_id_dst] seeds={SEEDS} snowflakes={total_snowflakes} uuid7={total_uuid7} uuid4={} ulid={total_ulid} codec_fuzz={FUZZ_CASES}",
        uuid4_set.len()
    );
}

#[test]
fn fixed16_pax_znw1_dst() {
    const SEEDS: u64 = 100;

    let mut rng = SimRng::new(0x5A50_5831_0000_0013);
    let schema = TableSchema::new(
        TableId(13),
        NamespaceId(1),
        DbId(1),
        "events".into(),
        vec![
            ColDef {
                name: "pk".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
                auto_id: AutoIdKind::BigSerial,
            },
            ColDef {
                name: "u7".into(),
                col_type: ColType::Uuid,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
                auto_id: AutoIdKind::Uuid7,
            },
            ColDef {
                name: "u4".into(),
                col_type: ColType::Uuid,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
                auto_id: AutoIdKind::Uuid4,
            },
            ColDef {
                name: "ul".into(),
                col_type: ColType::Ulid,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
                auto_id: AutoIdKind::Ulid,
            },
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );

    let wire_cols = vec![
        WireColDesc {
            name: "pk".into(),
            col_type: WireColType::Int64,
        },
        WireColDesc {
            name: "u7".into(),
            col_type: WireColType::Uuid,
        },
        WireColDesc {
            name: "u4".into(),
            col_type: WireColType::Uuid,
        },
        WireColDesc {
            name: "ul".into(),
            col_type: WireColType::Ulid,
        },
    ];

    let mut total_rows = 0usize;
    let mut total_fixed16_probes = 0usize;

    for seed in 0..SEEDS {
        let row_count = 16 + ((rng.next_u64() as usize) % 49);
        let base_ms = ZENON_EPOCH_MS + 90_000_000 + seed * 10_000;

        let mut encoded_rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> =
            Vec::with_capacity(row_count);
        let mut expected_vals: Vec<Vec<Value>> = Vec::with_capacity(row_count);
        let mut wire_rows: Vec<Vec<WireValue>> = Vec::with_capacity(row_count);

        for r in 0..row_count {
            let pk_i64 = r as i64;
            let mut pk_bytes = Vec::with_capacity(9);
            encode_key_into(&[Value::Int64(pk_i64)], &mut pk_bytes);

            let v_u7 = if r > 0 && rng.next_u64().is_multiple_of(5) {
                Value::Null
            } else {
                Value::Uuid(Uuid7Gen::next_at(base_ms + (r as u64)))
            };
            let v_u4 = if r > 0 && rng.next_u64().is_multiple_of(5) {
                Value::Null
            } else {
                Value::Uuid(Uuid4Gen::next_id())
            };
            let v_ul = if r > 0 && rng.next_u64().is_multiple_of(5) {
                Value::Null
            } else {
                Value::Ulid(UlidGen::next_at(base_ms + (r as u64)))
            };

            let row_vals = vec![
                Value::Int64(pk_i64),
                v_u7.clone(),
                v_u4.clone(),
                v_ul.clone(),
            ];
            let mut payload = Vec::new();
            encode_tuple_into(&schema, &row_vals, &mut payload).unwrap();

            let wire_row = vec![
                WireValue::Int64(pk_i64),
                match v_u7 {
                    Value::Uuid(b) => WireValue::Uuid(b),
                    _ => WireValue::Null,
                },
                match v_u4 {
                    Value::Uuid(b) => WireValue::Uuid(b),
                    _ => WireValue::Null,
                },
                match v_ul {
                    Value::Ulid(b) => WireValue::Ulid(b),
                    _ => WireValue::Null,
                },
            ];

            encoded_rows.push((
                pk_bytes,
                RowVersionMeta {
                    tx_id: TxId(1),
                    undo_ptr: 0,
                    flags: zenon_core::RowMetaFlags::LIVE,
                    intent_tx: TxId(0),
                },
                payload,
            ));
            expected_vals.push(row_vals);
            wire_rows.push(wire_row);
        }

        let refs: Vec<HotSealRow<'_>> = encoded_rows
            .iter()
            .map(|(k, m, p)| HotSealRow {
                key: k,
                meta: *m,
                payload: p,
            })
            .collect();

        let sealed = ColdPaxTablet::seal_from_hot(
            TabletId(1),
            &schema,
            &refs,
            TxId(2),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();

        let zpx_bytes = encode_cold_pax_tablet(&sealed, TableId(13)).unwrap();
        let (decoded_tid, decoded_tablet) = decode_cold_pax_tablet(&zpx_bytes).unwrap();
        assert_eq!(decoded_tid, TableId(13));
        assert_eq!(decoded_tablet, *sealed);
        assert_eq!(decoded_tablet.pages.len(), 1);

        let page = &decoded_tablet.pages[0];
        for col_idx in 1..=3 {
            match &page.columns[col_idx] {
                PaxColumn::Fixed16 { values, .. } => {
                    assert_eq!(values.len(), row_count);
                    assert_eq!(std::mem::size_of_val(values.as_slice()), row_count * 16);
                }
                other => panic!("expected PaxColumn::Fixed16 at col {col_idx}, got {other:?}"),
            }
        }

        for (r, expected_row) in expected_vals.iter().enumerate() {
            let actual_row = page.decode_row(&schema, r);
            assert_eq!(actual_row, *expected_row);

            for (col_idx, cell) in expected_row.iter().enumerate().skip(1) {
                let bytes16 = match *cell {
                    Value::Uuid(b) | Value::Ulid(b) => b,
                    Value::Null => continue,
                    _ => unreachable!(),
                };
                let page_zm = &page.zone_maps[col_idx];
                let tab_zm = &decoded_tablet.tablet_zone_maps[col_idx];
                let page_bf = &page.bloom_filters[col_idx];

                assert!(page_zm.may_match_eq_bytes16(bytes16));
                assert!(page_zm.may_match_ge_bytes16(bytes16));
                assert!(page_zm.may_match_le_bytes16(bytes16));
                assert!(tab_zm.may_match_eq_bytes16(bytes16));
                assert!(tab_zm.may_match_ge_bytes16(bytes16));
                assert!(tab_zm.may_match_le_bytes16(bytes16));
                assert!(page_bf.may_contain_bytes16(&bytes16));
                total_fixed16_probes += 1;
            }
        }

        for col_idx in [1usize, 3] {
            let zm = &page.zone_maps[col_idx];
            assert!(zm.has_bytes16);
            assert!(!zm.may_match_eq_bytes16([0x00; 16]));
            assert!(!zm.may_match_lt_bytes16([0x00; 16]));
            assert!(!zm.may_match_eq_bytes16([0xFF; 16]));
            assert!(!zm.may_match_gt_bytes16([0xFF; 16]));
        }

        let mut row_chunk = Vec::new();
        encode_row_chunk(&wire_cols, &wire_rows, true, &mut row_chunk).unwrap();
        let (rc, rr) = decode_row_chunk(&row_chunk, None).unwrap();
        assert_eq!(rc, wire_cols);
        assert_eq!(rr, wire_rows);

        let mut col_chunk = Vec::new();
        encode_columnar_chunk(&wire_cols, &wire_rows, true, &mut col_chunk).unwrap();
        let (cc, cr) = decode_columnar_chunk(&col_chunk, None).unwrap();
        assert_eq!(cc, wire_cols);
        assert_eq!(cr, wire_rows);

        total_rows += row_count;
    }

    println!(
        "[phase13_fixed16_dst] seeds={SEEDS} rows={total_rows} fixed16_probes={total_fixed16_probes} false_negatives=0"
    );
}
