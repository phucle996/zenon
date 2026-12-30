use super::*;

#[test]
fn uuid_ulid_row_columnar_and_params() {
    let u1 = zenon_core::Uuid7Gen::next_at(1_740_000_001_000);
    let u2 = zenon_core::Uuid4Gen::next_id();
    let l1 = zenon_core::UlidGen::next_at(1_740_000_001_000);
    let cols = vec![
        WireColDesc {
            name: "uid".into(),
            col_type: WireColType::Uuid,
        },
        WireColDesc {
            name: "ulid".into(),
            col_type: WireColType::Ulid,
        },
    ];
    let rows = vec![
        vec![WireValue::Uuid(u1), WireValue::Ulid(l1)],
        vec![WireValue::Uuid(u2), WireValue::Null],
    ];

    let mut row_buf = Vec::new();
    encode_row_chunk(&cols, &rows, true, &mut row_buf).unwrap();
    let (d_cols, d_rows) = decode_row_chunk(&row_buf, None).unwrap();
    assert_eq!(d_cols, cols);
    assert_eq!(d_rows, rows);

    let mut col_buf = Vec::new();
    encode_columnar_chunk(&cols, &rows, true, &mut col_buf).unwrap();
    let (c_cols, c_rows) = decode_columnar_chunk(&col_buf, None).unwrap();
    assert_eq!(c_cols, cols);
    assert_eq!(c_rows, rows);

    let params = vec![WireValue::Uuid(u1), WireValue::Ulid(l1), WireValue::Null];
    let mut p_buf = Vec::new();
    encode_params(&params, &mut p_buf).unwrap();
    assert_eq!(decode_params(&p_buf).unwrap(), params);
}

/// Forged columnar chunk claiming huge `row_count` beyond fixed-column byte size or cell cap must fail before allocation.
#[test]
fn columnar_oom_rejected() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&260_000u32.to_le_bytes());
    payload.push(1);
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.push(b'x');
    payload.push(WireColType::Int64 as u8);
    payload.resize(payload.len() + 32_500, 0);
    assert!(matches!(
        decode_columnar_chunk(&payload, None),
        Err(ZenonError::Corruption(_))
    ));

    let mut null_bomb = Vec::new();
    null_bomb.extend_from_slice(&2u16.to_le_bytes());
    null_bomb.extend_from_slice(&200_000u32.to_le_bytes());
    null_bomb.push(1);
    for name in *b"ab" {
        null_bomb.extend_from_slice(&1u16.to_le_bytes());
        null_bomb.push(name);
        null_bomb.push(WireColType::Null as u8);
    }
    null_bomb.resize(null_bomb.len() + 50_000, 0);
    assert!(matches!(
        decode_columnar_chunk(&null_bomb, None),
        Err(ZenonError::Corruption(_))
    ));
}
