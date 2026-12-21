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
