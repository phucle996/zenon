use std::ffi::CStr;
use std::ptr;

use zenon_client::{QueryResult, WireColDesc, WireColType, WireValue};
use zenon_core::{UlidGen, Uuid7Gen, format_ulid_string, format_uuid_string};

use crate::query::decode_ffi_params;
use crate::*;

#[test]
fn ffi_null_safety_and_last_error() {
    let mut pool: *mut ZenonPool = ptr::null_mut();
    // SAFETY: Testing explicit null-pointer validation paths across all FFI entrypoints.
    unsafe {
        assert_eq!(
            zenon_pool_connect(ptr::null(), &mut pool),
            ZenonStatus::InvalidArg
        );
        let err = CStr::from_ptr(zenon_last_error()).to_str().unwrap();
        assert!(err.contains("cfg"));

        let missing_prod_cfg = ZenonConfig {
            addr: c"127.0.0.1:5434".as_ptr(),
            ns_name: c"default".as_ptr(),
            user: c"zenon".as_ptr(),
            password: ptr::null(),
            producer_id: ptr::null(),
            tls_ca_pem: ptr::null(),
            tls_cert_pem: ptr::null(),
            tls_key_pem: ptr::null(),
            server_name: ptr::null(),
            max_conns: 1,
        };
        assert_eq!(
            zenon_pool_connect(&missing_prod_cfg, &mut pool),
            ZenonStatus::InvalidArg
        );
        let prod_err = CStr::from_ptr(zenon_last_error()).to_str().unwrap();
        assert!(prod_err.contains("producer_id"));

        assert_eq!(zenon_pool_ping(ptr::null_mut()), ZenonStatus::InvalidArg);
        assert_eq!(
            CStr::from_ptr(zenon_sdk_version()).to_str().unwrap(),
            "0.3.0"
        );
        assert_eq!(
            zenon_query(ptr::null_mut(), ptr::null(), ptr::null_mut()),
            ZenonStatus::InvalidArg
        );
        let mut out_res: *mut ZenonResult = ptr::null_mut();
        assert_eq!(
            zenon_query_params(ptr::null_mut(), ptr::null(), ptr::null(), 0, &mut out_res),
            ZenonStatus::InvalidArg
        );
        assert_eq!(
            zenon_tx_query_params(ptr::null_mut(), ptr::null(), ptr::null(), 0, &mut out_res),
            ZenonStatus::InvalidArg
        );
        assert_eq!(zenon_result_chunk_count(ptr::null()), 0);
        assert_eq!(zenon_result_row_count(ptr::null()), 0);
        assert_eq!(zenon_result_col_count(ptr::null()), 0);
        assert_eq!(zenon_result_rows_affected(ptr::null()), 0);
        assert!(zenon_result_col_name(ptr::null(), 0).is_null());
        assert_eq!(zenon_result_col_type(ptr::null(), 0), 0);
        assert_eq!(zenon_result_is_null(ptr::null(), 0, 0), -1);

        let mut ptr_out: *const u8 = ptr::null();
        let mut len_out: usize = 0;
        let mut col_flag: u8 = 0;
        assert_eq!(
            zenon_result_chunk_raw(ptr::null(), 0, &mut ptr_out, &mut len_out, &mut col_flag),
            ZenonStatus::InvalidArg
        );

        zenon_pool_close(ptr::null_mut());
        zenon_stmt_close(ptr::null_mut());
        zenon_result_free(ptr::null_mut());
    }
}

#[test]
fn ffi_uuid_ulid_format_and_params() {
    let u = Uuid7Gen::next_id();
    let l = UlidGen::next_id();
    let u_str = format_uuid_string(&u);
    let l_str = format_ulid_string(&l);
    let qr = QueryResult {
        columns: vec![
            WireColDesc {
                name: "u".into(),
                col_type: WireColType::Uuid,
            },
            WireColDesc {
                name: "l".into(),
                col_type: WireColType::Ulid,
            },
        ],
        rows: vec![vec![WireValue::Uuid(u), WireValue::Ulid(l)]],
        rows_affected: 1,
        tag: "SELECT 1".into(),
        raw_chunks: Vec::new(),
    };
    let res = Box::into_raw(Box::new(ZenonResult::from_query_result(qr)));
    // SAFETY: `res` is a valid non-null pointer created above and freed below.
    unsafe {
        assert_eq!(zenon_result_col_type(res, 0), 7);
        assert_eq!(zenon_result_col_type(res, 1), 8);
        let mut ptr_out: *const u8 = ptr::null();
        let mut len_out: usize = 0;
        assert_eq!(
            zenon_result_get_bytes(res, 0, 0, &mut ptr_out, &mut len_out),
            ZenonStatus::Ok
        );
        assert_eq!(
            std::slice::from_raw_parts(ptr_out, len_out),
            u_str.as_bytes()
        );
        assert_eq!(
            zenon_result_get_bytes(res, 0, 1, &mut ptr_out, &mut len_out),
            ZenonStatus::Ok
        );
        assert_eq!(
            std::slice::from_raw_parts(ptr_out, len_out),
            l_str.as_bytes()
        );
        zenon_result_free(res);
    }

    let params = [
        ZenonParam {
            tag: 7,
            _pad: [0; 7],
            i64_val: 0,
            f64_val: 0.0,
            bytes_ptr: u.as_ptr(),
            bytes_len: u.len(),
        },
        ZenonParam {
            tag: 8,
            _pad: [0; 7],
            i64_val: 0,
            f64_val: 0.0,
            bytes_ptr: l_str.as_ptr(),
            bytes_len: l_str.len(),
        },
    ];
    let decoded = decode_ffi_params(params.as_ptr(), params.len()).unwrap();
    assert_eq!(decoded, vec![WireValue::Uuid(u), WireValue::Ulid(l)]);
}
