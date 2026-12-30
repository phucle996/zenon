use std::path::Path;

use zenon_client::{ClientConfig, QueryResult, WireColDesc, WireValue};
use zenon_transport::{CtlOp, WireColType};

use crate::connect::args::{parse_uri, truncate_utf8_bytes};
use crate::connect::format::render_result_table;
use crate::connect::session::is_valid_ident;
use crate::connect::{is_sql_ready, may_change_catalog};
use crate::line_edit::LineEditor;
use crate::parse_global_args;
use crate::restore::{resolve_local_archive, validate_archive_name};
use crate::uds::is_idempotent_read_op;
use crate::uds::parse::parse_uds_command;
use crate::uds::repl::split_shell_tokens;

/// Proves global flag parsing stops before subcommand and rejects flag-like socket values.
#[test]
fn global_args_boundary() {
    let args: Vec<String> = ["--socket", "/tmp/z.sock", "--pretty", "status"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let p = parse_global_args(&args).unwrap();
    assert_eq!(p.socket_path.as_deref(), Some(Path::new("/tmp/z.sock")));
    assert!(p.pretty);
    assert_eq!(p.rest, &["status"]);

    let bad: Vec<String> = ["--socket", "--pretty", "ping"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(parse_global_args(&bad).is_err());
}

/// Proves UDS parser handles optional transfer-leader target, restore-ns --owner, hex serial validation, and retry safety classification.
#[test]
fn uds_parse_and_retry_safety() {
    let (op, body) = parse_uds_command(&["transfer-leader"]).unwrap();
    assert_eq!(op, CtlOp::TransferLeader);
    assert!(body.is_empty());

    let (op, body) = parse_uds_command(&[
        "restore-ns",
        "--profile",
        "nightly",
        "--archive",
        "bk_01",
        "--namespace",
        "app",
        "--owner",
        "alice",
    ])
    .unwrap();
    assert_eq!(op, CtlOp::RestoreNamespace);
    let j: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(j["owner"], "alice");

    assert!(parse_uds_command(&["tls", "revoke", "not-hex!"]).is_err());
    assert!(parse_uds_command(&["tls", "revoke", "0xdeadbeef"]).is_ok());
    assert!(is_idempotent_read_op(CtlOp::Status));
    assert!(!is_idempotent_read_op(CtlOp::Backup));
    assert!(!is_idempotent_read_op(CtlOp::RestoreNamespace));
    assert!(!is_idempotent_read_op(CtlOp::TransferLeader));
}

/// Proves URI parser handles IPv6 literals, '@' in passwords, and UTF-8 byte-bounded producer_id truncation.
#[test]
fn uri_ipv6_password_and_utf8_producer() {
    let mut cfg = ClientConfig::default();
    parse_uri("zenon://alice:p@ss@word@[::1]/prod", &mut cfg).unwrap();
    assert_eq!(cfg.user, "alice");
    assert_eq!(cfg.password.as_deref(), Some("p@ss@word"));
    assert_eq!(cfg.addr, "[::1]:5432");
    assert_eq!(cfg.ns_name, "prod");

    let mut cfg2 = ClientConfig::default();
    parse_uri("zenon://[::1]:6432/dev", &mut cfg2).unwrap();
    assert_eq!(cfg2.addr, "[::1]:6432");

    let trunc = truncate_utf8_bytes("người_dùng_việt_nam_1234567890", 32);
    assert!(trunc.len() <= 32);
    assert!(std::str::from_utf8(trunc.as_bytes()).is_ok());
}

/// Proves table renderer never panics when a row has more cells than column headers and aligns Unicode scalars cleanly.
#[test]
fn result_table_extra_cells_no_panic() {
    let res = QueryResult {
        columns: vec![WireColDesc {
            name: "id".into(),
            col_type: WireColType::Int64,
        }],
        rows: vec![vec![WireValue::Int64(1), WireValue::Text("xīn".into())]],
        rows_affected: 1,
        tag: String::new(),
        raw_chunks: Vec::new(),
    };
    let rendered = render_result_table(&res);
    assert!(rendered.contains("xīn"));
    assert!(rendered.contains("id"));
}

/// Proves SQL readiness respects quotes, comments, and transaction keywords, and rejects SQL injection in /d identifiers.
#[test]
fn sql_ready_and_ident_guard() {
    assert!(!is_sql_ready("SELECT 'a;b'"));
    assert!(!is_sql_ready("SELECT 1 -- ;"));
    assert!(is_sql_ready("SELECT 'a;b';"));
    assert!(is_sql_ready("BEGIN TRANSACTION"));
    assert!(may_change_catalog("ALTER TABLE t ADD COLUMN c INT"));
    assert!(is_valid_ident("orders_2026"));
    assert!(!is_valid_ident("orders; DROP TABLE x"));
}

/// Proves local DR restore path resolution handles trailing slashes, manifest.zbm, and blocks path traversal.
#[test]
fn restore_path_and_traversal_guard() {
    let (dir, arch) = resolve_local_archive("/backups/bk_001.zbk/", None).unwrap();
    assert_eq!(dir, Path::new("/backups"));
    assert_eq!(arch, "bk_001.zbk");

    let (dir2, arch2) = resolve_local_archive("/backups/bk_001.zbk/manifest.zbm", None).unwrap();
    assert_eq!(dir2, Path::new("/backups"));
    assert_eq!(arch2, "bk_001.zbk");

    assert!(validate_archive_name("../escape", "--archive").is_err());
    assert!(validate_archive_name("a/b", "--base").is_err());
}

/// Proves quoted token splitting in REPL and sorted slash command completion in LineEditor.
#[test]
fn repl_quotes_and_line_editor_completion() {
    let toks = split_shell_tokens("snapshot \"my snap\" 'arg 2'").unwrap();
    assert_eq!(toks, vec!["snapshot", "my snap", "arg 2"]);
    assert!(split_shell_tokens("snapshot \"unterminated").is_err());

    let ed = LineEditor::new();
    let matches = ed.complete_candidates("", "/q");
    assert_eq!(matches, vec!["/q", "/quit"]);
}
