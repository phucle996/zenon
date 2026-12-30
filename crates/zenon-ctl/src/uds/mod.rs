pub(crate) mod parse;
pub(crate) mod repl;

use std::path::Path;
use std::time::Duration;

use zenon_transport::{CtlOp, CtlStatus, UdsClient};

const FAST_UDS_TIMEOUT: Duration = Duration::from_secs(5);
const LONG_UDS_TIMEOUT: Duration = Duration::from_secs(300);

fn status_name(status: CtlStatus) -> &'static str {
    match status {
        CtlStatus::Ok => "ok",
        CtlStatus::InvalidArg => "invalid-arg",
        CtlStatus::Unauthorized => "unauthorized",
        CtlStatus::NotFound => "not-found",
        CtlStatus::InternalError => "internal-error",
        CtlStatus::Unsupported => "unsupported",
    }
}

pub(crate) fn timeout_for_op(op: CtlOp) -> Option<Duration> {
    match op {
        CtlOp::Backup
        | CtlOp::BackupVerify
        | CtlOp::RestoreNamespace
        | CtlOp::NamespaceSnapshot
        | CtlOp::Snapshot
        | CtlOp::Seal => Some(LONG_UDS_TIMEOUT),
        _ => Some(FAST_UDS_TIMEOUT),
    }
}

pub(crate) fn is_idempotent_read_op(op: CtlOp) -> bool {
    matches!(
        op,
        CtlOp::Ping
            | CtlOp::Status
            | CtlOp::Hardware
            | CtlOp::Metrics
            | CtlOp::SlowLog
            | CtlOp::Topology
            | CtlOp::IdentityEpoch
            | CtlOp::Namespaces
            | CtlOp::WalStats
            | CtlOp::BackupVerify
    )
}

fn format_response_body(body: &[u8], pretty: bool) -> String {
    if pretty
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(body)
        && let Ok(formatted) = serde_json::to_string_pretty(&val)
    {
        return formatted;
    }
    String::from_utf8_lossy(body).into_owned()
}

pub(crate) fn print_ctl_reply(status: CtlStatus, body: &[u8], pretty: bool) -> bool {
    let text = format_response_body(body, pretty);
    if status == CtlStatus::Ok {
        println!("{text}");
        true
    } else {
        eprintln!("[{}] {text}", status_name(status));
        false
    }
}

pub(crate) fn run_uds_command(tokens: &[&str], socket_path: &Path, pretty: bool) -> i32 {
    let (op, payload) = match parse::parse_uds_command(tokens) {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let mut client = match UdsClient::connect(socket_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to connect to {}: {e}", socket_path.display());
            return 1;
        }
    };
    let _ = client.set_timeout(timeout_for_op(op));
    match client.request(op, &payload) {
        Ok((status, body)) => {
            if print_ctl_reply(status, &body, pretty) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
