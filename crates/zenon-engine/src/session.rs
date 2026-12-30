use hashbrown::HashMap;
use zenon_core::{ColType, TxId, Value};
use zenon_planner::OutputCol;
use zenon_worker::ExecResult;

use crate::SERVER_VERSION_STRING;

pub(crate) struct SessionVars {
    vars: HashMap<String, String>,
    statement_timeout_ms: u64,
    work_mem_kb_bytes: usize,
    work_mem_mb_bytes: usize,
    lock_timeout_ms: u64,
}

impl SessionVars {
    pub(crate) fn new() -> Self {
        Self {
            vars: default_session_vars_map(),
            statement_timeout_ms: 0,
            work_mem_kb_bytes: 0,
            work_mem_mb_bytes: 0,
            lock_timeout_ms: 0,
        }
    }

    #[inline]
    pub(crate) fn get(&self, lower_key: &str) -> Option<&str> {
        self.vars.get(lower_key).map(String::as_str)
    }

    pub(crate) fn set(&mut self, lower_key: String, value: String) {
        match lower_key.as_str() {
            "statement_timeout" => {
                self.statement_timeout_ms = parse_timeout_ms(&value);
            }
            "lock_timeout" => {
                self.lock_timeout_ms = parse_timeout_ms(&value);
            }
            "work_mem_kb" => {
                self.work_mem_kb_bytes = value
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0)
                    .map_or(0, |kb| kb.saturating_mul(1024));
            }
            "work_mem_mb" => {
                self.work_mem_mb_bytes = value
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0)
                    .map_or(0, |mb| mb.saturating_mul(1024 * 1024));
            }
            _ => {}
        }
        self.vars.insert(lower_key, value);
    }

    #[inline(always)]
    pub(crate) fn lock_timeout_ms(&self) -> u64 {
        self.lock_timeout_ms
    }

    #[inline]
    pub(crate) fn exec_limits(&self) -> zenon_worker::ExecLimits {
        let deadline_ns = if self.statement_timeout_ms > 0 {
            zenon_core::CoreClock::coarse_ns()
                .saturating_add(self.statement_timeout_ms.saturating_mul(1_000_000))
        } else {
            0
        };
        let max_mem_bytes = if self.work_mem_kb_bytes > 0 {
            self.work_mem_kb_bytes
        } else {
            self.work_mem_mb_bytes
        };
        zenon_worker::ExecLimits {
            deadline_ns,
            max_mem_bytes,
        }
    }
}

pub(crate) fn parse_timeout_ms(raw: &str) -> u64 {
    let s = raw.trim().trim_matches('\'').trim_matches('"').trim();
    if s.is_empty() || s == "0" {
        return 0;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(ms) = lower.strip_suffix("ms") {
        return ms.trim().parse::<u64>().unwrap_or(0);
    }
    if let Some(sec) = lower.strip_suffix('s') {
        return sec.trim().parse::<u64>().unwrap_or(0).saturating_mul(1_000);
    }
    lower.parse::<u64>().unwrap_or(0)
}


#[inline]
pub(crate) fn exec_limits_from_session(
    session_vars: &HashMap<String, String>,
) -> zenon_worker::ExecLimits {
    let deadline_ns = session_vars
        .get("statement_timeout")
        .map(|s| parse_timeout_ms(s))
        .filter(|&ms| ms > 0)
        .map_or(0, |ms| {
            zenon_core::CoreClock::coarse_ns().saturating_add(ms.saturating_mul(1_000_000))
        });
    let max_mem_bytes = if let Some(kb) = session_vars
        .get("work_mem_kb")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
    {
        kb.saturating_mul(1024)
    } else if let Some(mb) = session_vars
        .get("work_mem_mb")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
    {
        mb.saturating_mul(1024 * 1024)
    } else {
        0
    };
    zenon_worker::ExecLimits {
        deadline_ns,
        max_mem_bytes,
    }
}

pub(crate) fn default_session_var(key: &str) -> Option<&'static str> {
    match key {
        "server_version" => Some(SERVER_VERSION_STRING),
        "server_version_num" => Some("160000"),
        "transaction_isolation" => Some("repeatable read"),
        "standard_conforming_strings" => Some("on"),
        "server_encoding" => Some("UTF8"),
        "client_encoding" => Some("UTF8"),
        "datestyle" => Some("ISO, MDY"),
        "timezone" => Some("UTC"),
        "integer_datetimes" => Some("on"),
        "extra_float_digits" => Some("1"),
        "application_name" => Some(""),
        "search_path" => Some("public"),
        "max_identifier_length" => Some("63"),
        _ => None,
    }
}

pub(crate) fn default_session_vars_map() -> HashMap<String, String> {
    let mut m = HashMap::new();
    for key in [
        "server_version",
        "server_version_num",
        "transaction_isolation",
        "standard_conforming_strings",
        "server_encoding",
        "client_encoding",
        "datestyle",
        "timezone",
        "integer_datetimes",
        "extra_float_digits",
        "application_name",
        "search_path",
        "max_identifier_length",
    ] {
        if let Some(v) = default_session_var(key) {
            m.insert(key.into(), v.into());
        }
    }
    m
}

pub(crate) fn try_probe_query_common(
    sql: &str,
    conn_tx: Option<TxId>,
    last_tx_id: TxId,
) -> Option<ExecResult> {
    let bytes = sql.as_bytes();
    let first = *bytes.first()?;
    if bytes.len() > 64 || !matches!(first, b's' | b'S' | b'r' | b'R' | b'd' | b'D') {
        return None;
    }
    let mut stack_buf = [0u8; 64];
    let mut len = 0usize;
    let mut prev_ws = true;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            if !prev_ws {
                stack_buf[len] = b' ';
                len += 1;
                prev_ws = true;
            }
        } else {
            stack_buf[len] = b.to_ascii_lowercase();
            len += 1;
            prev_ws = false;
        }
    }
    if len > 0 && stack_buf[len - 1] == b' ' {
        len -= 1;
    }
    let lower = std::str::from_utf8(&stack_buf[..len]).ok()?;
    match lower {
        "select version()" => Some(single_text_result(
            "version",
            &format!("PostgreSQL {SERVER_VERSION_STRING}"),
        )),
        "select current_database()" => Some(single_text_result("current_database", "zenon")),
        "select current_schema()" | "select current_schema" => {
            Some(single_text_result("current_schema", "public"))
        }
        "select current_user" | "select user" | "select session_user" => {
            Some(single_text_result("current_user", "zenon"))
        }
        "select pg_backend_pid()" => Some(ExecResult {
            columns: vec![OutputCol {
                name: "pg_backend_pid".into(),
                col_type: ColType::Int64,
            }],
            rows: vec![vec![Value::Int64(std::process::id() as i64)]],
            rows_affected: 1,
            command_tag: "SELECT 1".into(),
            batches_yielded: 0,
        }),
        "select txid_current()" | "select pg_current_xact_id()" => {
            let id = conn_tx.unwrap_or(last_tx_id).0 as i64;
            Some(ExecResult {
                columns: vec![OutputCol {
                    name: "txid_current".into(),
                    col_type: ColType::Int64,
                }],
                rows: vec![vec![Value::Int64(id)]],
                rows_affected: 1,
                command_tag: "SELECT 1".into(),
                batches_yielded: 0,
            })
        }
        _ => {
            if lower.starts_with("reset ")
                || lower == "reset all"
                || lower.starts_with("discard ")
                || lower.starts_with("deallocate ")
            {
                let tag = lower
                    .split_whitespace()
                    .next()
                    .unwrap_or("OK")
                    .to_ascii_uppercase();
                return Some(ExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: 0,
                    command_tag: tag,
                    batches_yielded: 0,
                });
            }
            None
        }
    }
}

fn parse_lenient_set_pair(sql: &str) -> Option<(String, String)> {
    let trimmed = sql.trim();
    if trimmed.len() < 4 || !trimmed[..4].eq_ignore_ascii_case("set ") {
        return None;
    }
    let rest = trimmed[4..].trim();
    let (key, val) = if let Some((k, v)) = rest.split_once('=') {
        (k.trim(), v.trim())
    } else if let Some(pos) = rest.to_ascii_lowercase().find(" to ") {
        (rest[..pos].trim(), rest[pos + 4..].trim())
    } else {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let k = parts.next()?.trim();
        let v = parts.next().unwrap_or("").trim();
        (k, v)
    };
    let clean_key = key.to_ascii_lowercase().replace(' ', "_");
    let clean_val = val.trim_matches('\'').trim_matches('"').to_string();
    Some((clean_key, clean_val))
}

pub(crate) fn try_lenient_set_map(
    session_vars: &mut HashMap<String, String>,
    sql: &str,
) -> Option<ExecResult> {
    let (clean_key, clean_val) = parse_lenient_set_pair(sql)?;
    session_vars.insert(clean_key, clean_val);
    Some(ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: "SET".into(),
        batches_yielded: 0,
    })
}

pub(crate) fn try_lenient_set_session(session: &mut SessionVars, sql: &str) -> Option<ExecResult> {
    let (clean_key, clean_val) = parse_lenient_set_pair(sql)?;
    session.set(clean_key, clean_val);
    Some(ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: "SET".into(),
        batches_yielded: 0,
    })
}

fn single_text_result(col_name: &str, val: &str) -> ExecResult {
    ExecResult {
        columns: vec![OutputCol {
            name: col_name.into(),
            col_type: ColType::Text,
        }],
        rows: vec![vec![Value::Text(val.into())]],
        rows_affected: 1,
        command_tag: "SELECT 1".into(),
        batches_yielded: 0,
    }
}

pub(crate) fn strip_trailing_semis(sql: &str) -> &str {
    sql.trim().trim_end_matches(';').trim()
}

pub(crate) fn collapse_ws_lower(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut prev_ws = true;
    for ch in sql.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

