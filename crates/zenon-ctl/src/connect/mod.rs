pub(crate) mod args;
pub(crate) mod format;
pub(crate) mod session;
mod stream;

use std::io::{self, BufRead, IsTerminal};

use crate::connect::args::{CONNECT_USAGE, parse_connect_args};
use crate::connect::session::{Session, SlashOutcome};
use crate::line_edit::{LineEditor, ReadOutcome};

pub(crate) fn is_slash_cmd(trimmed: &str) -> bool {
    (trimmed.starts_with('/') && !trimmed.starts_with("/*"))
        || trimmed.eq_ignore_ascii_case("exit")
        || trimmed.eq_ignore_ascii_case("quit")
}

pub(crate) fn is_sql_ready(sql_buf: &str) -> bool {
    let trimmed = sql_buf.trim();
    if trimmed.eq_ignore_ascii_case("BEGIN")
        || trimmed.eq_ignore_ascii_case("BEGIN TRANSACTION")
        || trimmed.eq_ignore_ascii_case("COMMIT")
        || trimmed.eq_ignore_ascii_case("COMMIT TRANSACTION")
        || trimmed.eq_ignore_ascii_case("ROLLBACK")
        || trimmed.eq_ignore_ascii_case("ROLLBACK TRANSACTION")
    {
        return true;
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut last_sig: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            last_sig = Some(b);
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            last_sig = Some(b);
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            last_sig = Some(b);
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            last_sig = Some(b);
            i += 1;
            continue;
        }
        if !b.is_ascii_whitespace() {
            last_sig = Some(b);
        }
        i += 1;
    }

    !in_single && !in_double && !in_block_comment && last_sig == Some(b';')
}

pub(crate) fn may_change_catalog(stmt: &str) -> bool {
    let up = stmt.trim_start().to_ascii_uppercase();
    up.starts_with("CREATE ") || up.starts_with("DROP ") || up.starts_with("ALTER ")
}

pub(crate) fn run_connect(args: &[String]) -> i32 {
    let parsed = match parse_connect_args(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            println!("{CONNECT_USAGE}");
            return 0;
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let addr = parsed.cfg.addr.clone();
    let mut sess = match Session::connect(parsed.cfg, parsed.prompt_password) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: connect failed: {msg}");
            return 1;
        }
    };

    if let Some(cmd) = parsed.command {
        let trimmed = cmd.trim();
        let res = if is_slash_cmd(trimmed) {
            sess.exec_slash(trimmed).map(|_| ())
        } else {
            sess.exec_sql(trimmed)
        };
        sess.close();
        if let Err(msg) = res {
            eprintln!("error: {msg}");
            return 1;
        }
        return 0;
    }

    let interactive = io::stdin().is_terminal();
    let mut editor = LineEditor::new();
    if interactive {
        editor.set_tables(sess.fetch_table_names());
        editor.set_boxes(sess.fetch_box_names());
        println!(
            "Connected to {addr} (ns={}, user={}, producer={})",
            sess.ns_name,
            sess.user,
            sess.pool.producer_id()
        );
        println!(
            "Type SQL ending with ';', or /dt, /db, /dr, /dl, /watch <table>, /watch-box <box>, /c <ns>, /help, /q"
        );
    }

    let mut sql_buf = String::new();
    let mut exit_code = 0;

    if interactive {
        loop {
            let tx_mark = if sess.active_tx.is_some() { "*" } else { "" };
            let prompt = if sql_buf.is_empty() {
                format!("zenon[{}@{}]{tx_mark}> ", sess.user, sess.ns_name)
            } else {
                format!("zenon[{}@{}]{tx_mark}-> ", sess.user, sess.ns_name)
            };
            let line = match editor.read_line(&prompt) {
                Ok(ReadOutcome::Line(l)) => l,
                Ok(ReadOutcome::Interrupted) => {
                    sql_buf.clear();
                    continue;
                }
                Ok(ReadOutcome::Eof) => break,
                Err(e) => {
                    eprintln!("error: {e}");
                    exit_code = 1;
                    break;
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            editor.push_history(trimmed);
            if sql_buf.is_empty() && is_slash_cmd(trimmed) {
                match sess.exec_slash(trimmed) {
                    Ok(SlashOutcome::Quit) => break,
                    Ok(SlashOutcome::Reconnected) => {
                        editor.set_tables(sess.fetch_table_names());
                        editor.set_boxes(sess.fetch_box_names());
                    }
                    Ok(SlashOutcome::Continue) => {}
                    Err(msg) => eprintln!("error: {msg}"),
                }
                continue;
            }
            if !sql_buf.is_empty() {
                sql_buf.push('\n');
            }
            sql_buf.push_str(trimmed);
            if !is_sql_ready(&sql_buf) {
                continue;
            }
            let stmt = std::mem::take(&mut sql_buf);
            if let Err(msg) = sess.exec_sql(&stmt) {
                eprintln!("error: {msg}");
            } else if may_change_catalog(&stmt) {
                editor.set_tables(sess.fetch_table_names());
                editor.set_boxes(sess.fetch_box_names());
            }
        }
    } else {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    eprintln!("error: {e}");
                    exit_code = 1;
                    break;
                }
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if sql_buf.is_empty() && is_slash_cmd(trimmed) {
                match sess.exec_slash(trimmed) {
                    Ok(SlashOutcome::Quit) => break,
                    Ok(SlashOutcome::Continue | SlashOutcome::Reconnected) => {}
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        exit_code = 1;
                        break;
                    }
                }
                continue;
            }
            if !sql_buf.is_empty() {
                sql_buf.push('\n');
            }
            sql_buf.push_str(trimmed);
            if !is_sql_ready(&sql_buf) {
                continue;
            }
            let stmt = std::mem::take(&mut sql_buf);
            if let Err(msg) = sess.exec_sql(&stmt) {
                eprintln!("error: {msg}");
                exit_code = 1;
                break;
            }
        }
    }

    if !sql_buf.trim().is_empty()
        && let Err(msg) = sess.exec_sql(&sql_buf)
    {
        eprintln!("error: {msg}");
        if !interactive {
            exit_code = 1;
        }
    }
    sess.close();
    exit_code
}
