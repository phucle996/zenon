use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Read, Write};

use crate::term::{TermGuard, stdin_byte_ready};

const MAX_HISTORY: usize = 500;
const ESC_POLL_MS: i32 = 25;

const SLASH_CMDS: &[&str] = &[
    "/c",
    "/connect",
    "/d",
    "/db",
    "/dl",
    "/dn",
    "/dr",
    "/dt",
    "/help",
    "/listen",
    "/map",
    "/notify",
    "/q",
    "/quit",
    "/timing",
    "/watch",
    "/watch-box",
];

const SQL_KEYWORDS: &[&str] = &[
    "ACK",
    "ALTER",
    "ANALYZE",
    "AND",
    "APPLY",
    "AS",
    "ASC",
    "BEGIN",
    "BIGINT",
    "BIGSERIAL",
    "BOOLEAN",
    "BOX",
    "BOXES",
    "BY",
    "CLAIM",
    "COMMIT",
    "CONFLICT",
    "CONSUME",
    "COUNT",
    "CREATE",
    "DEDUP",
    "DELETE",
    "DESC",
    "DESCRIBE",
    "DISTINCT",
    "DOUBLE PRECISION",
    "DROP",
    "EXPLAIN",
    "FALSE",
    "FOR",
    "FROM",
    "GRANT",
    "GROUP",
    "HAVING",
    "IN",
    "INDEX",
    "INSERT",
    "INTO",
    "IS",
    "JOIN",
    "JSON",
    "KEY",
    "LEASE",
    "LEFT",
    "LIMIT",
    "LOCKED",
    "MAX_BYTES",
    "MAX_CONNS",
    "MAX_DISK_MB",
    "MAX_RAM_MB",
    "MODE",
    "NACK",
    "NAMESPACE",
    "NAMESPACES",
    "NOT",
    "NOTHING",
    "NOWAIT",
    "NULL",
    "ON",
    "OR",
    "ORDER",
    "OWNER",
    "PASSWORD",
    "PAYLOAD",
    "PEEK",
    "PERMISSIONS",
    "PG_ADVISORY_LOCK",
    "PG_ADVISORY_LOCK_SHARED",
    "PG_ADVISORY_UNLOCK",
    "PG_ADVISORY_UNLOCK_ALL",
    "PG_ADVISORY_XACT_LOCK",
    "PG_TRY_ADVISORY_LOCK",
    "POP",
    "PRIMARY KEY",
    "PUSH",
    "QUEUE",
    "RESET",
    "RESUME",
    "RETURNING",
    "REVOKE",
    "RING",
    "ROLE",
    "ROLES",
    "ROLLBACK",
    "RULE",
    "RULES",
    "SELECT",
    "SEQ",
    "SET",
    "SHARE",
    "SHOW",
    "SKIP",
    "SNOWFLAKE",
    "SUSPEND",
    "TABLE",
    "TABLES",
    "TEXT",
    "TIMESTAMP",
    "TRANSFER",
    "TRUE",
    "TTL",
    "ULID",
    "UPDATE",
    "USER",
    "USERS",
    "UUID4",
    "UUID7",
    "VALUES",
    "WHEN",
    "WHERE",
    "WITH",
    "ZENON_LOCKS",
];

pub(crate) enum ReadOutcome {
    Line(String),
    Interrupted,
    Eof,
}

enum EscKey {
    None,
    Up,
    Down,
    Right,
    Left,
    Home,
    End,
    Delete,
}

pub(crate) struct LineEditor {
    history: VecDeque<String>,
    tables: Vec<String>,
    boxes: Vec<String>,
    render_buf: String,
}

impl LineEditor {
    pub(crate) fn new() -> Self {
        Self {
            history: VecDeque::with_capacity(64),
            tables: Vec::new(),
            boxes: Vec::new(),
            render_buf: String::with_capacity(256),
        }
    }

    pub(crate) fn set_tables(&mut self, tables: Vec<String>) {
        self.tables = tables;
        self.tables.sort();
        self.tables.dedup();
    }

    pub(crate) fn set_boxes(&mut self, boxes: Vec<String>) {
        self.boxes = boxes;
        self.boxes.sort();
        self.boxes.dedup();
    }

    pub(crate) fn push_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.back().is_some_and(|prev| prev == trimmed) {
            return;
        }
        if self.history.len() >= MAX_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(trimmed.to_owned());
    }

    pub(crate) fn read_line(&mut self, prompt: &str) -> io::Result<ReadOutcome> {
        let raw = TermGuard::enter_raw();
        if !raw.is_active() {
            let mut stdout = io::stdout().lock();
            write!(stdout, "{prompt}")?;
            stdout.flush()?;
            let mut line = String::new();
            let n = io::stdin().read_line(&mut line)?;
            if n == 0 {
                return Ok(ReadOutcome::Eof);
            }
            return Ok(ReadOutcome::Line(
                line.trim_end_matches(&['\r', '\n'][..]).to_owned(),
            ));
        }

        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();

        let mut chars: Vec<char> = Vec::with_capacity(128);
        let mut cursor: usize = 0;
        let mut hist_idx: Option<usize> = None;
        let mut saved_draft: Vec<char> = Vec::new();
        let mut last_was_tab = false;

        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;

        let mut byte = [0u8; 1];
        loop {
            match stdin.read(&mut byte) {
                Ok(0) => return Ok(ReadOutcome::Eof),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            let b = byte[0];
            if b != b'\t' {
                last_was_tab = false;
            }
            match b {
                b'\r' | b'\n' => {
                    stdout.write_all(b"\r\n")?;
                    stdout.flush()?;
                    return Ok(ReadOutcome::Line(chars.into_iter().collect()));
                }
                0x03 => {
                    stdout.write_all(b"^C\r\n")?;
                    stdout.flush()?;
                    return Ok(ReadOutcome::Interrupted);
                }
                0x04 => {
                    if chars.is_empty() {
                        stdout.write_all(b"\r\n")?;
                        stdout.flush()?;
                        return Ok(ReadOutcome::Eof);
                    }
                    if cursor < chars.len() {
                        chars.remove(cursor);
                        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                    }
                }
                0x7f | 0x08 => {
                    if cursor > 0 {
                        cursor -= 1;
                        chars.remove(cursor);
                        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                    }
                }
                0x01 => {
                    cursor = 0;
                    redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                }
                0x05 => {
                    cursor = chars.len();
                    redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                }
                0x15 => {
                    chars.drain(..cursor);
                    cursor = 0;
                    redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                }
                0x0b => {
                    chars.truncate(cursor);
                    redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                }
                0x17 => {
                    let mut start = cursor;
                    while start > 0 && chars[start - 1].is_whitespace() {
                        start -= 1;
                    }
                    while start > 0 && !chars[start - 1].is_whitespace() {
                        start -= 1;
                    }
                    if start < cursor {
                        chars.drain(start..cursor);
                        cursor = start;
                        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                    }
                }
                0x0c => {
                    stdout.write_all(b"\x1b[2J\x1b[H")?;
                    redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                }
                b'\t' => {
                    self.handle_tab(&mut stdout, prompt, &mut chars, &mut cursor, last_was_tab)?;
                    last_was_tab = true;
                }
                0x1b => match read_escape_key(&mut stdin) {
                    EscKey::Up => {
                        if !self.history.is_empty() {
                            let next = match hist_idx {
                                None => {
                                    saved_draft = chars.clone();
                                    self.history.len() - 1
                                }
                                Some(0) => 0,
                                Some(i) => i - 1,
                            };
                            hist_idx = Some(next);
                            chars = self.history[next].chars().collect();
                            cursor = chars.len();
                            redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                        }
                    }
                    EscKey::Down => {
                        if let Some(i) = hist_idx {
                            if i + 1 < self.history.len() {
                                hist_idx = Some(i + 1);
                                chars = self.history[i + 1].chars().collect();
                            } else {
                                hist_idx = None;
                                chars = saved_draft.clone();
                            }
                            cursor = chars.len();
                            redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                        }
                    }
                    EscKey::Right => {
                        if cursor < chars.len() {
                            cursor += 1;
                            redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                        }
                    }
                    EscKey::Left => {
                        if cursor > 0 {
                            cursor -= 1;
                            redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                        }
                    }
                    EscKey::Home => {
                        cursor = 0;
                        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                    }
                    EscKey::End => {
                        cursor = chars.len();
                        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                    }
                    EscKey::Delete => {
                        if cursor < chars.len() {
                            chars.remove(cursor);
                            redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                        }
                    }
                    EscKey::None => {}
                },
                b if b >= 0x20 => {
                    if let Some(ch) = read_utf8_char(&mut stdin, b)? {
                        chars.insert(cursor, ch);
                        cursor += 1;
                        redraw(&mut stdout, &mut self.render_buf, prompt, &chars, cursor)?;
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_tab<W: Write>(
        &mut self,
        out: &mut W,
        prompt: &str,
        chars: &mut Vec<char>,
        cursor: &mut usize,
        show_list: bool,
    ) -> io::Result<()> {
        let mut word_start = *cursor;
        while word_start > 0 && !is_word_sep(chars[word_start - 1]) {
            word_start -= 1;
        }
        let prefix: String = chars[word_start..*cursor].iter().collect();
        let before: String = chars[..word_start].iter().collect();
        let before_trimmed = before.trim();

        let candidates: Vec<String> = self
            .complete_candidates(before_trimmed, &prefix)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        if candidates.len() == 1 {
            let mut replacement: Vec<char> = candidates[0].chars().collect();
            if *cursor == chars.len() {
                replacement.push(' ');
            }
            let new_cursor = word_start + replacement.len();
            chars.splice(word_start..*cursor, replacement);
            *cursor = new_cursor;
            return redraw(out, &mut self.render_buf, prompt, chars, *cursor);
        }

        let refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
        let lcp = longest_common_prefix(&refs);
        if lcp.len() > prefix.len() {
            let rep: Vec<char> = lcp.chars().collect();
            let new_cursor = word_start + rep.len();
            chars.splice(word_start..*cursor, rep);
            *cursor = new_cursor;
            return redraw(out, &mut self.render_buf, prompt, chars, *cursor);
        }

        if show_list {
            out.write_all(b"\r\n")?;
            for (i, c) in candidates.iter().enumerate() {
                if i > 0 {
                    out.write_all(b"  ")?;
                }
                out.write_all(c.as_bytes())?;
            }
            out.write_all(b"\r\n")?;
            redraw(out, &mut self.render_buf, prompt, chars, *cursor)?;
        }
        Ok(())
    }

    pub(crate) fn complete_candidates<'a>(&'a self, before: &str, prefix: &str) -> Vec<&'a str> {
        if before.is_empty() && prefix.starts_with('/') {
            return SLASH_CMDS
                .iter()
                .copied()
                .filter(|c| c.starts_with(prefix))
                .collect();
        }
        let prev = before.split_whitespace().last().unwrap_or("");
        let expect_box = prev.eq_ignore_ascii_case("/watch-box")
            || prev.eq_ignore_ascii_case("box")
            || prev.eq_ignore_ascii_case("peek")
            || prev.eq_ignore_ascii_case("push")
            || prev.eq_ignore_ascii_case("claim")
            || prev.eq_ignore_ascii_case("pop")
            || prev.eq_ignore_ascii_case("ack")
            || prev.eq_ignore_ascii_case("nack");
        if expect_box {
            let low = prefix.to_ascii_lowercase();
            let mut matches: Vec<&str> = self
                .boxes
                .iter()
                .map(String::as_str)
                .filter(|b| b.to_ascii_lowercase().starts_with(&low))
                .collect();
            if !matches.is_empty() {
                matches.sort_unstable();
                return matches;
            }
        }
        let expect_table = prev.eq_ignore_ascii_case("/watch")
            || prev.eq_ignore_ascii_case("/d")
            || prev.eq_ignore_ascii_case("from")
            || prev.eq_ignore_ascii_case("into")
            || prev.eq_ignore_ascii_case("update")
            || prev.eq_ignore_ascii_case("table")
            || prev.eq_ignore_ascii_case("join")
            || prev.eq_ignore_ascii_case("describe")
            || prev.eq_ignore_ascii_case("desc");
        if expect_table {
            let low = prefix.to_ascii_lowercase();
            let mut matches: Vec<&str> = self
                .tables
                .iter()
                .map(String::as_str)
                .filter(|t| t.to_ascii_lowercase().starts_with(&low))
                .collect();
            if !matches.is_empty() {
                matches.sort_unstable();
                return matches;
            }
        }
        if prefix.is_empty() {
            return Vec::new();
        }
        let up = prefix.to_ascii_uppercase();
        SQL_KEYWORDS
            .iter()
            .copied()
            .filter(|k| k.starts_with(&up))
            .collect()
    }
}

fn read_escape_key<R: Read>(r: &mut R) -> EscKey {
    if !stdin_byte_ready(ESC_POLL_MS) {
        return EscKey::None;
    }
    let mut b1 = [0u8; 1];
    if r.read_exact(&mut b1).is_err() {
        return EscKey::None;
    }
    if b1[0] == b'O' {
        if !stdin_byte_ready(ESC_POLL_MS) {
            return EscKey::None;
        }
        let mut b2 = [0u8; 1];
        if r.read_exact(&mut b2).is_err() {
            return EscKey::None;
        }
        return match b2[0] {
            b'H' => EscKey::Home,
            b'F' => EscKey::End,
            _ => EscKey::None,
        };
    }
    if b1[0] != b'[' {
        return EscKey::None;
    }
    let mut params = [0u8; 16];
    let mut plen = 0usize;
    let mut final_byte = 0u8;
    for _ in 0..16 {
        if !stdin_byte_ready(ESC_POLL_MS) {
            return EscKey::None;
        }
        let mut ch = [0u8; 1];
        if r.read_exact(&mut ch).is_err() {
            return EscKey::None;
        }
        let c = ch[0];
        if (0x40..=0x7E).contains(&c) {
            final_byte = c;
            break;
        }
        if plen < params.len() {
            params[plen] = c;
            plen += 1;
        }
    }
    match (final_byte, &params[..plen]) {
        (b'A', []) => EscKey::Up,
        (b'B', []) => EscKey::Down,
        (b'C', []) => EscKey::Right,
        (b'D', []) => EscKey::Left,
        (b'H', []) | (b'~', b"1") | (b'~', b"7") => EscKey::Home,
        (b'F', []) | (b'~', b"4") | (b'~', b"8") => EscKey::End,
        (b'~', b"3") => EscKey::Delete,
        _ => EscKey::None,
    }
}

fn is_word_sep(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, ',' | '(' | ')' | ';' | '=')
}

fn longest_common_prefix(items: &[&str]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix: Vec<char> = first.chars().collect();
    for item in &items[1..] {
        let mut n = 0usize;
        for (a, b) in prefix.iter().zip(item.chars()) {
            if *a != b {
                break;
            }
            n += 1;
        }
        prefix.truncate(n);
    }
    prefix.into_iter().collect()
}

fn read_utf8_char<R: Read>(r: &mut R, first: u8) -> io::Result<Option<char>> {
    let width = if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else if (first & 0xF8) == 0xF0 {
        4
    } else {
        return Ok(None);
    };
    let mut buf = [0u8; 4];
    buf[0] = first;
    if width > 1 {
        r.read_exact(&mut buf[1..width])?;
    }
    Ok(std::str::from_utf8(&buf[..width])
        .ok()
        .and_then(|s| s.chars().next()))
}

fn redraw<W: Write>(
    out: &mut W,
    buf: &mut String,
    prompt: &str,
    chars: &[char],
    cursor: usize,
) -> io::Result<()> {
    buf.clear();
    let _ = write!(buf, "\r\x1b[2K{prompt}");
    for &ch in chars {
        buf.push(ch);
    }
    let back = chars.len().saturating_sub(cursor);
    if back > 0 {
        let _ = write!(buf, "\x1b[{back}D");
    }
    out.write_all(buf.as_bytes())?;
    out.flush()
}
