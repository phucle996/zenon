use std::io::{self, Read, Write};

const SLASH_CMDS: &[&str] = &[
    "/c",
    "/d",
    "/db",
    "/dl",
    "/map",
    "/dn",
    "/dr",
    "/dt",
    "/help",
    "/listen",
    "/notify",
    "/q",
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

struct RawTermGuard {
    orig: libc::termios,
    active: bool,
}

impl RawTermGuard {
    fn enter() -> Self {
        let fd = libc::STDIN_FILENO;
        // SAFETY: `termios` is POD and initialized by `tcgetattr` before any reads.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is STDIN_FILENO and `orig` is valid mutable memory.
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Self {
                orig,
                active: false,
            };
        }
        let mut raw = orig;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
        raw.c_iflag &= !(libc::IXON | libc::ICRNL);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: Restored unconditionally in `Drop`.
        let ok = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } == 0;
        Self { orig, active: ok }
    }
}

impl Drop for RawTermGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Restores original terminal attributes saved by `tcgetattr`.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
            }
        }
    }
}

pub(crate) struct LineEditor {
    history: Vec<String>,
    tables: Vec<String>,
    boxes: Vec<String>,
}

impl LineEditor {
    pub(crate) fn new() -> Self {
        Self {
            history: Vec::with_capacity(64),
            tables: Vec::new(),
            boxes: Vec::new(),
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
        if self.history.last().is_some_and(|prev| prev == trimmed) {
            return;
        }
        if self.history.len() >= 500 {
            self.history.remove(0);
        }
        self.history.push(trimmed.to_owned());
    }

    pub(crate) fn read_line(&mut self, prompt: &str) -> io::Result<ReadOutcome> {
        let _raw = RawTermGuard::enter();
        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();

        let mut chars: Vec<char> = Vec::with_capacity(128);
        let mut cursor: usize = 0;
        let mut hist_idx: Option<usize> = None;
        let mut saved_draft: Vec<char> = Vec::new();
        let mut last_was_tab = false;

        redraw(&mut stdout, prompt, &chars, cursor)?;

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
                        redraw(&mut stdout, prompt, &chars, cursor)?;
                    }
                }
                0x7f | 0x08 => {
                    if cursor > 0 {
                        cursor -= 1;
                        chars.remove(cursor);
                        redraw(&mut stdout, prompt, &chars, cursor)?;
                    }
                }
                0x01 => {
                    cursor = 0;
                    redraw(&mut stdout, prompt, &chars, cursor)?;
                }
                0x05 => {
                    cursor = chars.len();
                    redraw(&mut stdout, prompt, &chars, cursor)?;
                }
                0x15 => {
                    chars.drain(..cursor);
                    cursor = 0;
                    redraw(&mut stdout, prompt, &chars, cursor)?;
                }
                0x0b => {
                    chars.truncate(cursor);
                    redraw(&mut stdout, prompt, &chars, cursor)?;
                }
                0x17 => {
                    while cursor > 0 && chars[cursor - 1].is_whitespace() {
                        cursor -= 1;
                        chars.remove(cursor);
                    }
                    while cursor > 0 && !chars[cursor - 1].is_whitespace() {
                        cursor -= 1;
                        chars.remove(cursor);
                    }
                    redraw(&mut stdout, prompt, &chars, cursor)?;
                }
                0x0c => {
                    stdout.write_all(b"\x1b[2J\x1b[H")?;
                    redraw(&mut stdout, prompt, &chars, cursor)?;
                }
                b'\t' => {
                    self.handle_tab(&mut stdout, prompt, &mut chars, &mut cursor, last_was_tab)?;
                    last_was_tab = true;
                }
                0x1b => {
                    let mut seq = [0u8; 2];
                    if stdin.read_exact(&mut seq).is_err() {
                        continue;
                    }
                    if seq[0] != b'[' {
                        continue;
                    }
                    match seq[1] {
                        b'A' => {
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
                                redraw(&mut stdout, prompt, &chars, cursor)?;
                            }
                        }
                        b'B' => {
                            if let Some(i) = hist_idx {
                                if i + 1 < self.history.len() {
                                    hist_idx = Some(i + 1);
                                    chars = self.history[i + 1].chars().collect();
                                } else {
                                    hist_idx = None;
                                    chars = saved_draft.clone();
                                }
                                cursor = chars.len();
                                redraw(&mut stdout, prompt, &chars, cursor)?;
                            }
                        }
                        b'C' => {
                            if cursor < chars.len() {
                                cursor += 1;
                                redraw(&mut stdout, prompt, &chars, cursor)?;
                            }
                        }
                        b'D' => {
                            if cursor > 0 {
                                cursor -= 1;
                                redraw(&mut stdout, prompt, &chars, cursor)?;
                            }
                        }
                        b'H' => {
                            cursor = 0;
                            redraw(&mut stdout, prompt, &chars, cursor)?;
                        }
                        b'F' => {
                            cursor = chars.len();
                            redraw(&mut stdout, prompt, &chars, cursor)?;
                        }
                        b'3' => {
                            let mut tilde = [0u8; 1];
                            let _ = stdin.read_exact(&mut tilde);
                            if tilde[0] == b'~' && cursor < chars.len() {
                                chars.remove(cursor);
                                redraw(&mut stdout, prompt, &chars, cursor)?;
                            }
                        }
                        _ => {}
                    }
                }
                b if b >= 0x20 => {
                    if let Some(ch) = read_utf8_char(&mut stdin, b)? {
                        chars.insert(cursor, ch);
                        cursor += 1;
                        redraw(&mut stdout, prompt, &chars, cursor)?;
                    }
                }
                _ => {}
            }
        }
    }

    fn handle_tab<W: Write>(
        &self,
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

        let candidates = self.complete_candidates(before_trimmed, &prefix);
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
            return redraw(out, prompt, chars, *cursor);
        }

        let lcp = longest_common_prefix(&candidates);
        if lcp.len() > prefix.len() {
            let rep: Vec<char> = lcp.chars().collect();
            let new_cursor = word_start + rep.len();
            chars.splice(word_start..*cursor, rep);
            *cursor = new_cursor;
            return redraw(out, prompt, chars, *cursor);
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
            redraw(out, prompt, chars, *cursor)?;
        }
        Ok(())
    }

    fn complete_candidates<'a>(&'a self, before: &str, prefix: &str) -> Vec<&'a str> {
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

fn redraw<W: Write>(out: &mut W, prompt: &str, chars: &[char], cursor: usize) -> io::Result<()> {
    let text: String = chars.iter().collect();
    write!(out, "\r\x1b[2K{prompt}{text}")?;
    let back = chars.len().saturating_sub(cursor);
    if back > 0 {
        write!(out, "\x1b[{back}D")?;
    }
    out.flush()
}
