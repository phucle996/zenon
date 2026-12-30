use zenon_core::{Result, ZenonError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TomlValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<TomlValue>),
}

impl TomlValue {
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::Str(_) => "string",
            Self::Int(_) => "integer",
            Self::Bool(_) => "boolean",
            Self::Array(_) => "array",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TomlEntry {
    pub key: String,
    pub value: TomlValue,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TomlTable {
    pub name: String,
    pub line: usize,
    pub entries: Vec<TomlEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TomlDocument {
    pub root: Vec<TomlEntry>,
    pub tables: Vec<TomlTable>,
    pub array_tables: Vec<TomlTable>,
}

#[derive(Clone, Copy)]
enum ActiveTarget {
    Root,
    Table(usize),
    ArrayTable(usize),
}

fn syntax_err(line: usize, msg: impl AsRef<str>) -> ZenonError {
    ZenonError::InvalidArg(format!("zenon.toml:{line}: {}", msg.as_ref()))
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_valid_key(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_key_char)
}

fn is_valid_section_name(s: &str) -> bool {
    !s.is_empty() && s.split('.').all(is_valid_key)
}

fn check_trailing(rest: &str, line: usize) -> Result<()> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(());
    }
    Err(syntax_err(
        line,
        format!("unexpected trailing token '{trimmed}'"),
    ))
}

fn parse_quoted_string(src: &str, line: usize) -> Result<(String, &str)> {
    let mut out = String::new();
    let mut chars = src[1..].char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                return Ok((out, &src[1 + idx + 1..]));
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(syntax_err(line, "unterminated escape sequence in string"));
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => {
                        return Err(syntax_err(
                            line,
                            format!("unsupported escape sequence '\\{other}'"),
                        ));
                    }
                }
            }
            c if (c as u32) < 0x20 || c == '\x7f' => {
                return Err(syntax_err(line, "unescaped control character in string"));
            }
            other => out.push(other),
        }
    }
    Err(syntax_err(line, "unterminated string literal"))
}

fn parse_integer(token: &str, line: usize) -> Result<i64> {
    let (neg, digits) = if let Some(rest) = token.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = token.strip_prefix('+') {
        (false, rest)
    } else {
        (false, token)
    };

    let bytes = digits.as_bytes();
    if bytes.is_empty() {
        return Err(syntax_err(line, format!("invalid value '{token}'")));
    }
    if bytes[0] == b'_' || bytes[bytes.len() - 1] == b'_' {
        return Err(syntax_err(line, format!("invalid integer '{token}'")));
    }

    let mut acc: i64 = 0;
    let mut prev_underscore = false;
    for &b in bytes {
        if b == b'_' {
            if prev_underscore {
                return Err(syntax_err(line, format!("invalid integer '{token}'")));
            }
            prev_underscore = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(syntax_err(line, format!("invalid value '{token}'")));
        }
        prev_underscore = false;
        let digit = i64::from(b - b'0');
        acc = if neg {
            acc.checked_mul(10).and_then(|v| v.checked_sub(digit))
        } else {
            acc.checked_mul(10).and_then(|v| v.checked_add(digit))
        }
        .ok_or_else(|| syntax_err(line, format!("integer out of range '{token}'")))?;
    }

    Ok(acc)
}

fn parse_array(src: &str, line: usize, depth: usize) -> Result<(TomlValue, &str)> {
    if depth >= 8 {
        return Err(syntax_err(line, "inline array nesting depth exceeded"));
    }
    let mut cur = &src[1..];
    let mut items = Vec::new();
    loop {
        cur = cur.trim_start();
        if let Some(after) = cur.strip_prefix(']') {
            return Ok((TomlValue::Array(items), after));
        }
        if cur.is_empty() || cur.starts_with('#') {
            return Err(syntax_err(line, "unterminated inline array"));
        }
        let (val, rest) = parse_value(cur, line, depth + 1)?;
        items.push(val);
        cur = rest.trim_start();
        if let Some(after) = cur.strip_prefix(',') {
            cur = after;
            continue;
        }
        if let Some(after) = cur.strip_prefix(']') {
            return Ok((TomlValue::Array(items), after));
        }
        return Err(syntax_err(line, "expected ',' or ']' in inline array"));
    }
}

fn parse_value(src: &str, line: usize, depth: usize) -> Result<(TomlValue, &str)> {
    let s = src.trim_start();
    if s.is_empty() || s.starts_with('#') {
        return Err(syntax_err(line, "missing value"));
    }
    if s.starts_with('"') {
        let (text, rest) = parse_quoted_string(s, line)?;
        return Ok((TomlValue::Str(text), rest));
    }
    if s.starts_with('[') {
        return parse_array(s, line, depth);
    }

    let end = s
        .find(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ']' | '#'))
        .unwrap_or(s.len());
    let token = &s[..end];
    let rest = &s[end..];
    match token {
        "true" => Ok((TomlValue::Bool(true), rest)),
        "false" => Ok((TomlValue::Bool(false), rest)),
        _ => Ok((TomlValue::Int(parse_integer(token, line)?), rest)),
    }
}

pub(crate) fn parse_toml(src: &str) -> Result<TomlDocument> {
    let mut doc = TomlDocument::default();
    let mut target = ActiveTarget::Root;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line)
        } else {
            raw_line
        };
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(after_open) = trimmed.strip_prefix("[[") {
            let Some(close_idx) = after_open.find("]]") else {
                return Err(syntax_err(line_no, "unterminated array table header"));
            };
            let name = after_open[..close_idx].trim();
            check_trailing(&after_open[close_idx + 2..], line_no)?;
            if !is_valid_section_name(name) {
                return Err(syntax_err(
                    line_no,
                    format!("invalid array table name '{name}'"),
                ));
            }
            if doc.tables.iter().any(|t| t.name == name) {
                return Err(syntax_err(
                    line_no,
                    format!("cannot redefine table '[{name}]' as array table"),
                ));
            }
            let table_idx = doc.array_tables.len();
            doc.array_tables.push(TomlTable {
                name: name.to_string(),
                line: line_no,
                entries: Vec::new(),
            });
            target = ActiveTarget::ArrayTable(table_idx);
            continue;
        }

        if let Some(after_open) = trimmed.strip_prefix('[') {
            let Some(close_idx) = after_open.find(']') else {
                return Err(syntax_err(line_no, "unterminated table header"));
            };
            let name = after_open[..close_idx].trim();
            check_trailing(&after_open[close_idx + 1..], line_no)?;
            if !is_valid_section_name(name) {
                return Err(syntax_err(line_no, format!("invalid table name '{name}'")));
            }
            if doc.tables.iter().any(|t| t.name == name)
                || doc.array_tables.iter().any(|t| t.name == name)
            {
                return Err(syntax_err(
                    line_no,
                    format!("duplicate table header '[{name}]'"),
                ));
            }
            let table_idx = doc.tables.len();
            doc.tables.push(TomlTable {
                name: name.to_string(),
                line: line_no,
                entries: Vec::new(),
            });
            target = ActiveTarget::Table(table_idx);
            continue;
        }

        let Some(eq_idx) = trimmed.find('=') else {
            return Err(syntax_err(line_no, "expected 'key = value' assignment"));
        };
        let key = trimmed[..eq_idx].trim();
        if !is_valid_key(key) {
            return Err(syntax_err(line_no, format!("invalid key '{key}'")));
        }
        let (value, rest) = parse_value(&trimmed[eq_idx + 1..], line_no, 0)?;
        check_trailing(rest, line_no)?;

        let entries = match target {
            ActiveTarget::Root => &mut doc.root,
            ActiveTarget::Table(i) => &mut doc.tables[i].entries,
            ActiveTarget::ArrayTable(i) => &mut doc.array_tables[i].entries,
        };
        if entries.iter().any(|e| e.key == key) {
            return Err(syntax_err(line_no, format!("duplicate key '{key}'")));
        }
        entries.push(TomlEntry {
            key: key.to_string(),
            value,
            line: line_no,
        });
    }

    Ok(doc)
}
