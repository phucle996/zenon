use zenon_core::vocab::{
    KW_CLASS_AGG, KW_CLASS_AUTO_ID, KW_CLASS_TYPE, KeywordId, keyword_class, lookup_keyword_lut_asm,
};
use zenon_core::{Result, ZenonError};

pub use zenon_core::vocab::KeywordId as Keyword;

const CONTEXTUAL_KEYWORD_MASK: u8 = KW_CLASS_TYPE | KW_CLASS_AUTO_ID | KW_CLASS_AGG;

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Keyword(KeywordId),
    Ident(String),
    QuotedIdent(String),
    IntLit(i64),
    FloatLit(f64),
    StringLit(String),
    Param(u16),
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Concat,
    DoubleColon,
    LParen,
    RParen,
    Comma,
    Dot,
    Semicolon,
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub pos: usize,
}

#[inline]
pub fn lookup_keyword(word: &str) -> Option<KeywordId> {
    let kw = lookup_keyword_lut_asm(word.as_bytes())?;
    if (keyword_class(kw) & CONTEXTUAL_KEYWORD_MASK) != 0 {
        None
    } else {
        Some(kw)
    }
}

pub fn tokenize(input: &str) -> Result<Vec<Token>> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::with_capacity((len / 4).max(8));

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(ZenonError::InvalidSql("unterminated block comment".into()));
            }
            continue;
        }

        let pos = i;
        match b {
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    pos,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    pos,
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    pos,
                });
                i += 1;
            }
            b'.' => {
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    pos,
                });
                i += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    pos,
                });
                i += 1;
            }
            b'+' => {
                tokens.push(Token {
                    kind: TokenKind::Plus,
                    pos,
                });
                i += 1;
            }
            b'-' => {
                tokens.push(Token {
                    kind: TokenKind::Minus,
                    pos,
                });
                i += 1;
            }
            b'*' => {
                tokens.push(Token {
                    kind: TokenKind::Star,
                    pos,
                });
                i += 1;
            }
            b'/' => {
                tokens.push(Token {
                    kind: TokenKind::Slash,
                    pos,
                });
                i += 1;
            }
            b'%' => {
                tokens.push(Token {
                    kind: TokenKind::Percent,
                    pos,
                });
                i += 1;
            }
            b'=' => {
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    pos,
                });
                i += 1;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'=' => {
                tokens.push(Token {
                    kind: TokenKind::Neq,
                    pos,
                });
                i += 2;
            }
            b'<' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token {
                        kind: TokenKind::Le,
                        pos,
                    });
                    i += 2;
                } else if i + 1 < len && bytes[i + 1] == b'>' {
                    tokens.push(Token {
                        kind: TokenKind::Neq,
                        pos,
                    });
                    i += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Lt,
                        pos,
                    });
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < len && bytes[i + 1] == b'=' {
                    tokens.push(Token {
                        kind: TokenKind::Ge,
                        pos,
                    });
                    i += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Gt,
                        pos,
                    });
                    i += 1;
                }
            }
            b'|' if i + 1 < len && bytes[i + 1] == b'|' => {
                tokens.push(Token {
                    kind: TokenKind::Concat,
                    pos,
                });
                i += 2;
            }
            b':' if i + 1 < len && bytes[i + 1] == b':' => {
                tokens.push(Token {
                    kind: TokenKind::DoubleColon,
                    pos,
                });
                i += 2;
            }
            b'$' => {
                i += 1;
                let start = i;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i == start {
                    return Err(ZenonError::InvalidSql(format!(
                        "expected parameter index after '$' at {pos}"
                    )));
                }
                let idx: u16 = input[start..i].parse().map_err(|_| {
                    ZenonError::InvalidSql(format!("invalid parameter index at {pos}"))
                })?;
                if idx == 0 {
                    return Err(ZenonError::InvalidSql(
                        "parameter index must be >= 1".into(),
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Param(idx),
                    pos,
                });
            }
            b'\'' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\'' {
                        if i + 1 < len && bytes[i + 1] == b'\'' {
                            s.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = input[i..].chars().next().unwrap();
                    s.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err(ZenonError::InvalidSql(format!(
                        "unterminated string literal at {pos}"
                    )));
                }
                tokens.push(Token {
                    kind: TokenKind::StringLit(s),
                    pos,
                });
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'"' {
                        if i + 1 < len && bytes[i + 1] == b'"' {
                            s.push('"');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = input[i..].chars().next().unwrap();
                    s.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err(ZenonError::InvalidSql(format!(
                        "unterminated quoted identifier at {pos}"
                    )));
                }
                tokens.push(Token {
                    kind: TokenKind::QuotedIdent(s),
                    pos,
                });
            }
            b'0'..=b'9' => {
                let start = i;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let mut is_float = false;
                if i < len && bytes[i] == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit() {
                    is_float = true;
                    i += 1;
                    while i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < len && (bytes[i] == b'e' || bytes[i] == b'E') {
                    is_float = true;
                    i += 1;
                    if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                        i += 1;
                    }
                    let exp_start = i;
                    while i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == exp_start {
                        return Err(ZenonError::InvalidSql(format!(
                            "invalid float exponent at {pos}"
                        )));
                    }
                }
                let raw = &input[start..i];
                if is_float {
                    let v: f64 = raw.parse().map_err(|_| {
                        ZenonError::InvalidSql(format!("invalid float literal '{raw}'"))
                    })?;
                    tokens.push(Token {
                        kind: TokenKind::FloatLit(v),
                        pos,
                    });
                } else {
                    let v: i64 = raw.parse().map_err(|_| {
                        ZenonError::InvalidSql(format!("invalid int literal '{raw}'"))
                    })?;
                    tokens.push(Token {
                        kind: TokenKind::IntLit(v),
                        pos,
                    });
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &input[start..i];
                if let Some(kw) = lookup_keyword(word) {
                    tokens.push(Token {
                        kind: TokenKind::Keyword(kw),
                        pos,
                    });
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Ident(word.to_ascii_lowercase()),
                        pos,
                    });
                }
            }
            _ => {
                return Err(ZenonError::InvalidSql(format!(
                    "unexpected character '{}' at offset {pos}",
                    b as char
                )));
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        pos: len,
    });
    Ok(tokens)
}
