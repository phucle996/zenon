pub mod ast;
mod ddl;
mod query;

use ast::*;
use zenon_core::vocab::keyword_str;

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
    DecimalLit(String),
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
                let mut has_exp = false;
                if i < len && bytes[i] == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit() {
                    is_float = true;
                    i += 1;
                    while i < len && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < len && (bytes[i] == b'e' || bytes[i] == b'E') {
                    is_float = true;
                    has_exp = true;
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
                    if !has_exp && raw.len() > 15 {
                        tokens.push(Token {
                            kind: TokenKind::DecimalLit(raw.to_owned()),
                            pos,
                        });
                    } else {
                        let v: f64 = raw.parse().map_err(|_| {
                            ZenonError::InvalidSql(format!("invalid float literal '{raw}'"))
                        })?;
                        tokens.push(Token {
                            kind: TokenKind::FloatLit(v),
                            pos,
                        });
                    }
                } else if let Ok(v) = raw.parse::<i64>() {
                    tokens.push(Token {
                        kind: TokenKind::IntLit(v),
                        pos,
                    });
                } else {
                    tokens.push(Token {
                        kind: TokenKind::DecimalLit(raw.to_owned()),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlFirstKeyword {
    Select,
    Insert,
    Update,
    Delete,
    With,
    Explain,
    Begin,
    Commit,
    Rollback,
    Savepoint,
    Release,
    Set,
    Show,
    Describe,
    Create,
    Alter,
    Drop,
    Copy,
    ControlOther,
    Other,
}

#[inline]
fn next_ident_word(bytes: &[u8], start: usize) -> Option<(&str, usize)> {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        break;
    }
    if i >= bytes.len() {
        return None;
    }
    let word_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == word_start {
        return None;
    }
    let s = std::str::from_utf8(bytes.get(word_start..i)?).ok()?;
    Some((s, i))
}

#[inline]
pub fn classify_first_keyword(sql: &str) -> SqlFirstKeyword {
    let bytes = sql.as_bytes();
    let Some((word, _)) = next_ident_word(bytes, 0) else {
        return SqlFirstKeyword::Other;
    };
    match lookup_keyword(word) {
        Some(Keyword::Select) => SqlFirstKeyword::Select,
        Some(Keyword::Insert) => SqlFirstKeyword::Insert,
        Some(Keyword::Update) => SqlFirstKeyword::Update,
        Some(Keyword::Delete) => SqlFirstKeyword::Delete,
        Some(Keyword::With) => SqlFirstKeyword::With,
        Some(Keyword::Explain) => SqlFirstKeyword::Explain,
        Some(Keyword::Begin) => SqlFirstKeyword::Begin,
        Some(Keyword::Commit) => SqlFirstKeyword::Commit,
        Some(Keyword::Rollback) => SqlFirstKeyword::Rollback,
        Some(Keyword::Set) => SqlFirstKeyword::Set,
        Some(Keyword::Show) => SqlFirstKeyword::Show,
        Some(Keyword::Create) => SqlFirstKeyword::Create,
        Some(Keyword::Alter) => SqlFirstKeyword::Alter,
        Some(Keyword::Drop) => SqlFirstKeyword::Drop,
        Some(Keyword::Copy) => SqlFirstKeyword::Copy,
        Some(Keyword::Grant | Keyword::Revoke | Keyword::Snapshot | Keyword::Clone) => {
            SqlFirstKeyword::ControlOther
        }
        _ => {
            if word.eq_ignore_ascii_case("savepoint") {
                SqlFirstKeyword::Savepoint
            } else if word.eq_ignore_ascii_case("release") {
                SqlFirstKeyword::Release
            } else if word.eq_ignore_ascii_case("describe") || word.eq_ignore_ascii_case("desc") {
                SqlFirstKeyword::Describe
            } else if word.eq_ignore_ascii_case("reset") {
                SqlFirstKeyword::ControlOther
            } else {
                SqlFirstKeyword::Other
            }
        }
    }
}

#[inline]
pub fn is_control_or_meta_sql(sql: &str, in_system_ns: bool) -> bool {
    let bytes = sql.as_bytes();
    let Some((w1, next_pos)) = next_ident_word(bytes, 0) else {
        return false;
    };
    match lookup_keyword(w1) {
        Some(
            Keyword::Insert
            | Keyword::Update
            | Keyword::Delete
            | Keyword::With
            | Keyword::Explain
            | Keyword::Begin
            | Keyword::Commit
            | Keyword::Set
            | Keyword::Copy,
        ) => false,
        Some(Keyword::Select) => {
            if in_system_ns {
                return true;
            }
            bytes
                .windows(7)
                .any(|w| w.eq_ignore_ascii_case(b"system."))
        }
        Some(Keyword::Rollback) => next_ident_word(bytes, next_pos)
            .is_some_and(|(w2, _)| {
                w2.eq_ignore_ascii_case("namespace") || w2.eq_ignore_ascii_case("snapshot")
            }),
        Some(
            Keyword::Show
            | Keyword::Create
            | Keyword::Alter
            | Keyword::Drop
            | Keyword::Grant
            | Keyword::Revoke
            | Keyword::Snapshot
            | Keyword::Clone,
        ) => true,
        _ => {
            w1.eq_ignore_ascii_case("describe")
                || w1.eq_ignore_ascii_case("desc")
                || w1.eq_ignore_ascii_case("reset")
        }
    }
}


pub fn parse_sql(sql: &str) -> Result<Statement> {
    parse_tokens(tokenize(sql)?)
}

const MAX_PARSE_DEPTH: u16 = 64;

pub(crate) fn parse_tokens(tokens: Vec<Token>) -> Result<Statement> {
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let stmt = p.parse_statement()?;
    while p.consume_kind(&TokenKind::Semicolon) {}
    if !matches!(p.peek_kind(), TokenKind::Eof) {
        return Err(ZenonError::InvalidSql(format!(
            "unexpected trailing token {:?} at offset {}",
            p.peek_kind(),
            p.peek().pos
        )));
    }
    Ok(stmt)
}

pub fn parse_multi(sql: &str) -> Result<Vec<Statement>> {
    let tokens = tokenize(sql)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let mut out = Vec::new();
    loop {
        while p.consume_kind(&TokenKind::Semicolon) {}
        if matches!(p.peek_kind(), TokenKind::Eof) {
            break;
        }
        out.push(p.parse_statement()?);
    }
    Ok(out)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: u16,
}

impl Parser {
    #[inline]
    pub(super) fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(ZenonError::InvalidSql(format!(
                "SQL nesting depth exceeds maximum ({MAX_PARSE_DEPTH})"
            )));
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }
    #[inline]
    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    #[inline]
    fn peek_kind(&self) -> &TokenKind {
        &self.tokens[self.pos].kind
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> &TokenKind {
        self.tokens
            .get(self.pos + offset)
            .map_or(&TokenKind::Eof, |t| &t.kind)
    }

    #[inline]
    fn advance(&mut self) -> Token {
        let tok = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    #[inline]
    fn is_kw(&self, kw: Keyword) -> bool {
        matches!(self.peek_kind(), TokenKind::Keyword(k) if *k == kw)
    }

    #[inline]
    fn consume_kw(&mut self, kw: Keyword) -> bool {
        if self.is_kw(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: Keyword) -> Result<()> {
        if self.consume_kw(kw) {
            Ok(())
        } else {
            Err(ZenonError::InvalidSql(format!(
                "expected keyword {:?}, got {:?} at offset {}",
                kw,
                self.peek_kind(),
                self.peek().pos
            )))
        }
    }

    #[inline]
    fn consume_kind(&mut self, kind: &TokenKind) -> bool {
        if self.peek_kind() == kind {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kind(&mut self, kind: TokenKind) -> Result<()> {
        if self.peek_kind() == &kind {
            self.advance();
            Ok(())
        } else {
            Err(ZenonError::InvalidSql(format!(
                "expected {:?}, got {:?} at offset {}",
                kind,
                self.peek_kind(),
                self.peek().pos
            )))
        }
    }

    fn expect_ident(&mut self) -> Result<String> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => Ok(s),
            TokenKind::Keyword(kw) => match kw {
                Keyword::Key
                | Keyword::Hash
                | Keyword::Range
                | Keyword::Buckets
                | Keyword::Local
                | Keyword::Level
                | Keyword::Session
                | Keyword::First
                | Keyword::Last
                | Keyword::Work
                | Keyword::Read
                | Keyword::Committed
                | Keyword::Uncommitted
                | Keyword::Repeatable
                | Keyword::Serializable
                | Keyword::Snapshot
                | Keyword::Rollup
                | Keyword::Analyze
                | Keyword::Perf
                | Keyword::Show
                | Keyword::Default
                | Keyword::Copy
                | Keyword::Transaction
                | Keyword::Isolation
                | Keyword::Global
                | Keyword::Tenant
                | Keyword::Role
                | Keyword::User
                | Keyword::Password
                | Keyword::Permissions
                | Keyword::Namespace
                | Keyword::Namespaces
                | Keyword::Use
                | Keyword::Snapshots
                | Keyword::Clone
                | Keyword::Backup
                | Keyword::Profile
                | Keyword::MaxRamMb
                | Keyword::MaxDiskMb
                | Keyword::MaxConns => Ok(keyword_str(kw).to_ascii_lowercase()),
                _ => Err(ZenonError::InvalidSql(format!(
                    "expected identifier, got keyword {:?} at offset {}",
                    kw, tok.pos
                ))),
            },
            other => Err(ZenonError::InvalidSql(format!(
                "expected identifier, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn expect_usize(&mut self) -> Result<usize> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::IntLit(v) if v >= 0 => Ok(v as usize),
            other => Err(ZenonError::InvalidSql(format!(
                "expected non-negative integer, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn expect_u32(&mut self) -> Result<u32> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::IntLit(v) if (0..=u32::MAX as i64).contains(&v) => Ok(v as u32),
            other => Err(ZenonError::InvalidSql(format!(
                "expected u32 integer, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn expect_u64(&mut self) -> Result<u64> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::IntLit(v) if v >= 0 => Ok(v as u64),
            other => Err(ZenonError::InvalidSql(format!(
                "expected u64 integer, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn expect_u16(&mut self) -> Result<u16> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::IntLit(v) if (0..=u16::MAX as i64).contains(&v) => Ok(v as u16),
            other => Err(ZenonError::InvalidSql(format!(
                "expected u16 integer, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn expect_string(&mut self) -> Result<String> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::StringLit(s) => Ok(s),
            other => Err(ZenonError::InvalidSql(format!(
                "expected string literal, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn parse_ident_list(&mut self) -> Result<Vec<String>> {
        let mut cols = Vec::new();
        loop {
            cols.push(self.expect_ident()?);
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(cols)
    }

    fn parse_statement(&mut self) -> Result<Statement> {
        match self.peek_kind() {
            TokenKind::Keyword(Keyword::Select) => Ok(Statement::Query(self.parse_query()?)),
            TokenKind::Keyword(Keyword::With) => self.parse_with_statement(),
            TokenKind::Keyword(Keyword::Create) => self.parse_create(),
            TokenKind::Keyword(Keyword::Drop) => self.parse_drop(),
            TokenKind::Keyword(Keyword::Insert) => Ok(Statement::Insert(self.parse_insert()?)),
            TokenKind::Keyword(Keyword::Update) => Ok(Statement::Update(self.parse_update()?)),
            TokenKind::Keyword(Keyword::Delete) => Ok(Statement::Delete(self.parse_delete()?)),
            TokenKind::Keyword(Keyword::Explain) => self.parse_explain(),
            TokenKind::Keyword(Keyword::Begin) => self.parse_begin(),
            TokenKind::Keyword(Keyword::Commit) => {
                self.advance();
                let _ = self.consume_kw(Keyword::Transaction) || self.consume_kw(Keyword::Work);
                Ok(Statement::Commit)
            }
            TokenKind::Keyword(Keyword::Rollback) => {
                self.advance();
                if self.consume_kw(Keyword::Namespace) {
                    let ns_name = self.expect_ident()?;
                    self.expect_kw(Keyword::To)?;
                    let snap_name = self.expect_ident()?;
                    return Ok(Statement::RollbackSnapshot { ns_name, snap_name });
                }
                let _ = self.consume_kw(Keyword::Transaction) || self.consume_kw(Keyword::Work);
                if self.consume_kw(Keyword::To) {
                    let _ = self.consume_ident_ci("savepoint");
                    let name = self.expect_ident()?;
                    return Ok(Statement::RollbackToSavepoint(name));
                }
                Ok(Statement::Rollback)
            }
            TokenKind::Keyword(Keyword::Snapshot) => {
                self.advance();
                self.expect_kw(Keyword::Namespace)?;
                let ns_name = self.expect_ident()?;
                self.expect_kw(Keyword::As)?;
                let snap_name = self.expect_ident()?;
                Ok(Statement::SnapshotNamespace { ns_name, snap_name })
            }
            TokenKind::Keyword(Keyword::Clone) => {
                self.advance();
                self.expect_kw(Keyword::Namespace)?;
                let src_ns = self.expect_ident()?;
                self.expect_kw(Keyword::From)?;
                let snap_name = self.expect_ident()?;
                self.expect_kw(Keyword::As)?;
                let dst_ns = self.expect_ident()?;
                let owner = if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("owner"))
                {
                    self.advance();
                    Some(self.expect_ident()?)
                } else {
                    None
                };
                Ok(Statement::CloneNamespace {
                    src_ns,
                    snap_name,
                    dst_ns,
                    owner,
                })
            }
            TokenKind::Keyword(Keyword::Set) => self.parse_set(),
            TokenKind::Keyword(Keyword::Show) => {
                self.advance();
                if self.consume_kw(Keyword::Namespaces) {
                    return Ok(Statement::ShowNamespaces);
                }
                if self.consume_kw(Keyword::Snapshots) {
                    let ns_name = if self.consume_kw(Keyword::On) {
                        Some(self.expect_ident()?)
                    } else {
                        None
                    };
                    return Ok(Statement::ShowSnapshots { ns_name });
                }
                if let TokenKind::Ident(s) = self.peek_kind() {
                    if s.eq_ignore_ascii_case("roles") {
                        self.advance();
                        return Ok(Statement::ShowRoles);
                    }
                    if s.eq_ignore_ascii_case("users") {
                        self.advance();
                        return Ok(Statement::ShowUsers);
                    }
                    if s.eq_ignore_ascii_case("tables") {
                        self.advance();
                        return Ok(Statement::ShowTables);
                    }
                    if s.eq_ignore_ascii_case("boxes") {
                        self.advance();
                        return Ok(Statement::ShowBoxes);
                    }
                    if s.eq_ignore_ascii_case("box") {
                        self.advance();
                        if self.consume_ident_ci("rules") {
                            return Ok(Statement::ShowBoxRules);
                        }
                        return Err(ZenonError::InvalidSql(
                            "expected SHOW BOXES or SHOW BOX RULES".into(),
                        ));
                    }
                }
                let key = self.expect_ident()?;
                Ok(Statement::Show { key })
            }
            TokenKind::Keyword(Keyword::Copy) => Ok(Statement::Copy(self.parse_copy()?)),
            TokenKind::Keyword(Keyword::Grant) => self.parse_grant(),
            TokenKind::Keyword(Keyword::Revoke) => self.parse_revoke(),
            TokenKind::Keyword(Keyword::Alter) => self.parse_alter(),
            TokenKind::Keyword(Keyword::Desc) => {
                self.advance();
                let name = self.expect_ident()?;
                Ok(Statement::DescribeTable { name })
            }
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("describe") => {
                self.advance();
                let name = self.expect_ident()?;
                Ok(Statement::DescribeTable { name })
            }
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("box") => self.parse_box_op(),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("savepoint") => {
                self.advance();
                let name = self.expect_ident()?;
                Ok(Statement::Savepoint(name))
            }
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("release") => {
                self.advance();
                let _ = self.consume_ident_ci("savepoint");
                let name = self.expect_ident()?;
                Ok(Statement::ReleaseSavepoint(name))
            }
            other => Err(ZenonError::InvalidSql(format!(
                "unexpected token {:?} at start of statement (offset {})",
                other,
                self.peek().pos
            ))),
        }
    }

    fn parse_create(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Create)?;
        if self.consume_kw(Keyword::Table) {
            return Ok(Statement::CreateTable(self.parse_create_table()?));
        }
        if self.is_ident_ci("box") {
            return self.parse_create_box_or_rule();
        }
        if self.consume_kw(Keyword::Materialized) {
            self.expect_kw(Keyword::Rollup)?;
            return Ok(Statement::CreateRollup(self.parse_create_rollup()?));
        }
        if self.consume_kw(Keyword::Snapshot) {
            let name = self.expect_ident()?;
            let table = if self.consume_kw(Keyword::On) {
                Some(self.expect_ident()?)
            } else {
                None
            };
            return Ok(Statement::CreateSnapshot(CreateSnapshotStmt {
                name,
                table,
            }));
        }
        if self.consume_kw(Keyword::Backup) {
            self.expect_kw(Keyword::Profile)?;
            return self.parse_create_backup_profile();
        }
        if self.consume_kw(Keyword::User) {
            return Ok(Statement::CreateUser(self.parse_create_user()?));
        }
        if self.consume_kw(Keyword::Namespace) {
            return Ok(Statement::CreateNamespace(self.parse_create_namespace()?));
        }
        if self.is_kw(Keyword::Role) {
            return Ok(Statement::CreateRole(self.parse_create_role()?));
        }
        let unique = self.consume_kw(Keyword::Unique);
        let local = self.consume_kw(Keyword::Local);
        if self.consume_kw(Keyword::Index) {
            return Ok(Statement::CreateIndex(
                self.parse_create_index(unique, local)?,
            ));
        }
        Err(ZenonError::InvalidSql(format!(
            "unsupported CREATE target {:?}",
            self.peek_kind()
        )))
    }

    fn parse_drop(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Drop)?;
        if self.consume_kw(Keyword::Table) {
            let if_exists = if self.consume_kw(Keyword::If) {
                self.expect_kw(Keyword::Exists)?;
                true
            } else {
                false
            };
            let name = self.expect_ident()?;
            Ok(Statement::DropTable(DropTableStmt { if_exists, name }))
        } else if self.consume_kw(Keyword::Index) {
            let if_exists = if self.consume_kw(Keyword::If) {
                self.expect_kw(Keyword::Exists)?;
                true
            } else {
                false
            };
            let name = self.expect_ident()?;
            Ok(Statement::DropIndex(DropIndexStmt { if_exists, name }))
        } else if self.consume_kw(Keyword::Snapshot) {
            let snap_name = self.expect_ident()?;
            self.expect_kw(Keyword::On)?;
            let ns_name = self.expect_ident()?;
            Ok(Statement::DropSnapshot { ns_name, snap_name })
        } else if self.consume_kw(Keyword::Backup) {
            self.expect_kw(Keyword::Profile)?;
            let name = self.expect_ident()?;
            Ok(Statement::DropBackupProfile { name })
        } else if self.consume_kw(Keyword::User) {
            let username = self.expect_ident()?;
            Ok(Statement::DropUser { username })
        } else if self.consume_kw(Keyword::Namespace) {
            let if_exists = if self.consume_kw(Keyword::If) {
                self.expect_kw(Keyword::Exists)?;
                true
            } else {
                false
            };
            let name = self.expect_ident()?;
            Ok(Statement::DropNamespace { name, if_exists })
        } else if self.consume_kw(Keyword::Role) {
            let name = self.expect_ident()?;
            Ok(Statement::DropRole(DropRoleStmt { name }))
        } else if self.is_ident_ci("box") {
            self.parse_drop_box_or_rule()
        } else {
            Err(ZenonError::InvalidSql(
                "DROP requires TABLE, INDEX, SNAPSHOT, BACKUP PROFILE, NAMESPACE, ROLE, or USER"
                    .into(),
            ))
        }
    }
}

fn parse_agg_func(name: &str) -> Result<AggFuncAst> {
    if name.eq_ignore_ascii_case("count") {
        Ok(AggFuncAst::Count)
    } else if name.eq_ignore_ascii_case("sum") {
        Ok(AggFuncAst::Sum)
    } else if name.eq_ignore_ascii_case("min") {
        Ok(AggFuncAst::Min)
    } else if name.eq_ignore_ascii_case("max") {
        Ok(AggFuncAst::Max)
    } else if name.eq_ignore_ascii_case("avg") {
        Ok(AggFuncAst::Avg)
    } else {
        Err(ZenonError::InvalidSql(format!(
            "unknown aggregate function '{name}'"
        )))
    }
}
