use zenon_core::{Result, ZenonError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keyword {
    Select,
    Distinct,
    From,
    Where,
    As,
    Join,
    Inner,
    Left,
    Outer,
    On,
    Group,
    By,
    Having,
    Order,
    Asc,
    Desc,
    Nulls,
    First,
    Last,
    Limit,
    Offset,
    With,
    And,
    Or,
    Not,
    Is,
    Null,
    True,
    False,
    In,
    Between,
    Like,
    Case,
    When,
    Then,
    Else,
    End,
    Cast,
    Create,
    Drop,
    Table,
    Index,
    Local,
    Unique,
    Primary,
    Key,
    If,
    Exists,
    Partition,
    Hash,
    Buckets,
    Range,
    Materialized,
    Rollup,
    Snapshot,
    Insert,
    Into,
    Values,
    Conflict,
    Do,
    Nothing,
    Update,
    Set,
    Delete,
    Returning,
    Explain,
    Analyze,
    Begin,
    Transaction,
    Work,
    Isolation,
    Level,
    Serializable,
    Repeatable,
    Read,
    Committed,
    Uncommitted,
    Commit,
    Rollback,
    Show,
    Copy,
    Stdin,
    Stdout,
    To,
    Session,
    Default,
    Global,
    Tenant,
    Role,
    User,
    Password,
    Permissions,
    Grant,
    Revoke,
    Alter,
    Namespace,
    Namespaces,
    Use,
    MaxRamMb,
    MaxDiskMb,
    MaxConns,
    Snapshots,
    Clone,
    Backup,
    Profile,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Keyword(Keyword),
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

pub fn lookup_keyword(word: &str) -> Option<Keyword> {
    if word.len() > 12 {
        return None;
    }
    let mut upper = [0u8; 12];
    for (i, &b) in word.as_bytes().iter().enumerate() {
        upper[i] = b.to_ascii_uppercase();
    }
    match &upper[..word.len()] {
        b"SELECT" => Some(Keyword::Select),
        b"DISTINCT" => Some(Keyword::Distinct),
        b"FROM" => Some(Keyword::From),
        b"WHERE" => Some(Keyword::Where),
        b"AS" => Some(Keyword::As),
        b"JOIN" => Some(Keyword::Join),
        b"INNER" => Some(Keyword::Inner),
        b"LEFT" => Some(Keyword::Left),
        b"OUTER" => Some(Keyword::Outer),
        b"ON" => Some(Keyword::On),
        b"GROUP" => Some(Keyword::Group),
        b"BY" => Some(Keyword::By),
        b"HAVING" => Some(Keyword::Having),
        b"ORDER" => Some(Keyword::Order),
        b"ASC" => Some(Keyword::Asc),
        b"DESC" => Some(Keyword::Desc),
        b"NULLS" => Some(Keyword::Nulls),
        b"FIRST" => Some(Keyword::First),
        b"LAST" => Some(Keyword::Last),
        b"LIMIT" => Some(Keyword::Limit),
        b"OFFSET" => Some(Keyword::Offset),
        b"WITH" => Some(Keyword::With),
        b"AND" => Some(Keyword::And),
        b"OR" => Some(Keyword::Or),
        b"NOT" => Some(Keyword::Not),
        b"IS" => Some(Keyword::Is),
        b"NULL" => Some(Keyword::Null),
        b"TRUE" => Some(Keyword::True),
        b"FALSE" => Some(Keyword::False),
        b"IN" => Some(Keyword::In),
        b"BETWEEN" => Some(Keyword::Between),
        b"LIKE" => Some(Keyword::Like),
        b"CASE" => Some(Keyword::Case),
        b"WHEN" => Some(Keyword::When),
        b"THEN" => Some(Keyword::Then),
        b"ELSE" => Some(Keyword::Else),
        b"END" => Some(Keyword::End),
        b"CAST" => Some(Keyword::Cast),
        b"CREATE" => Some(Keyword::Create),
        b"DROP" => Some(Keyword::Drop),
        b"TABLE" => Some(Keyword::Table),
        b"INDEX" => Some(Keyword::Index),
        b"LOCAL" => Some(Keyword::Local),
        b"UNIQUE" => Some(Keyword::Unique),
        b"PRIMARY" => Some(Keyword::Primary),
        b"KEY" => Some(Keyword::Key),
        b"IF" => Some(Keyword::If),
        b"EXISTS" => Some(Keyword::Exists),
        b"PARTITION" => Some(Keyword::Partition),
        b"HASH" => Some(Keyword::Hash),
        b"BUCKETS" => Some(Keyword::Buckets),
        b"RANGE" => Some(Keyword::Range),
        b"MATERIALIZED" => Some(Keyword::Materialized),
        b"ROLLUP" => Some(Keyword::Rollup),
        b"SNAPSHOT" => Some(Keyword::Snapshot),
        b"INSERT" => Some(Keyword::Insert),
        b"INTO" => Some(Keyword::Into),
        b"VALUES" => Some(Keyword::Values),
        b"CONFLICT" => Some(Keyword::Conflict),
        b"DO" => Some(Keyword::Do),
        b"NOTHING" => Some(Keyword::Nothing),
        b"UPDATE" => Some(Keyword::Update),
        b"SET" => Some(Keyword::Set),
        b"DELETE" => Some(Keyword::Delete),
        b"RETURNING" => Some(Keyword::Returning),
        b"EXPLAIN" => Some(Keyword::Explain),
        b"ANALYZE" => Some(Keyword::Analyze),
        b"BEGIN" => Some(Keyword::Begin),
        b"TRANSACTION" => Some(Keyword::Transaction),
        b"WORK" => Some(Keyword::Work),
        b"ISOLATION" => Some(Keyword::Isolation),
        b"LEVEL" => Some(Keyword::Level),
        b"SERIALIZABLE" => Some(Keyword::Serializable),
        b"REPEATABLE" => Some(Keyword::Repeatable),
        b"READ" => Some(Keyword::Read),
        b"COMMITTED" => Some(Keyword::Committed),
        b"UNCOMMITTED" => Some(Keyword::Uncommitted),
        b"COMMIT" => Some(Keyword::Commit),
        b"ROLLBACK" => Some(Keyword::Rollback),
        b"SHOW" => Some(Keyword::Show),
        b"COPY" => Some(Keyword::Copy),
        b"STDIN" => Some(Keyword::Stdin),
        b"STDOUT" => Some(Keyword::Stdout),
        b"TO" => Some(Keyword::To),
        b"SESSION" => Some(Keyword::Session),
        b"DEFAULT" => Some(Keyword::Default),
        b"GLOBAL" => Some(Keyword::Global),
        b"TENANT" => Some(Keyword::Tenant),
        b"ROLE" => Some(Keyword::Role),
        b"USER" => Some(Keyword::User),
        b"PASSWORD" => Some(Keyword::Password),
        b"PERMISSIONS" => Some(Keyword::Permissions),
        b"GRANT" => Some(Keyword::Grant),
        b"REVOKE" => Some(Keyword::Revoke),
        b"ALTER" => Some(Keyword::Alter),
        b"NAMESPACE" => Some(Keyword::Namespace),
        b"NAMESPACES" => Some(Keyword::Namespaces),
        b"USE" => Some(Keyword::Use),
        b"MAX_RAM_MB" => Some(Keyword::MaxRamMb),
        b"MAX_DISK_MB" => Some(Keyword::MaxDiskMb),
        b"MAX_CONNS" => Some(Keyword::MaxConns),
        b"SNAPSHOTS" => Some(Keyword::Snapshots),
        b"CLONE" => Some(Keyword::Clone),
        b"BACKUP" => Some(Keyword::Backup),
        b"PROFILE" => Some(Keyword::Profile),
        _ => None,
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
