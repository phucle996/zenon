use std::fmt::Write as _;

use zenon_core::vocab::{fast_hash_bytes, keyword_str};

use crate::lexer::{Token, TokenKind, tokenize};

pub(crate) fn format_sql_tokens(tokens: &[Token], mask_literals: bool, cap_hint: usize) -> String {
    let mut out = String::with_capacity(cap_hint);
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok.kind, TokenKind::Eof | TokenKind::Semicolon) {
            break;
        }
        if idx > 0 {
            out.push(' ');
        }
        match &tok.kind {
            TokenKind::Keyword(kw) => out.push_str(keyword_str(*kw)),
            TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => out.push_str(s),
            TokenKind::IntLit(v) => {
                if mask_literals {
                    out.push('?');
                } else {
                    let _ = write!(out, "i:{v}");
                }
            }
            TokenKind::FloatLit(v) => {
                if mask_literals {
                    out.push('?');
                } else {
                    let _ = write!(out, "f:{}", v.to_bits());
                }
            }
            TokenKind::DecimalLit(s) => {
                if mask_literals {
                    out.push('?');
                } else {
                    out.push_str("d:");
                    out.push_str(s);
                }
            }
            TokenKind::StringLit(s) => {
                if mask_literals {
                    out.push('?');
                } else {
                    out.push('\'');
                    out.push_str(s);
                    out.push('\'');
                }
            }
            TokenKind::Param(p) => {
                let _ = write!(out, "${p}");
            }
            TokenKind::Eq => out.push('='),
            TokenKind::Neq => out.push_str("!="),
            TokenKind::Lt => out.push('<'),
            TokenKind::Le => out.push_str("<="),
            TokenKind::Gt => out.push('>'),
            TokenKind::Ge => out.push_str(">="),
            TokenKind::Plus => out.push('+'),
            TokenKind::Minus => out.push('-'),
            TokenKind::Star => out.push('*'),
            TokenKind::Slash => out.push('/'),
            TokenKind::Percent => out.push('%'),
            TokenKind::Concat => out.push_str("||"),
            TokenKind::DoubleColon => out.push_str("::"),
            TokenKind::LParen => out.push('('),
            TokenKind::RParen => out.push(')'),
            TokenKind::Comma => out.push(','),
            TokenKind::Dot => out.push('.'),
            TokenKind::Semicolon | TokenKind::Eof => {}
        }
    }
    out
}

pub fn normalize_sql_fingerprint(sql: &str) -> String {
    let Ok(tokens) = tokenize(sql) else {
        return sql.trim().to_ascii_lowercase();
    };
    format_sql_tokens(&tokens, true, sql.len())
}

pub fn sql_fingerprint_hash(sql: &str) -> u64 {
    let fp = normalize_sql_fingerprint(sql);
    fast_hash_bytes(fp.as_bytes())
}
