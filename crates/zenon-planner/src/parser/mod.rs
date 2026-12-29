mod ddl_admin;
mod ddl_box;
mod ddl_table;
mod query;

use zenon_core::vocab::keyword_str;
use zenon_core::{Result, ZenonError};

use crate::ast::*;
use crate::lexer::{Keyword, Token, TokenKind, tokenize};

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
