use zenon_core::{ColType, Result, ZenonError};

use crate::ast::*;
use crate::lexer::{Keyword, Token, TokenKind, tokenize};

pub fn parse_sql(sql: &str) -> Result<Statement> {
    let tokens = tokenize(sql)?;
    let mut p = Parser { tokens, pos: 0 };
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
    let mut p = Parser { tokens, pos: 0 };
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
}

impl Parser {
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
                | Keyword::Profile => Ok(format!("{kw:?}").to_ascii_lowercase()),
                Keyword::MaxRamMb => Ok("max_ram_mb".into()),
                Keyword::MaxDiskMb => Ok("max_disk_mb".into()),
                Keyword::MaxConns => Ok("max_conns".into()),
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

    fn expect_perm(&mut self) -> Result<String> {
        let tok = self.advance();
        match tok.kind {
            TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => Ok(s),
            TokenKind::Keyword(kw) => Ok(format!("{kw:?}").to_ascii_lowercase()),
            other => Err(ZenonError::InvalidSql(format!(
                "expected permission name, got {:?} at offset {}",
                other, tok.pos
            ))),
        }
    }

    fn parse_perm_list(&mut self) -> Result<Vec<String>> {
        let mut perms = Vec::new();
        loop {
            perms.push(self.expect_perm()?);
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(perms)
    }

    #[inline]
    fn is_namespace_role_scope(&self) -> bool {
        if !self.is_kw(Keyword::Namespace) {
            return false;
        }
        matches!(self.peek_at(1), TokenKind::Keyword(Keyword::Role))
            || (matches!(self.peek_at(1), TokenKind::IntLit(_))
                && matches!(self.peek_at(2), TokenKind::Keyword(Keyword::Role)))
    }

    fn parse_role_scope(&mut self) -> Result<(bool, Option<u32>)> {
        if self.consume_kw(Keyword::Global) {
            Ok((false, None))
        } else if self.consume_kw(Keyword::Tenant) || self.consume_kw(Keyword::Namespace) {
            let tenant_id = if matches!(self.peek_kind(), TokenKind::IntLit(_)) {
                Some(self.expect_u32()?)
            } else {
                None
            };
            Ok((true, tenant_id))
        } else {
            Ok((false, None))
        }
    }

    fn parse_statement(&mut self) -> Result<Statement> {
        match self.peek_kind() {
            TokenKind::Keyword(Keyword::Select) | TokenKind::Keyword(Keyword::With) => {
                Ok(Statement::Query(self.parse_query()?))
            }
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
                Ok(Statement::CloneNamespace {
                    src_ns,
                    snap_name,
                    dst_ns,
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
                }
                let key = self.expect_ident()?;
                Ok(Statement::Show { key })
            }
            TokenKind::Keyword(Keyword::Use) => {
                self.advance();
                self.expect_kw(Keyword::Namespace)?;
                let name = self.expect_ident()?;
                Ok(Statement::UseNamespace { name })
            }
            TokenKind::Keyword(Keyword::Copy) => Ok(Statement::Copy(self.parse_copy()?)),
            TokenKind::Keyword(Keyword::Grant) => self.parse_grant_or_bind(),
            TokenKind::Keyword(Keyword::Revoke) => self.parse_revoke_or_unbind(),
            TokenKind::Keyword(Keyword::Alter) => self.parse_alter(),
            other => Err(ZenonError::InvalidSql(format!(
                "unexpected token {:?} at start of statement (offset {})",
                other,
                self.peek().pos
            ))),
        }
    }

    fn parse_explain(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Explain)?;
        let analyze = self.consume_kw(Keyword::Analyze);
        let stmt = self.parse_statement()?;
        Ok(Statement::Explain {
            analyze,
            stmt: Box::new(stmt),
        })
    }

    fn parse_begin(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Begin)?;
        let _ = self.consume_kw(Keyword::Transaction) || self.consume_kw(Keyword::Work);
        let isolation = if self.consume_kw(Keyword::Isolation) {
            self.expect_kw(Keyword::Level)?;
            if self.consume_kw(Keyword::Serializable) {
                Some(IsolationLevel::Serializable)
            } else if self.consume_kw(Keyword::Repeatable) {
                self.expect_kw(Keyword::Read)?;
                Some(IsolationLevel::RepeatableRead)
            } else if self.consume_kw(Keyword::Read) {
                if self.consume_kw(Keyword::Committed) {
                    Some(IsolationLevel::ReadCommitted)
                } else if self.consume_kw(Keyword::Uncommitted) {
                    Some(IsolationLevel::ReadUncommitted)
                } else {
                    return Err(ZenonError::InvalidSql("invalid isolation level".into()));
                }
            } else {
                return Err(ZenonError::InvalidSql("invalid isolation level".into()));
            }
        } else {
            None
        };
        Ok(Statement::Begin { isolation })
    }

    fn parse_set(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Set)?;
        let _ = self.consume_kw(Keyword::Session) || self.consume_kw(Keyword::Local);
        let key = self.expect_ident()?;
        if !self.consume_kind(&TokenKind::Eq) && !self.consume_kw(Keyword::To) {
            return Err(ZenonError::InvalidSql("expected '=' or TO in SET".into()));
        }
        let value = match self.advance().kind {
            TokenKind::StringLit(s) | TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => s,
            TokenKind::IntLit(v) => v.to_string(),
            TokenKind::FloatLit(v) => v.to_string(),
            TokenKind::Keyword(Keyword::True) => "true".into(),
            TokenKind::Keyword(Keyword::False) => "false".into(),
            TokenKind::Keyword(Keyword::Default) => "default".into(),
            other => {
                return Err(ZenonError::InvalidSql(format!(
                    "invalid SET value {other:?}"
                )));
            }
        };
        Ok(Statement::Set { key, value })
    }

    fn parse_copy(&mut self) -> Result<CopyStmt> {
        self.expect_kw(Keyword::Copy)?;
        let table = self.expect_ident()?;
        let columns = if self.consume_kind(&TokenKind::LParen) {
            let cols = self.parse_ident_list()?;
            self.expect_kind(TokenKind::RParen)?;
            cols
        } else {
            Vec::new()
        };
        let direction = if self.consume_kw(Keyword::From) {
            self.expect_kw(Keyword::Stdin)?;
            CopyDirection::FromStdin
        } else if self.consume_kw(Keyword::To) {
            self.expect_kw(Keyword::Stdout)?;
            CopyDirection::ToStdout
        } else {
            return Err(ZenonError::InvalidSql(
                "COPY requires FROM STDIN or TO STDOUT".into(),
            ));
        };
        let mut options = Vec::new();
        if self.consume_kw(Keyword::With) {
            self.expect_kind(TokenKind::LParen)?;
            loop {
                let k = self.expect_ident()?;
                let v = match self.peek_kind() {
                    TokenKind::StringLit(_) | TokenKind::Ident(_) => match self.advance().kind {
                        TokenKind::StringLit(s) | TokenKind::Ident(s) => s,
                        _ => unreachable!(),
                    },
                    TokenKind::Keyword(Keyword::True) => {
                        self.advance();
                        "true".into()
                    }
                    TokenKind::Keyword(Keyword::False) => {
                        self.advance();
                        "false".into()
                    }
                    _ => "true".into(),
                };
                options.push((k, v));
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(TokenKind::RParen)?;
        }
        Ok(CopyStmt {
            table,
            columns,
            direction,
            options,
        })
    }

    fn parse_create(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Create)?;
        if self.consume_kw(Keyword::Table) {
            return Ok(Statement::CreateTable(self.parse_create_table()?));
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
        if self.is_kw(Keyword::Namespace) && !self.is_namespace_role_scope() {
            self.advance();
            return Ok(Statement::CreateNamespace(self.parse_create_namespace()?));
        }
        if self.is_kw(Keyword::Global)
            || self.is_kw(Keyword::Tenant)
            || self.is_kw(Keyword::Namespace)
            || self.is_kw(Keyword::Role)
        {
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

    fn parse_create_namespace(&mut self) -> Result<CreateNamespaceStmt> {
        let name = self.expect_ident()?;
        let mut ns_id = None;
        let mut max_ram_mb = None;
        let mut max_disk_mb = None;
        let mut max_conns = None;
        loop {
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("id")) {
                self.advance();
                ns_id = Some(self.expect_u32()?);
            } else if self.consume_kw(Keyword::MaxRamMb) {
                max_ram_mb = Some(self.expect_u64()?);
            } else if self.consume_kw(Keyword::MaxDiskMb) {
                max_disk_mb = Some(self.expect_u64()?);
            } else if self.consume_kw(Keyword::MaxConns) {
                max_conns = Some(self.expect_u32()?);
            } else {
                break;
            }
        }
        Ok(CreateNamespaceStmt {
            name,
            ns_id,
            max_ram_mb,
            max_disk_mb,
            max_conns,
        })
    }

    fn parse_create_backup_profile(&mut self) -> Result<Statement> {
        let name = self.expect_ident()?;
        let mut target_uri = None;
        let mut aead_key_hex = None;
        let mut s3_access = None;
        let mut s3_secret = None;
        let mut s3_region = None;
        let mut pitr_enabled = false;
        let mut timeout_ms = None;

        loop {
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("target")) {
                self.advance();
                target_uri = Some(self.expect_string()?);
            } else if self.consume_kw(Keyword::Key) {
                aead_key_hex = Some(self.expect_string()?);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("s3_access"))
            {
                self.advance();
                s3_access = Some(self.expect_string()?);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("s3_secret"))
            {
                self.advance();
                s3_secret = Some(self.expect_string()?);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("s3_region"))
            {
                self.advance();
                s3_region = Some(self.expect_string()?);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("pitr"))
            {
                self.advance();
                if self.consume_kw(Keyword::On) {
                    pitr_enabled = true;
                } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("off"))
                {
                    self.advance();
                    pitr_enabled = false;
                } else {
                    return Err(ZenonError::InvalidSql("PITR requires ON or OFF".into()));
                }
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("timeout"))
            {
                self.advance();
                timeout_ms = Some(self.expect_u64()?);
            } else {
                break;
            }
        }

        let Some(target_uri) = target_uri else {
            return Err(ZenonError::InvalidSql(
                "CREATE BACKUP PROFILE requires TARGET '<uri>'".into(),
            ));
        };

        Ok(Statement::CreateBackupProfile {
            name,
            target_uri,
            aead_key_hex,
            s3_access,
            s3_secret,
            s3_region,
            pitr_enabled,
            timeout_ms,
        })
    }

    fn parse_create_role(&mut self) -> Result<CreateRoleStmt> {
        let (is_tenant, tenant_id) = self.parse_role_scope()?;
        self.expect_kw(Keyword::Role)?;
        let name = self.expect_ident()?;
        let level = if self.consume_kw(Keyword::Level) {
            Some(self.expect_u16()?)
        } else {
            None
        };
        let perms = if self.consume_kw(Keyword::With) {
            self.expect_kw(Keyword::Permissions)?;
            self.parse_perm_list()?
        } else {
            Vec::new()
        };
        Ok(CreateRoleStmt {
            name,
            is_tenant,
            tenant_id,
            level,
            perms,
        })
    }

    fn parse_create_user(&mut self) -> Result<CreateUserStmt> {
        let username = self.expect_ident()?;
        self.expect_kw(Keyword::Password)?;
        let password = self.expect_string()?;
        self.expect_kw(Keyword::Role)?;
        let (is_tenant, tenant_id) = self.parse_role_scope()?;
        let role_name = self.expect_ident()?;
        Ok(CreateUserStmt {
            username,
            password,
            role_name,
            is_tenant,
            tenant_id,
        })
    }

    fn parse_grant_or_bind(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Grant)?;
        if self.consume_kw(Keyword::Namespace) {
            let ns_name = self.expect_ident()?;
            self.expect_kw(Keyword::Role)?;
            let role_name = self.expect_ident()?;
            self.expect_kw(Keyword::To)?;
            self.expect_kw(Keyword::User)?;
            let username = self.expect_ident()?;
            return Ok(Statement::BindUserNamespace {
                ns_name,
                role_name,
                username,
            });
        }
        Ok(Statement::Grant(self.parse_grant_revoke_body(true)?))
    }

    fn parse_revoke_or_unbind(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Revoke)?;
        if self.consume_kw(Keyword::Namespace) {
            let ns_name = self.expect_ident()?;
            self.expect_kw(Keyword::From)?;
            self.expect_kw(Keyword::User)?;
            let username = self.expect_ident()?;
            return Ok(Statement::UnbindUserNamespace { ns_name, username });
        }
        Ok(Statement::Revoke(self.parse_grant_revoke_body(false)?))
    }

    fn parse_grant_revoke_body(&mut self, is_grant: bool) -> Result<GrantRevokeStmt> {
        let perms = self.parse_perm_list()?;
        let table = if self.consume_kw(Keyword::On) {
            self.expect_kw(Keyword::Table)?;
            Some(self.expect_ident()?)
        } else {
            None
        };
        if is_grant {
            self.expect_kw(Keyword::To)?;
        } else {
            self.expect_kw(Keyword::From)?;
        }
        let (is_tenant, tenant_id) = self.parse_role_scope()?;
        self.expect_kw(Keyword::Role)?;
        let role_name = self.expect_ident()?;
        Ok(GrantRevokeStmt {
            perms,
            table,
            role_name,
            is_tenant,
            tenant_id,
        })
    }

    fn parse_alter(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Alter)?;
        self.expect_kw(Keyword::User)?;
        let username = self.expect_ident()?;
        self.expect_kw(Keyword::Password)?;
        let password = self.expect_string()?;
        Ok(Statement::ResetPassword { username, password })
    }

    fn parse_create_table(&mut self) -> Result<CreateTableStmt> {
        let if_not_exists = if self.consume_kw(Keyword::If) {
            self.expect_kw(Keyword::Not)?;
            self.expect_kw(Keyword::Exists)?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?;
        self.expect_kind(TokenKind::LParen)?;
        let mut columns = Vec::new();
        let mut primary_key = Vec::new();
        loop {
            if self.consume_kw(Keyword::Primary) {
                self.expect_kw(Keyword::Key)?;
                self.expect_kind(TokenKind::LParen)?;
                primary_key = self.parse_ident_list()?;
                self.expect_kind(TokenKind::RParen)?;
            } else {
                let col_name = self.expect_ident()?;
                let col_type = self.parse_col_type()?;
                let mut not_null = false;
                let mut col_pk = false;
                let mut unique = false;
                loop {
                    if self.consume_kw(Keyword::Not) {
                        self.expect_kw(Keyword::Null)?;
                        not_null = true;
                    } else if self.consume_kw(Keyword::Null) {
                        not_null = false;
                    } else if self.consume_kw(Keyword::Primary) {
                        self.expect_kw(Keyword::Key)?;
                        col_pk = true;
                        not_null = true;
                    } else if self.consume_kw(Keyword::Unique) {
                        unique = true;
                    } else {
                        break;
                    }
                }
                if col_pk && primary_key.is_empty() {
                    primary_key.push(col_name.clone());
                }
                columns.push(ColumnDefAst {
                    name: col_name,
                    col_type,
                    not_null,
                    primary_key: col_pk,
                    unique,
                });
            }
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(TokenKind::RParen)?;

        let partition = if self.consume_kw(Keyword::Partition) {
            self.expect_kw(Keyword::By)?;
            if self.consume_kw(Keyword::Hash) {
                self.expect_kind(TokenKind::LParen)?;
                let cols = self.parse_ident_list()?;
                self.expect_kind(TokenKind::RParen)?;
                let buckets = if self.consume_kw(Keyword::Buckets) {
                    let b = self.expect_usize()?;
                    if b == 0 || b > u16::MAX as usize {
                        return Err(ZenonError::InvalidSql("invalid BUCKETS count".into()));
                    }
                    Some(b as u16)
                } else {
                    None
                };
                Some(PartitionSpec::Hash { cols, buckets })
            } else if self.consume_kw(Keyword::Range) {
                if self.consume_kind(&TokenKind::LParen) {
                    let _ = self.parse_ident_list()?;
                    self.expect_kind(TokenKind::RParen)?;
                }
                Some(PartitionSpec::Range)
            } else {
                return Err(ZenonError::InvalidSql(
                    "expected HASH or RANGE after PARTITION BY".into(),
                ));
            }
        } else {
            None
        };

        Ok(CreateTableStmt {
            if_not_exists,
            name,
            columns,
            primary_key,
            partition,
        })
    }

    fn parse_create_index(&mut self, unique: bool, local: bool) -> Result<CreateIndexStmt> {
        let if_not_exists = if self.consume_kw(Keyword::If) {
            self.expect_kw(Keyword::Not)?;
            self.expect_kw(Keyword::Exists)?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?;
        self.expect_kw(Keyword::On)?;
        let table = self.expect_ident()?;
        self.expect_kind(TokenKind::LParen)?;
        let columns = self.parse_ident_list()?;
        self.expect_kind(TokenKind::RParen)?;
        Ok(CreateIndexStmt {
            unique,
            local,
            if_not_exists,
            name,
            table,
            columns,
        })
    }

    fn parse_create_rollup(&mut self) -> Result<CreateRollupStmt> {
        let if_not_exists = if self.consume_kw(Keyword::If) {
            self.expect_kw(Keyword::Not)?;
            self.expect_kw(Keyword::Exists)?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?;
        self.expect_kw(Keyword::On)?;
        let table = self.expect_ident()?;
        self.expect_kind(TokenKind::LParen)?;
        let group_cols = if self.peek_kind() == &TokenKind::RParen {
            Vec::new()
        } else {
            self.parse_ident_list()?
        };
        self.expect_kind(TokenKind::RParen)?;
        self.expect_kw(Keyword::As)?;
        self.expect_kind(TokenKind::LParen)?;
        let mut aggs = Vec::new();
        loop {
            let func_name = self.expect_ident()?;
            let func = parse_agg_func(&func_name)?;
            self.expect_kind(TokenKind::LParen)?;
            let col = if self.consume_kind(&TokenKind::Star) {
                None
            } else {
                Some(self.expect_ident()?)
            };
            self.expect_kind(TokenKind::RParen)?;
            aggs.push(RollupAggAst { func, col });
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(TokenKind::RParen)?;
        Ok(CreateRollupStmt {
            if_not_exists,
            name,
            table,
            group_cols,
            aggs,
        })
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
        } else if self.is_kw(Keyword::Namespace) && !self.is_namespace_role_scope() {
            self.advance();
            let if_exists = if self.consume_kw(Keyword::If) {
                self.expect_kw(Keyword::Exists)?;
                true
            } else {
                false
            };
            let name = self.expect_ident()?;
            Ok(Statement::DropNamespace { name, if_exists })
        } else if self.is_kw(Keyword::Global)
            || self.is_kw(Keyword::Tenant)
            || self.is_kw(Keyword::Namespace)
            || self.is_kw(Keyword::Role)
        {
            let (is_tenant, tenant_id) = self.parse_role_scope()?;
            self.expect_kw(Keyword::Role)?;
            let name = self.expect_ident()?;
            Ok(Statement::DropRole(DropRoleStmt {
                name,
                is_tenant,
                tenant_id,
            }))
        } else {
            Err(ZenonError::InvalidSql(
                "DROP requires TABLE, INDEX, SNAPSHOT, BACKUP PROFILE, NAMESPACE, ROLE, or USER"
                    .into(),
            ))
        }
    }

    fn parse_insert(&mut self) -> Result<InsertStmt> {
        self.expect_kw(Keyword::Insert)?;
        self.expect_kw(Keyword::Into)?;
        let table = self.expect_ident()?;
        let columns = if self.consume_kind(&TokenKind::LParen) {
            let cols = self.parse_ident_list()?;
            self.expect_kind(TokenKind::RParen)?;
            cols
        } else {
            Vec::new()
        };
        self.expect_kw(Keyword::Values)?;
        let mut values = Vec::new();
        loop {
            self.expect_kind(TokenKind::LParen)?;
            let mut row = Vec::new();
            loop {
                row.push(self.parse_expr()?);
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(TokenKind::RParen)?;
            values.push(row);
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        let on_conflict = if self.consume_kw(Keyword::On) {
            self.expect_kw(Keyword::Conflict)?;
            let target_cols = if self.consume_kind(&TokenKind::LParen) {
                let cols = self.parse_ident_list()?;
                self.expect_kind(TokenKind::RParen)?;
                cols
            } else {
                Vec::new()
            };
            self.expect_kw(Keyword::Do)?;
            let action = if self.consume_kw(Keyword::Nothing) {
                OnConflictAction::DoNothing
            } else if self.consume_kw(Keyword::Update) {
                self.expect_kw(Keyword::Set)?;
                let assignments = self.parse_assignments()?;
                OnConflictAction::DoUpdate { assignments }
            } else {
                return Err(ZenonError::InvalidSql(
                    "ON CONFLICT DO requires NOTHING or UPDATE".into(),
                ));
            };
            Some(OnConflictClause {
                target_cols,
                action,
            })
        } else {
            None
        };
        let returning = if self.consume_kw(Keyword::Returning) {
            self.parse_select_items()?
        } else {
            Vec::new()
        };
        Ok(InsertStmt {
            table,
            columns,
            values,
            on_conflict,
            returning,
        })
    }

    fn parse_update(&mut self) -> Result<UpdateStmt> {
        self.expect_kw(Keyword::Update)?;
        let table = self.expect_ident()?;
        self.expect_kw(Keyword::Set)?;
        let assignments = self.parse_assignments()?;
        let filter = if self.consume_kw(Keyword::Where) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let returning = if self.consume_kw(Keyword::Returning) {
            self.parse_select_items()?
        } else {
            Vec::new()
        };
        Ok(UpdateStmt {
            table,
            assignments,
            filter,
            returning,
        })
    }

    fn parse_delete(&mut self) -> Result<DeleteStmt> {
        self.expect_kw(Keyword::Delete)?;
        self.expect_kw(Keyword::From)?;
        let table = self.expect_ident()?;
        let filter = if self.consume_kw(Keyword::Where) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        let returning = if self.consume_kw(Keyword::Returning) {
            self.parse_select_items()?
        } else {
            Vec::new()
        };
        Ok(DeleteStmt {
            table,
            filter,
            returning,
        })
    }

    fn parse_assignments(&mut self) -> Result<Vec<(String, Expr)>> {
        let mut out = Vec::new();
        loop {
            let col = self.expect_ident()?;
            self.expect_kind(TokenKind::Eq)?;
            let val = self.parse_expr()?;
            out.push((col, val));
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(out)
    }

    fn parse_query(&mut self) -> Result<QueryStmt> {
        let mut ctes = Vec::new();
        if self.consume_kw(Keyword::With) {
            loop {
                let name = self.expect_ident()?;
                let col_aliases = if self.consume_kind(&TokenKind::LParen) {
                    let cols = self.parse_ident_list()?;
                    self.expect_kind(TokenKind::RParen)?;
                    cols
                } else {
                    Vec::new()
                };
                self.expect_kw(Keyword::As)?;
                self.expect_kind(TokenKind::LParen)?;
                let query = self.parse_query()?;
                self.expect_kind(TokenKind::RParen)?;
                ctes.push(CteDef {
                    name,
                    col_aliases,
                    query: Box::new(query),
                });
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }

        self.expect_kw(Keyword::Select)?;
        let distinct = self.consume_kw(Keyword::Distinct);
        let projection = self.parse_select_items()?;

        let mut from = None;
        let mut joins = Vec::new();
        if self.consume_kw(Keyword::From) {
            from = Some(self.parse_table_ref()?);
            loop {
                let join_type = if self.consume_kw(Keyword::Inner) {
                    self.expect_kw(Keyword::Join)?;
                    JoinType::Inner
                } else if self.consume_kw(Keyword::Left) {
                    let _ = self.consume_kw(Keyword::Outer);
                    self.expect_kw(Keyword::Join)?;
                    JoinType::Left
                } else if self.consume_kw(Keyword::Join) {
                    JoinType::Inner
                } else {
                    break;
                };
                let table = self.parse_table_ref()?;
                self.expect_kw(Keyword::On)?;
                let on = self.parse_expr()?;
                joins.push(JoinClause {
                    join_type,
                    table,
                    on,
                });
            }
        }

        let filter = if self.consume_kw(Keyword::Where) {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.consume_kw(Keyword::Group) {
            self.expect_kw(Keyword::By)?;
            loop {
                group_by.push(self.parse_expr()?);
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }

        let having = if self.consume_kw(Keyword::Having) {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut order_by = Vec::new();
        if self.consume_kw(Keyword::Order) {
            self.expect_kw(Keyword::By)?;
            loop {
                let expr = self.parse_expr()?;
                let desc = if self.consume_kw(Keyword::Desc) {
                    true
                } else {
                    let _ = self.consume_kw(Keyword::Asc);
                    false
                };
                let nulls_first = if self.consume_kw(Keyword::Nulls) {
                    if self.consume_kw(Keyword::First) {
                        Some(true)
                    } else if self.consume_kw(Keyword::Last) {
                        Some(false)
                    } else {
                        return Err(ZenonError::InvalidSql(
                            "expected FIRST or LAST after NULLS".into(),
                        ));
                    }
                } else {
                    None
                };
                order_by.push(OrderByItem {
                    expr,
                    desc,
                    nulls_first,
                });
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }

        let limit = if self.consume_kw(Keyword::Limit) {
            Some(self.expect_usize()?)
        } else {
            None
        };

        let offset = if self.consume_kw(Keyword::Offset) {
            Some(self.expect_usize()?)
        } else {
            None
        };

        Ok(QueryStmt {
            ctes,
            distinct,
            projection,
            from,
            joins,
            filter,
            group_by,
            having,
            order_by,
            limit,
            offset,
        })
    }

    fn parse_table_ref(&mut self) -> Result<TableRef> {
        let mut name = self.expect_ident()?;
        if self.consume_kind(&TokenKind::Dot) {
            let sub = self.expect_ident()?;
            name.push('.');
            name.push_str(&sub);
        }
        let alias = if self.consume_kw(Keyword::As)
            || matches!(
                self.peek_kind(),
                TokenKind::Ident(_) | TokenKind::QuotedIdent(_)
            ) {
            Some(self.expect_ident()?)
        } else {
            None
        };
        Ok(TableRef { name, alias })
    }

    fn parse_select_items(&mut self) -> Result<Vec<SelectItem>> {
        let mut items = Vec::new();
        loop {
            if self.consume_kind(&TokenKind::Star) {
                items.push(SelectItem::Wildcard);
            } else if matches!(
                self.peek_kind(),
                TokenKind::Ident(_) | TokenKind::QuotedIdent(_)
            ) && self.peek_at(1) == &TokenKind::Dot
                && self.peek_at(2) == &TokenKind::Star
            {
                let qualifier = self.expect_ident()?;
                self.advance();
                self.advance();
                items.push(SelectItem::QualifiedWildcard(qualifier));
            } else {
                let expr = self.parse_expr()?;
                let alias = if self.consume_kw(Keyword::As)
                    || matches!(
                        self.peek_kind(),
                        TokenKind::Ident(_) | TokenKind::QuotedIdent(_)
                    ) {
                    Some(self.expect_ident()?)
                } else {
                    None
                };
                items.push(SelectItem::Expr { expr, alias });
            }
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(items)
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

    fn parse_col_type(&mut self) -> Result<ColType> {
        let name = self.expect_ident()?;
        let upper = name.to_ascii_uppercase();
        let ty = match upper.as_str() {
            "BOOL" | "BOOLEAN" => ColType::Bool,
            "INT" | "INT4" | "INTEGER" | "SMALLINT" | "INT2" | "SERIAL" => ColType::Int32,
            "BIGINT" | "INT8" | "BIGSERIAL" => ColType::Int64,
            "DOUBLE" => {
                if let TokenKind::Ident(next) = self.peek_kind()
                    && next.eq_ignore_ascii_case("precision")
                {
                    self.advance();
                }
                ColType::Float64
            }
            "FLOAT" | "FLOAT8" | "FLOAT4" | "REAL" | "NUMERIC" | "DECIMAL" => {
                if self.consume_kind(&TokenKind::LParen) {
                    let _ = self.expect_usize()?;
                    if self.consume_kind(&TokenKind::Comma) {
                        let _ = self.expect_usize()?;
                    }
                    self.expect_kind(TokenKind::RParen)?;
                }
                ColType::Float64
            }
            "TEXT" | "STRING" => ColType::Text,
            "VARCHAR" | "CHAR" | "CHARACTER" => {
                if upper == "CHARACTER"
                    && let TokenKind::Ident(next) = self.peek_kind()
                    && next.eq_ignore_ascii_case("varying")
                {
                    self.advance();
                }
                if self.consume_kind(&TokenKind::LParen) {
                    let _ = self.expect_usize()?;
                    self.expect_kind(TokenKind::RParen)?;
                }
                ColType::Text
            }
            "BYTEA" | "BYTES" | "BLOB" | "BINARY" => ColType::Bytes,
            "TIMESTAMP" | "TIMESTAMPTZ" => {
                if self.consume_kw(Keyword::With) {
                    for _ in 0..2 {
                        let _ = self.expect_ident()?;
                    }
                }
                ColType::Timestamp
            }
            "UUID" => ColType::Uuid,
            "JSONB" | "JSON" => ColType::Jsonb,
            _ => {
                return Err(ZenonError::InvalidSql(format!(
                    "unsupported column type '{name}'"
                )));
            }
        };
        Ok(ty)
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut left = self.parse_and()?;
        while self.consume_kw(Keyword::Or) {
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinOpAst::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut left = self.parse_not()?;
        while self.consume_kw(Keyword::And) {
            let right = self.parse_not()?;
            left = Expr::Binary {
                op: BinOpAst::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr> {
        if self.consume_kw(Keyword::Not) {
            let expr = self.parse_not()?;
            return Ok(Expr::Unary {
                op: UnaryOpAst::Not,
                expr: Box::new(expr),
            });
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> Result<Expr> {
        let mut left = self.parse_additive()?;
        loop {
            if self.consume_kw(Keyword::Is) {
                let negated = self.consume_kw(Keyword::Not);
                self.expect_kw(Keyword::Null)?;
                left = Expr::IsNull {
                    expr: Box::new(left),
                    negated,
                };
                continue;
            }
            let negated = if self.is_kw(Keyword::Not)
                && matches!(
                    self.peek_at(1),
                    TokenKind::Keyword(Keyword::In | Keyword::Between | Keyword::Like)
                ) {
                self.advance();
                true
            } else {
                false
            };
            if self.consume_kw(Keyword::In) {
                self.expect_kind(TokenKind::LParen)?;
                let mut list = Vec::new();
                loop {
                    list.push(self.parse_expr()?);
                    if !self.consume_kind(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect_kind(TokenKind::RParen)?;
                left = Expr::InList {
                    expr: Box::new(left),
                    list,
                    negated,
                };
                continue;
            }
            if self.consume_kw(Keyword::Between) {
                let lo = self.parse_additive()?;
                self.expect_kw(Keyword::And)?;
                let hi = self.parse_additive()?;
                left = Expr::Between {
                    expr: Box::new(left),
                    lo: Box::new(lo),
                    hi: Box::new(hi),
                    negated,
                };
                continue;
            }
            if self.consume_kw(Keyword::Like) {
                let pattern = self.parse_additive()?;
                left = Expr::Like {
                    expr: Box::new(left),
                    pattern: Box::new(pattern),
                    negated,
                };
                continue;
            }

            let op = match self.peek_kind() {
                TokenKind::Eq => BinOpAst::Eq,
                TokenKind::Neq => BinOpAst::Neq,
                TokenKind::Lt => BinOpAst::Lt,
                TokenKind::Le => BinOpAst::Le,
                TokenKind::Gt => BinOpAst::Gt,
                TokenKind::Ge => BinOpAst::Ge,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus => BinOpAst::Add,
                TokenKind::Minus => BinOpAst::Sub,
                TokenKind::Concat => BinOpAst::Concat,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Star => BinOpAst::Mul,
                TokenKind::Slash => BinOpAst::Div,
                TokenKind::Percent => BinOpAst::Mod,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if self.consume_kind(&TokenKind::Minus) {
            let expr = self.parse_unary()?;
            return match expr {
                Expr::Literal(LiteralAst::Int(v)) => Ok(Expr::Literal(LiteralAst::Int(-v))),
                Expr::Literal(LiteralAst::Float(v)) => Ok(Expr::Literal(LiteralAst::Float(-v))),
                other => Ok(Expr::Unary {
                    op: UnaryOpAst::Neg,
                    expr: Box::new(other),
                }),
            };
        }
        if self.consume_kind(&TokenKind::Plus) {
            return self.parse_unary();
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;
        while self.consume_kind(&TokenKind::DoubleColon) {
            let target = self.parse_col_type()?;
            expr = Expr::Cast {
                expr: Box::new(expr),
                target,
            };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.peek_kind().clone() {
            TokenKind::IntLit(v) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::Int(v)))
            }
            TokenKind::FloatLit(v) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::Float(v)))
            }
            TokenKind::StringLit(s) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::String(s)))
            }
            TokenKind::Keyword(Keyword::True) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::Bool(true)))
            }
            TokenKind::Keyword(Keyword::False) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::Bool(false)))
            }
            TokenKind::Keyword(Keyword::Null) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::Null))
            }
            TokenKind::Param(idx) => {
                self.advance();
                Ok(Expr::Param(idx))
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect_kind(TokenKind::RParen)?;
                Ok(inner)
            }
            TokenKind::Keyword(Keyword::Cast) => {
                self.advance();
                self.expect_kind(TokenKind::LParen)?;
                let expr = self.parse_expr()?;
                self.expect_kw(Keyword::As)?;
                let target = self.parse_col_type()?;
                self.expect_kind(TokenKind::RParen)?;
                Ok(Expr::Cast {
                    expr: Box::new(expr),
                    target,
                })
            }
            TokenKind::Keyword(Keyword::Case) => {
                self.advance();
                let operand = if !self.is_kw(Keyword::When) {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                let mut when_then = Vec::new();
                while self.consume_kw(Keyword::When) {
                    let cond = self.parse_expr()?;
                    self.expect_kw(Keyword::Then)?;
                    let res = self.parse_expr()?;
                    when_then.push((cond, res));
                }
                if when_then.is_empty() {
                    return Err(ZenonError::InvalidSql(
                        "CASE requires at least one WHEN branch".into(),
                    ));
                }
                let else_expr = if self.consume_kw(Keyword::Else) {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                self.expect_kw(Keyword::End)?;
                Ok(Expr::Case {
                    operand,
                    when_then,
                    else_expr,
                })
            }
            TokenKind::Ident(_) | TokenKind::QuotedIdent(_) => {
                let first = self.expect_ident()?;
                if self.consume_kind(&TokenKind::LParen) {
                    if let Ok(agg) = parse_agg_func(&first) {
                        if agg == AggFuncAst::Count && self.consume_kind(&TokenKind::Star) {
                            self.expect_kind(TokenKind::RParen)?;
                            return Ok(Expr::Aggregate {
                                func: agg,
                                arg: None,
                                distinct: false,
                            });
                        }
                        let distinct = self.consume_kw(Keyword::Distinct);
                        let arg = self.parse_expr()?;
                        self.expect_kind(TokenKind::RParen)?;
                        return Ok(Expr::Aggregate {
                            func: agg,
                            arg: Some(Box::new(arg)),
                            distinct,
                        });
                    }
                    let mut args = Vec::new();
                    if self.peek_kind() != &TokenKind::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if !self.consume_kind(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.expect_kind(TokenKind::RParen)?;
                    return Ok(Expr::Function {
                        name: first.to_ascii_lowercase(),
                        args,
                    });
                }
                if self.consume_kind(&TokenKind::Dot) {
                    let col = self.expect_ident()?;
                    return Ok(Expr::Column {
                        table: Some(first),
                        name: col,
                    });
                }
                Ok(Expr::Column {
                    table: None,
                    name: first,
                })
            }
            TokenKind::Keyword(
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
                | Keyword::Snapshot
                | Keyword::Rollup
                | Keyword::Default
                | Keyword::Global
                | Keyword::Tenant
                | Keyword::Role
                | Keyword::User
                | Keyword::Password
                | Keyword::Permissions
                | Keyword::Namespace
                | Keyword::Namespaces
                | Keyword::Use
                | Keyword::MaxRamMb
                | Keyword::MaxDiskMb
                | Keyword::MaxConns
                | Keyword::Snapshots
                | Keyword::Clone
                | Keyword::Backup
                | Keyword::Profile,
            ) => {
                let name = self.expect_ident()?;
                if self.consume_kind(&TokenKind::Dot) {
                    let col = self.expect_ident()?;
                    return Ok(Expr::Column {
                        table: Some(name),
                        name: col,
                    });
                }
                Ok(Expr::Column { table: None, name })
            }
            other => Err(ZenonError::InvalidSql(format!(
                "unexpected token {:?} in expression at offset {}",
                other,
                self.peek().pos
            ))),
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
