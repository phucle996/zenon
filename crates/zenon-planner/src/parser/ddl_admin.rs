use zenon_core::{Result, ZenonError};

use crate::ast::*;
use crate::lexer::{Keyword, TokenKind};

use super::Parser;

impl Parser {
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
    pub(super) fn is_namespace_role_scope(&self) -> bool {
        if !self.is_kw(Keyword::Namespace) {
            return false;
        }
        matches!(self.peek_at(1), TokenKind::Keyword(Keyword::Role))
            || (matches!(self.peek_at(1), TokenKind::IntLit(_))
                && matches!(self.peek_at(2), TokenKind::Keyword(Keyword::Role)))
    }

    pub(super) fn parse_role_scope(&mut self) -> Result<(bool, Option<u32>)> {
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

    pub(super) fn parse_create_namespace(&mut self) -> Result<CreateNamespaceStmt> {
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

    pub(super) fn parse_create_backup_profile(&mut self) -> Result<Statement> {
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

    pub(super) fn parse_create_role(&mut self) -> Result<CreateRoleStmt> {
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

    pub(super) fn parse_create_user(&mut self) -> Result<CreateUserStmt> {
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

    pub(super) fn parse_grant_or_bind(&mut self) -> Result<Statement> {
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

    pub(super) fn parse_revoke_or_unbind(&mut self) -> Result<Statement> {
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

    pub(super) fn parse_alter(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Alter)?;
        self.expect_kw(Keyword::User)?;
        let username = self.expect_ident()?;
        self.expect_kw(Keyword::Password)?;
        let password = self.expect_string()?;
        Ok(Statement::ResetPassword { username, password })
    }
}
