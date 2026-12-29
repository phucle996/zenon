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

    pub(super) fn parse_create_namespace(&mut self) -> Result<CreateNamespaceStmt> {
        let name = self.expect_ident()?;
        let mut owner = None;
        let mut ns_id = None;
        let mut replicas = None;
        let mut shards = None;
        let mut max_ram_mb = None;
        let mut max_disk_mb = None;
        let mut max_conns = None;
        loop {
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("owner")) {
                self.advance();
                owner = Some(self.expect_ident()?);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("id"))
            {
                self.advance();
                ns_id = Some(self.expect_u32()?);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("replicas"))
            {
                self.advance();
                let rf = self.expect_u16()?;
                if rf == 0 || (rf & 1) == 0 {
                    return Err(ZenonError::InvalidSql(
                        "REPLICAS must be an odd integer >= 1 (e.g. 1, 3, 5)".into(),
                    ));
                }
                replicas = Some(rf);
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("shards"))
            {
                self.advance();
                let p = self.expect_u16()?;
                if p == 0 || p > zenon_core::MAX_NAMESPACE_SHARDS {
                    return Err(ZenonError::InvalidSql(format!(
                        "SHARDS must be between 1 and {}",
                        zenon_core::MAX_NAMESPACE_SHARDS
                    )));
                }
                shards = Some(p);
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
            owner,
            ns_id,
            replicas,
            shards,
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
        Ok(CreateRoleStmt { name, level, perms })
    }

    pub(super) fn parse_create_user(&mut self) -> Result<CreateUserStmt> {
        let username = self.expect_ident()?;
        self.expect_kw(Keyword::Password)?;
        let password = self.expect_string()?;
        self.expect_kw(Keyword::Role)?;
        let role_name = self.expect_ident()?;
        Ok(CreateUserStmt {
            username,
            password,
            role_name,
        })
    }

    pub(super) fn parse_grant(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Grant)?;
        Ok(Statement::Grant(self.parse_grant_revoke_body(true)?))
    }

    pub(super) fn parse_revoke(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Revoke)?;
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
        self.expect_kw(Keyword::Role)?;
        let role_name = self.expect_ident()?;
        Ok(GrantRevokeStmt {
            perms,
            table,
            role_name,
        })
    }

    pub(super) fn parse_alter(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Alter)?;
        if self.consume_kw(Keyword::User) {
            let username = self.expect_ident()?;
            self.expect_kw(Keyword::Password)?;
            let password = self.expect_string()?;
            return Ok(Statement::ResetPassword { username, password });
        }
        if self.consume_kw(Keyword::Namespace) {
            return self.parse_alter_namespace();
        }
        if self.consume_kw(Keyword::Table) {
            return Ok(Statement::AlterTable(self.parse_alter_table()?));
        }
        Err(ZenonError::InvalidSql(
            "ALTER supports TABLE, USER, or NAMESPACE".into(),
        ))
    }

    fn parse_alter_namespace(&mut self) -> Result<Statement> {
        let name = self.expect_ident()?;
        let action = if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("suspend"))
        {
            self.advance();
            AlterNamespaceAction::Suspend
        } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("resume"))
        {
            self.advance();
            AlterNamespaceAction::Resume
        } else if self.consume_kw(Keyword::Set) {
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("replicas"))
            {
                self.advance();
                let rf = self.expect_u16()?;
                if rf == 0 || (rf & 1) == 0 {
                    return Err(ZenonError::InvalidSql(
                        "REPLICAS must be an odd integer >= 1 (e.g. 1, 3, 5)".into(),
                    ));
                }
                AlterNamespaceAction::SetReplicas(rf)
            } else {
                let mut max_ram_mb = None;
                let mut max_disk_mb = None;
                let mut max_conns = None;
                loop {
                    if self.consume_kw(Keyword::MaxRamMb) {
                        max_ram_mb = Some(self.expect_u64()?);
                    } else if self.consume_kw(Keyword::MaxDiskMb) {
                        max_disk_mb = Some(self.expect_u64()?);
                    } else if self.consume_kw(Keyword::MaxConns) {
                        max_conns = Some(self.expect_u32()?);
                    } else {
                        break;
                    }
                    self.consume_kind(&TokenKind::Comma);
                }
                if max_ram_mb.is_none() && max_disk_mb.is_none() && max_conns.is_none() {
                    return Err(ZenonError::InvalidSql(
                        "ALTER NAMESPACE SET requires REPLICAS, MAX_RAM_MB, MAX_DISK_MB, or MAX_CONNS".into(),
                    ));
                }
                AlterNamespaceAction::SetQuota {
                    max_ram_mb,
                    max_disk_mb,
                    max_conns,
                }
            }
        } else if self.consume_kw(Keyword::Grant) {
            AlterNamespaceAction::GrantOwner(self.parse_perm_list()?)
        } else if self.consume_kw(Keyword::Revoke) {
            AlterNamespaceAction::RevokeOwner(self.parse_perm_list()?)
        } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("reset"))
        {
            self.advance();
            if !matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("owner")) {
                return Err(ZenonError::InvalidSql(
                    "expected OWNER after ALTER NAMESPACE ... RESET".into(),
                ));
            }
            self.advance();
            self.expect_kw(Keyword::Password)?;
            AlterNamespaceAction::ResetOwnerPassword(self.expect_string()?)
        } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("transfer"))
        {
            self.advance();
            if !matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("owner")) {
                return Err(ZenonError::InvalidSql(
                    "expected OWNER after ALTER NAMESPACE ... TRANSFER".into(),
                ));
            }
            self.advance();
            self.expect_kw(Keyword::To)?;
            AlterNamespaceAction::TransferOwner(self.expect_ident()?)
        } else {
            return Err(ZenonError::InvalidSql(
                "expected SUSPEND, RESUME, SET, GRANT, REVOKE, RESET OWNER PASSWORD, or TRANSFER OWNER TO".into(),
            ));
        };
        Ok(Statement::AlterNamespace { name, action })
    }
}
