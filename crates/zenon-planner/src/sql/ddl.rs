use zenon_core::{
    AutoIdKind, BoxMode, ColType, DEFAULT_BOX_LEASE_MS, DEFAULT_BOX_MAX_BYTES, Result, ZenonError,
};

use super::ast::*;
use super::{Keyword, Parser, TokenKind, parse_agg_func};

impl Parser {
    pub(super) fn parse_create_table(&mut self) -> Result<CreateTableStmt> {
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
        let mut checks: Vec<(Option<String>, Expr)> = Vec::new();
        loop {
            if self.consume_kw(Keyword::Primary) {
                self.expect_kw(Keyword::Key)?;
                self.expect_kind(TokenKind::LParen)?;
                primary_key = self.parse_ident_list()?;
                self.expect_kind(TokenKind::RParen)?;
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("constraint"))
            {
                self.advance();
                let cname = self.expect_ident()?;
                if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("check"))
                {
                    self.advance();
                    self.expect_kind(TokenKind::LParen)?;
                    let expr = self.parse_expr()?;
                    self.expect_kind(TokenKind::RParen)?;
                    checks.push((Some(cname), expr));
                } else if self.consume_kw(Keyword::Primary) {
                    self.expect_kw(Keyword::Key)?;
                    self.expect_kind(TokenKind::LParen)?;
                    primary_key = self.parse_ident_list()?;
                    self.expect_kind(TokenKind::RParen)?;
                } else {
                    return Err(ZenonError::InvalidSql(format!(
                        "unsupported table CONSTRAINT '{cname}' (only CHECK and PRIMARY KEY supported)"
                    )));
                }
            } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("check"))
            {
                self.advance();
                self.expect_kind(TokenKind::LParen)?;
                let expr = self.parse_expr()?;
                self.expect_kind(TokenKind::RParen)?;
                checks.push((None, expr));
            } else {
                let col_name = self.expect_ident()?;
                let (col_type, mut auto_id) = self.parse_col_type_and_auto_id()?;
                let mut not_null = auto_id != AutoIdKind::None;
                let mut col_pk = false;
                let mut unique = false;
                let mut default_expr: Option<Expr> = None;
                let mut check_expr: Option<Expr> = None;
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
                    } else if self.consume_kw(Keyword::Default) {
                        let expr = self.parse_expr()?;
                        if let Expr::Function { ref name, ref args } = expr {
                            if !args.is_empty() {
                                return Err(ZenonError::InvalidSql(format!(
                                    "DEFAULT {}() takes 0 arguments",
                                    name.to_ascii_uppercase()
                                )));
                            }
                            auto_id = match name.as_str() {
                                "snowflake" => {
                                    if col_type != ColType::Int64 {
                                        return Err(ZenonError::InvalidSql(
                                            "DEFAULT SNOWFLAKE() requires BIGINT/INT8 column"
                                                .into(),
                                        ));
                                    }
                                    AutoIdKind::Snowflake
                                }
                                "uuid7" => {
                                    if col_type != ColType::Uuid {
                                        return Err(ZenonError::InvalidSql(
                                            "DEFAULT UUID7() requires UUID column".into(),
                                        ));
                                    }
                                    AutoIdKind::Uuid7
                                }
                                "uuid4" => {
                                    if col_type != ColType::Uuid {
                                        return Err(ZenonError::InvalidSql(
                                            "DEFAULT UUID4() requires UUID column".into(),
                                        ));
                                    }
                                    AutoIdKind::Uuid4
                                }
                                "ulid" => {
                                    if col_type != ColType::Ulid {
                                        return Err(ZenonError::InvalidSql(
                                            "DEFAULT ULID() requires ULID column".into(),
                                        ));
                                    }
                                    AutoIdKind::Ulid
                                }
                                _ => {
                                    return Err(ZenonError::InvalidSql(format!(
                                        "unsupported DEFAULT function '{name}'"
                                    )));
                                }
                            };
                        } else {
                            default_expr = Some(expr);
                        }
                    } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("check"))
                    {
                        self.advance();
                        self.expect_kind(TokenKind::LParen)?;
                        check_expr = Some(self.parse_expr()?);
                        self.expect_kind(TokenKind::RParen)?;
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
                    auto_id,
                    default_expr,
                    check_expr,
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
            checks,
            partition,
        })
    }

    pub(super) fn parse_create_index(
        &mut self,
        unique: bool,
        local: bool,
    ) -> Result<CreateIndexStmt> {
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
        let mut columns = Vec::new();
        loop {
            let col_name = self.expect_ident()?;
            let desc = if self.consume_kw(Keyword::Desc) {
                true
            } else {
                let _ = self.consume_kw(Keyword::Asc);
                false
            };
            columns.push(IndexColumnAst {
                name: col_name,
                desc,
            });
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect_kind(TokenKind::RParen)?;
        let predicate = if self.consume_kw(Keyword::Where) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(CreateIndexStmt {
            unique,
            local,
            if_not_exists,
            name,
            table,
            columns,
            predicate,
        })
    }

    pub(super) fn parse_create_rollup(&mut self) -> Result<CreateRollupStmt> {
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

    pub(super) fn parse_col_type(&mut self) -> Result<ColType> {
        Ok(self.parse_col_type_and_auto_id()?.0)
    }

    fn parse_col_type_and_auto_id(&mut self) -> Result<(ColType, AutoIdKind)> {
        let name = self.expect_ident()?;
        let upper = name.to_ascii_uppercase();
        let res = match upper.as_str() {
            "BOOL" | "BOOLEAN" => (ColType::Bool, AutoIdKind::None),
            "INT" | "INT4" | "INTEGER" | "SMALLINT" | "INT2" => (ColType::Int32, AutoIdKind::None),
            "BIGINT" | "INT8" => (ColType::Int64, AutoIdKind::None),
            "BIGSERIAL" | "SERIAL" => (ColType::Int64, AutoIdKind::BigSerial),
            "SNOWFLAKE" => (ColType::Int64, AutoIdKind::Snowflake),
            "DOUBLE" => {
                if let TokenKind::Ident(next) = self.peek_kind()
                    && next.eq_ignore_ascii_case("precision")
                {
                    self.advance();
                }
                (ColType::Float64, AutoIdKind::None)
            }
            "FLOAT" | "FLOAT8" | "FLOAT4" | "REAL" => {
                if self.consume_kind(&TokenKind::LParen) {
                    let _ = self.expect_usize()?;
                    if self.consume_kind(&TokenKind::Comma) {
                        let _ = self.expect_usize()?;
                    }
                    self.expect_kind(TokenKind::RParen)?;
                }
                (ColType::Float64, AutoIdKind::None)
            }
            "DECIMAL64" => {
                let scale = if self.consume_kind(&TokenKind::LParen) {
                    let s = self.expect_usize()?;
                    self.expect_kind(TokenKind::RParen)?;
                    u8::try_from(s).map_err(|_| {
                        ZenonError::InvalidSql(format!("DECIMAL64 scale {s} out of range"))
                    })?
                } else {
                    2
                };
                zenon_core::validate_dec64_scale(scale)?;
                (ColType::Decimal64(scale), AutoIdKind::None)
            }
            "DECIMAL128" => {
                let scale = if self.consume_kind(&TokenKind::LParen) {
                    let s = self.expect_usize()?;
                    self.expect_kind(TokenKind::RParen)?;
                    u8::try_from(s).map_err(|_| {
                        ZenonError::InvalidSql(format!("DECIMAL128 scale {s} out of range"))
                    })?
                } else {
                    6
                };
                zenon_core::validate_dec128_scale(scale)?;
                (ColType::Decimal128(scale), AutoIdKind::None)
            }
            "NUMERIC" | "DECIMAL" => {
                let ty = if self.consume_kind(&TokenKind::LParen) {
                    let p = self.expect_usize()?;
                    let s = if self.consume_kind(&TokenKind::Comma) {
                        self.expect_usize()?
                    } else {
                        0
                    };
                    self.expect_kind(TokenKind::RParen)?;
                    if p == 0 || p > 38 {
                        return Err(ZenonError::InvalidSql(format!(
                            "DECIMAL precision {p} must be between 1 and 38"
                        )));
                    }
                    if s > p {
                        return Err(ZenonError::InvalidSql(format!(
                            "DECIMAL scale {s} cannot exceed precision {p}"
                        )));
                    }
                    if p <= 18 {
                        ColType::Decimal64(s as u8)
                    } else {
                        ColType::Decimal128(s as u8)
                    }
                } else {
                    ColType::Decimal128(6)
                };
                (ty, AutoIdKind::None)
            }
            "TEXT" | "STRING" => (ColType::Text, AutoIdKind::None),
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
                (ColType::Text, AutoIdKind::None)
            }
            "BYTEA" | "BYTES" | "BLOB" | "BINARY" => (ColType::Bytes, AutoIdKind::None),
            "TIMESTAMP" | "TIMESTAMPTZ" => {
                if self.consume_kw(Keyword::With) {
                    for _ in 0..2 {
                        let _ = self.expect_ident()?;
                    }
                }
                (ColType::Timestamp, AutoIdKind::None)
            }
            "UUID" => (ColType::Uuid, AutoIdKind::None),
            "UUID7" => (ColType::Uuid, AutoIdKind::Uuid7),
            "UUID4" => (ColType::Uuid, AutoIdKind::Uuid4),
            "ULID" => (ColType::Ulid, AutoIdKind::Ulid),
            "JSONB" | "JSON" => (ColType::Jsonb, AutoIdKind::None),
            _ => {
                return Err(ZenonError::InvalidSql(format!(
                    "unsupported column type '{name}'"
                )));
            }
        };
        Ok(res)
    }

    pub(super) fn parse_alter_table(&mut self) -> Result<AlterTableStmt> {
        let table = self.expect_ident()?;
        let action = if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("add"))
        {
            self.advance();
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("column")) {
                self.advance();
            }
            let col_name = self.expect_ident()?;
            let (col_type, mut auto_id) = self.parse_col_type_and_auto_id()?;
            let mut not_null = auto_id != AutoIdKind::None;
            let mut default_expr: Option<Expr> = None;
            let mut check_expr: Option<Expr> = None;
            loop {
                if self.consume_kw(Keyword::Not) {
                    self.expect_kw(Keyword::Null)?;
                    not_null = true;
                } else if self.consume_kw(Keyword::Null) {
                    not_null = false;
                } else if self.consume_kw(Keyword::Default) {
                    let expr = self.parse_expr()?;
                    if let Expr::Function { ref name, ref args } = expr {
                        if !args.is_empty() {
                            return Err(ZenonError::InvalidSql(format!(
                                "DEFAULT {}() takes 0 arguments",
                                name.to_ascii_uppercase()
                            )));
                        }
                        auto_id = match name.as_str() {
                            "snowflake" if col_type == ColType::Int64 => AutoIdKind::Snowflake,
                            "uuid7" if col_type == ColType::Uuid => AutoIdKind::Uuid7,
                            "uuid4" if col_type == ColType::Uuid => AutoIdKind::Uuid4,
                            "ulid" if col_type == ColType::Ulid => AutoIdKind::Ulid,
                            _ => {
                                return Err(ZenonError::InvalidSql(format!(
                                    "unsupported DEFAULT function '{name}'"
                                )));
                            }
                        };
                    } else {
                        default_expr = Some(expr);
                    }
                } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("check"))
                {
                    self.advance();
                    self.expect_kind(TokenKind::LParen)?;
                    check_expr = Some(self.parse_expr()?);
                    self.expect_kind(TokenKind::RParen)?;
                } else {
                    break;
                }
            }
            AlterTableAction::AddColumn(ColumnDefAst {
                name: col_name,
                col_type,
                not_null,
                primary_key: false,
                unique: false,
                auto_id,
                default_expr,
                check_expr,
            })
        } else if self.consume_kw(Keyword::Drop) {
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("column")) {
                self.advance();
            }
            let if_exists = if self.consume_kw(Keyword::If) {
                self.expect_kw(Keyword::Exists)?;
                true
            } else {
                false
            };
            let name = self.expect_ident()?;
            AlterTableAction::DropColumn { name, if_exists }
        } else if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("rename"))
        {
            self.advance();
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("column")) {
                self.advance();
            }
            let old_name = self.expect_ident()?;
            self.expect_kw(Keyword::To)?;
            let new_name = self.expect_ident()?;
            AlterTableAction::RenameColumn { old_name, new_name }
        } else if self.consume_kw(Keyword::Alter) {
            if matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case("column")) {
                self.advance();
            }
            let col_name = self.expect_ident()?;
            if self.consume_kw(Keyword::Set) {
                self.expect_kw(Keyword::Not)?;
                self.expect_kw(Keyword::Null)?;
                AlterTableAction::SetNotNull { col_name }
            } else if self.consume_kw(Keyword::Drop) {
                self.expect_kw(Keyword::Not)?;
                self.expect_kw(Keyword::Null)?;
                AlterTableAction::DropNotNull { col_name }
            } else {
                return Err(ZenonError::InvalidSql(
                    "ALTER COLUMN supports SET NOT NULL or DROP NOT NULL".into(),
                ));
            }
        } else {
            return Err(ZenonError::InvalidSql(
                "ALTER TABLE supports ADD COLUMN, DROP COLUMN, RENAME COLUMN, ALTER COLUMN".into(),
            ));
        };
        Ok(AlterTableStmt { table, action })
    }
}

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

impl Parser {
    #[inline]
    pub(super) fn is_ident_ci(&self, expected: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Ident(s) if s.eq_ignore_ascii_case(expected))
    }

    #[inline]
    pub(super) fn consume_ident_ci(&mut self, expected: &str) -> bool {
        if self.is_ident_ci(expected) {
            self.advance();
            true
        } else {
            false
        }
    }

    pub(super) fn parse_create_box_or_rule(&mut self) -> Result<Statement> {
        self.advance();
        if self.consume_ident_ci("rule") {
            return self.parse_create_box_rule();
        }
        let if_not_exists = if self.consume_kw(Keyword::If) {
            self.expect_kw(Keyword::Not)?;
            self.expect_kw(Keyword::Exists)?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?;
        let mut mode = BoxMode::Queue;
        let mut ttl_ms = 0u64;
        let mut max_bytes = DEFAULT_BOX_MAX_BYTES;
        let mut dedup = false;

        loop {
            if self.consume_ident_ci("mode") {
                if self.consume_ident_ci("queue") {
                    mode = BoxMode::Queue;
                } else if self.consume_ident_ci("ring") {
                    mode = BoxMode::Ring;
                } else if self.consume_ident_ci("ttl") {
                    mode = BoxMode::Ttl;
                } else {
                    return Err(ZenonError::InvalidSql(
                        "CREATE BOX MODE requires QUEUE, RING, or TTL".into(),
                    ));
                }
            } else if self.consume_ident_ci("ttl") {
                ttl_ms = self.parse_duration_ms()?;
            } else if self.consume_ident_ci("max_bytes") {
                max_bytes = self.expect_u64()?;
            } else if self.consume_ident_ci("dedup") {
                dedup = true;
            } else {
                break;
            }
        }
        Ok(Statement::CreateBox(CreateBoxStmt {
            name,
            if_not_exists,
            mode,
            ttl_ms,
            max_bytes,
            dedup,
        }))
    }

    fn parse_create_box_rule(&mut self) -> Result<Statement> {
        let name = self.expect_ident()?;
        self.expect_kw(Keyword::When)?;
        let trigger = if self.consume_kw(Keyword::Table) {
            let table = self.expect_ident()?;
            let _ = self.consume_kw(Keyword::On);
            let mut on_insert = false;
            let mut on_update = false;
            let mut on_delete = false;
            loop {
                if self.consume_kw(Keyword::Insert) {
                    on_insert = true;
                } else if self.consume_kw(Keyword::Update) {
                    on_update = true;
                } else if self.consume_kw(Keyword::Delete) {
                    on_delete = true;
                } else {
                    return Err(ZenonError::InvalidSql(
                        "CREATE BOX RULE ON requires INSERT, UPDATE, or DELETE".into(),
                    ));
                }
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
            BoxRuleTriggerAst::TableWrite {
                table,
                on_insert,
                on_update,
                on_delete,
            }
        } else if self.consume_ident_ci("box") {
            let box_name = self.expect_ident()?;
            let _ = self.consume_kw(Keyword::On);
            if !self.consume_ident_ci("push") {
                return Err(ZenonError::InvalidSql(
                    "CREATE BOX RULE WHEN BOX requires ON PUSH".into(),
                ));
            }
            BoxRuleTriggerAst::BoxPush { box_name }
        } else {
            return Err(ZenonError::InvalidSql(
                "CREATE BOX RULE WHEN requires TABLE or BOX".into(),
            ));
        };

        let action = if self.consume_ident_ci("push") {
            let _ = self.consume_kw(Keyword::Into);
            let _ = self.consume_ident_ci("box");
            let box_name = self.expect_ident()?;
            let mut key_col = None;
            let mut payload_col = None;
            loop {
                if self.consume_kw(Keyword::Key) {
                    key_col = Some(self.expect_ident()?);
                } else if self.consume_ident_ci("payload") {
                    payload_col = Some(self.expect_ident()?);
                } else {
                    break;
                }
            }
            BoxRuleActionAst::PushIntoBox {
                box_name,
                key_col,
                payload_col,
            }
        } else if self.consume_ident_ci("apply") {
            self.expect_kw(Keyword::Into)?;
            let _ = self.consume_kw(Keyword::Table);
            let table = self.expect_ident()?;
            let mut on_conflict_nothing = false;
            let mut consume = false;
            loop {
                if self.consume_kw(Keyword::On) {
                    self.expect_kw(Keyword::Conflict)?;
                    self.expect_kw(Keyword::Do)?;
                    self.expect_kw(Keyword::Nothing)?;
                    on_conflict_nothing = true;
                } else if self.consume_ident_ci("consume") {
                    consume = true;
                } else {
                    break;
                }
            }
            BoxRuleActionAst::ApplyIntoTable {
                table,
                on_conflict_nothing,
                consume,
            }
        } else {
            return Err(ZenonError::InvalidSql(
                "CREATE BOX RULE requires PUSH INTO or APPLY INTO".into(),
            ));
        };

        Ok(Statement::CreateBoxRule(CreateBoxRuleStmt {
            name,
            trigger,
            action,
        }))
    }

    pub(super) fn parse_drop_box_or_rule(&mut self) -> Result<Statement> {
        self.advance();
        let is_rule = self.consume_ident_ci("rule");
        let if_exists = if self.consume_kw(Keyword::If) {
            self.expect_kw(Keyword::Exists)?;
            true
        } else {
            false
        };
        let name = self.expect_ident()?;
        if is_rule {
            Ok(Statement::DropBoxRule { name, if_exists })
        } else {
            Ok(Statement::DropBox { name, if_exists })
        }
    }

    pub(super) fn parse_box_op(&mut self) -> Result<Statement> {
        self.advance();
        if self.consume_ident_ci("push") {
            let box_name = self.expect_ident()?;
            let key = if self.consume_kw(Keyword::Key) {
                self.parse_expr()?
            } else {
                Expr::Literal(LiteralAst::String(String::new()))
            };
            if !self.consume_ident_ci("payload") {
                return Err(ZenonError::InvalidSql(
                    "BOX PUSH requires PAYLOAD <expr>".into(),
                ));
            }
            let payload = self.parse_expr()?;
            return Ok(Statement::BoxOp(BoxOpStmt::Push {
                box_name,
                key,
                payload,
            }));
        }
        if self.consume_ident_ci("claim") {
            let box_name = self.expect_ident()?;
            let mut limit = 1usize;
            let mut lease_ms = DEFAULT_BOX_LEASE_MS;
            loop {
                if self.consume_kw(Keyword::Limit) {
                    limit = self.expect_usize()?;
                } else if self.consume_ident_ci("lease") {
                    lease_ms = self.parse_duration_ms()?;
                } else {
                    break;
                }
            }
            return Ok(Statement::BoxOp(BoxOpStmt::Claim {
                box_name,
                limit,
                lease_ms,
            }));
        }
        if self.consume_ident_ci("ack") {
            let box_name = self.expect_ident()?;
            let _ = self.consume_ident_ci("seq");
            let mut seqs = Vec::new();
            loop {
                seqs.push(self.expect_u64()?);
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
            return Ok(Statement::BoxOp(BoxOpStmt::Ack { box_name, seqs }));
        }
        if self.consume_ident_ci("pop") {
            let box_name = self.expect_ident()?;
            let limit = if self.consume_kw(Keyword::Limit) {
                self.expect_usize()?
            } else {
                1
            };
            return Ok(Statement::BoxOp(BoxOpStmt::Pop { box_name, limit }));
        }
        if self.consume_ident_ci("peek") {
            let box_name = self.expect_ident()?;
            let mut limit = 20usize;
            let mut as_json = false;
            loop {
                if self.consume_kw(Keyword::Limit) {
                    limit = self.expect_usize()?;
                } else if self.consume_kw(Keyword::As) {
                    if !self.consume_ident_ci("json") {
                        return Err(ZenonError::InvalidSql(
                            "BOX PEEK AS supports only JSON".into(),
                        ));
                    }
                    as_json = true;
                } else {
                    break;
                }
            }
            return Ok(Statement::BoxOp(BoxOpStmt::Peek {
                box_name,
                limit,
                as_json,
            }));
        }
        Err(ZenonError::InvalidSql(
            "BOX requires PUSH, CLAIM, ACK, POP, or PEEK".into(),
        ))
    }

    pub(super) fn parse_box_cte_body(&mut self) -> Result<CteBody> {
        self.advance();
        if self.consume_ident_ci("pop") {
            let box_name = self.expect_ident()?;
            let limit = if self.consume_kw(Keyword::Limit) {
                self.expect_usize()?
            } else {
                1
            };
            return Ok(CteBody::BoxPop { box_name, limit });
        }
        if self.consume_ident_ci("claim") {
            let box_name = self.expect_ident()?;
            let mut limit = 1usize;
            let mut lease_ms = DEFAULT_BOX_LEASE_MS;
            loop {
                if self.consume_kw(Keyword::Limit) {
                    limit = self.expect_usize()?;
                } else if self.consume_ident_ci("lease") {
                    lease_ms = self.parse_duration_ms()?;
                } else {
                    break;
                }
            }
            return Ok(CteBody::BoxClaim {
                box_name,
                limit,
                lease_ms,
            });
        }
        if self.consume_ident_ci("push") {
            let box_name = self.expect_ident()?;
            let key_expr = if self.consume_kw(Keyword::Key) {
                self.parse_expr()?
            } else {
                Expr::Literal(LiteralAst::String(String::new()))
            };
            if !self.consume_ident_ci("payload") {
                return Err(ZenonError::InvalidSql(
                    "BOX PUSH in CTE requires PAYLOAD <expr> FROM <cte>".into(),
                ));
            }
            let payload_expr = self.parse_expr()?;
            self.expect_kw(Keyword::From)?;
            let from_cte = self.expect_ident()?;
            return Ok(CteBody::BoxPushFromCte {
                box_name,
                from_cte,
                key_expr,
                payload_expr,
            });
        }
        Err(ZenonError::InvalidSql(
            "BOX in CTE requires POP, CLAIM, or PUSH ... FROM <cte>".into(),
        ))
    }

    fn parse_duration_ms(&mut self) -> Result<u64> {
        match self.advance().kind {
            TokenKind::IntLit(v) if v >= 0 => Ok(v as u64),
            TokenKind::StringLit(s) => parse_duration_str_ms(&s),
            other => Err(ZenonError::InvalidSql(format!(
                "expected duration literal, got {other:?}"
            ))),
        }
    }
}

fn parse_duration_str_ms(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(v) = s.strip_suffix("ms") {
        return v
            .trim()
            .parse::<u64>()
            .map_err(|_| ZenonError::InvalidSql(format!("invalid duration: {raw}")));
    }
    if let Some(v) = s.strip_suffix('s') {
        return v
            .trim()
            .parse::<u64>()
            .map(|n| n.saturating_mul(1_000))
            .map_err(|_| ZenonError::InvalidSql(format!("invalid duration: {raw}")));
    }
    if let Some(v) = s.strip_suffix('m') {
        return v
            .trim()
            .parse::<u64>()
            .map(|n| n.saturating_mul(60_000))
            .map_err(|_| ZenonError::InvalidSql(format!("invalid duration: {raw}")));
    }
    if let Some(v) = s.strip_suffix('h') {
        return v
            .trim()
            .parse::<u64>()
            .map(|n| n.saturating_mul(3_600_000))
            .map_err(|_| ZenonError::InvalidSql(format!("invalid duration: {raw}")));
    }
    if let Some(v) = s.strip_suffix('d') {
        return v
            .trim()
            .parse::<u64>()
            .map(|n| n.saturating_mul(86_400_000))
            .map_err(|_| ZenonError::InvalidSql(format!("invalid duration: {raw}")));
    }
    s.parse::<u64>()
        .map_err(|_| ZenonError::InvalidSql(format!("invalid duration: {raw}")))
}
