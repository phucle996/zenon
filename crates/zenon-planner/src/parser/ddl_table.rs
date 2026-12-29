use zenon_core::{AutoIdKind, ColType, Result, ZenonError};

use crate::ast::*;
use crate::lexer::{Keyword, TokenKind};

use super::{Parser, parse_agg_func};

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
