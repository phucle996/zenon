use zenon_core::{ColType, Result, ZenonError};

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
}
