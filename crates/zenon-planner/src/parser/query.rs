use zenon_core::{Result, RowLockClause, RowLockMode, RowLockPolicy, ZenonError};

use crate::ast::*;
use crate::lexer::{Keyword, TokenKind};

use super::{Parser, parse_agg_func};

impl Parser {
    pub(super) fn parse_explain(&mut self) -> Result<Statement> {
        self.expect_kw(Keyword::Explain)?;
        let mut analyze = false;
        let mut perf = false;
        if self.consume_kind(&TokenKind::LParen) {
            loop {
                if self.consume_kw(Keyword::Analyze) {
                    analyze = true;
                } else if self.consume_kw(Keyword::Perf) {
                    analyze = true;
                    perf = true;
                } else {
                    return Err(ZenonError::InvalidSql(format!(
                        "unsupported EXPLAIN option {:?}",
                        self.peek_kind()
                    )));
                }
                if !self.consume_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect_kind(TokenKind::RParen)?;
        } else {
            if self.consume_kw(Keyword::Analyze) {
                analyze = true;
            }
            if self.consume_kw(Keyword::Perf) {
                analyze = true;
                perf = true;
            }
        }
        let stmt = self.parse_statement()?;
        Ok(Statement::Explain {
            analyze,
            perf,
            stmt: Box::new(stmt),
        })
    }

    pub(super) fn parse_begin(&mut self) -> Result<Statement> {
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

    pub(super) fn parse_set(&mut self) -> Result<Statement> {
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
            TokenKind::DecimalLit(s) => s,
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

    pub(super) fn parse_copy(&mut self) -> Result<CopyStmt> {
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

    pub(super) fn parse_insert(&mut self) -> Result<InsertStmt> {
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
        let source = if self.consume_kw(Keyword::Values) {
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
            InsertSource::Values(values)
        } else if self.is_kw(Keyword::Select) || self.is_kw(Keyword::With) {
            InsertSource::Query(Box::new(self.parse_query()?))
        } else {
            return Err(ZenonError::InvalidSql(
                "INSERT requires VALUES or SELECT".into(),
            ));
        };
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
                let filter = if self.consume_kw(Keyword::Where) {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                OnConflictAction::DoUpdate {
                    assignments,
                    filter,
                }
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
            source,
            on_conflict,
            returning,
        })
    }

    pub(super) fn parse_update(&mut self) -> Result<UpdateStmt> {
        self.expect_kw(Keyword::Update)?;
        let table = self.expect_ident()?;
        self.expect_kw(Keyword::Set)?;
        let assignments = self.parse_assignments()?;
        let from = if self.consume_kw(Keyword::From) {
            Some(self.parse_table_ref()?)
        } else {
            None
        };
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
            from,
            filter,
            returning,
        })
    }

    pub(super) fn parse_delete(&mut self) -> Result<DeleteStmt> {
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

    pub(super) fn parse_with_statement(&mut self) -> Result<Statement> {
        let ctes = self.parse_cte_list()?;
        match self.peek_kind() {
            TokenKind::Keyword(Keyword::Insert) => Ok(Statement::WithDml {
                ctes,
                target: Box::new(CteBody::Insert(self.parse_insert()?)),
            }),
            TokenKind::Keyword(Keyword::Update) => Ok(Statement::WithDml {
                ctes,
                target: Box::new(CteBody::Update(self.parse_update()?)),
            }),
            TokenKind::Keyword(Keyword::Delete) => Ok(Statement::WithDml {
                ctes,
                target: Box::new(CteBody::Delete(self.parse_delete()?)),
            }),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("box") => Ok(Statement::WithDml {
                ctes,
                target: Box::new(self.parse_box_cte_body()?),
            }),
            _ => Ok(Statement::Query(self.parse_select_tail(ctes)?)),
        }
    }

    fn parse_cte_list(&mut self) -> Result<Vec<CteDef>> {
        self.expect_kw(Keyword::With)?;
        let mut ctes = Vec::new();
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
            let body = match self.peek_kind() {
                TokenKind::Keyword(Keyword::Insert) => CteBody::Insert(self.parse_insert()?),
                TokenKind::Keyword(Keyword::Update) => CteBody::Update(self.parse_update()?),
                TokenKind::Keyword(Keyword::Delete) => CteBody::Delete(self.parse_delete()?),
                TokenKind::Ident(s) if s.eq_ignore_ascii_case("box") => {
                    self.parse_box_cte_body()?
                }
                _ => CteBody::Query(Box::new(self.parse_query()?)),
            };
            self.expect_kind(TokenKind::RParen)?;
            ctes.push(CteDef {
                name,
                col_aliases,
                body,
            });
            if !self.consume_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(ctes)
    }

    pub(super) fn parse_query(&mut self) -> Result<QueryStmt> {
        let ctes = if self.is_kw(Keyword::With) {
            self.parse_cte_list()?
        } else {
            Vec::new()
        };
        self.parse_select_tail(ctes)
    }

    fn parse_select_tail(&mut self, ctes: Vec<CteDef>) -> Result<QueryStmt> {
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
                } else if self.consume_kw(Keyword::Right) {
                    let _ = self.consume_kw(Keyword::Outer);
                    self.expect_kw(Keyword::Join)?;
                    JoinType::Right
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

        let row_lock = self.parse_row_lock_clause()?;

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
            row_lock,
        })
    }

    #[inline]
    fn is_row_lock_start(&self) -> bool {
        let is_for = matches!(
            self.peek_kind(),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("for")
        );
        if !is_for {
            return false;
        }
        matches!(self.peek_at(1), TokenKind::Keyword(Keyword::Update))
            || matches!(
                self.peek_at(1),
                TokenKind::Ident(s) if s.eq_ignore_ascii_case("share")
            )
    }

    fn parse_row_lock_clause(&mut self) -> Result<Option<RowLockClause>> {
        if !self.is_row_lock_start() {
            return Ok(None);
        }
        self.advance();
        let mode = if self.consume_kw(Keyword::Update) {
            RowLockMode::Exclusive
        } else if matches!(
            self.peek_kind(),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("share")
        ) {
            self.advance();
            RowLockMode::Shared
        } else {
            return Err(ZenonError::InvalidSql(
                "FOR locking clause requires UPDATE or SHARE".into(),
            ));
        };
        let policy = if matches!(
            self.peek_kind(),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("nowait")
        ) {
            self.advance();
            RowLockPolicy::NoWait
        } else if matches!(
            self.peek_kind(),
            TokenKind::Ident(s) if s.eq_ignore_ascii_case("skip")
        ) {
            self.advance();
            if !matches!(
                self.peek_kind(),
                TokenKind::Ident(s) if s.eq_ignore_ascii_case("locked")
            ) {
                return Err(ZenonError::InvalidSql(
                    "SKIP must be followed by LOCKED".into(),
                ));
            }
            self.advance();
            RowLockPolicy::SkipLocked
        } else {
            RowLockPolicy::Wait
        };
        Ok(Some(RowLockClause { mode, policy }))
    }

    fn parse_table_ref(&mut self) -> Result<TableRef> {
        let mut name = self.expect_ident()?;
        if self.consume_kind(&TokenKind::Dot) {
            let sub = self.expect_ident()?;
            name.push('.');
            name.push_str(&sub);
        }
        let alias = if self.consume_kw(Keyword::As)
            || (!self.is_row_lock_start()
                && matches!(
                    self.peek_kind(),
                    TokenKind::Ident(_) | TokenKind::QuotedIdent(_)
                )) {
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

    pub(super) fn parse_expr(&mut self) -> Result<Expr> {
        self.with_depth(Self::parse_or)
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
            if self.consume_kw(Keyword::Exists) {
                self.expect_kind(TokenKind::LParen)?;
                let query = self.with_depth(Self::parse_query)?;
                self.expect_kind(TokenKind::RParen)?;
                return Ok(Expr::Exists {
                    query: Box::new(query),
                    negated: true,
                });
            }
            let expr = self.with_depth(Self::parse_not)?;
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
            let expr = self.with_depth(Self::parse_unary)?;
            return match expr {
                Expr::Literal(LiteralAst::Int(v)) => match v.checked_neg() {
                    Some(n) => Ok(Expr::Literal(LiteralAst::Int(n))),
                    None => Ok(Expr::Unary {
                        op: UnaryOpAst::Neg,
                        expr: Box::new(Expr::Literal(LiteralAst::Int(v))),
                    }),
                },
                Expr::Literal(LiteralAst::Float(v)) => Ok(Expr::Literal(LiteralAst::Float(-v))),
                Expr::Literal(LiteralAst::Decimal(s)) => {
                    let neg = if let Some(rest) = s.strip_prefix('-') {
                        rest.to_owned()
                    } else {
                        format!("-{s}")
                    };
                    if let Ok(v) = neg.parse::<i64>() {
                        Ok(Expr::Literal(LiteralAst::Int(v)))
                    } else {
                        Ok(Expr::Literal(LiteralAst::Decimal(neg)))
                    }
                }
                other => Ok(Expr::Unary {
                    op: UnaryOpAst::Neg,
                    expr: Box::new(other),
                }),
            };
        }
        if self.consume_kind(&TokenKind::Plus) {
            return self.with_depth(Self::parse_unary);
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
            TokenKind::DecimalLit(s) => {
                self.advance();
                Ok(Expr::Literal(LiteralAst::Decimal(s)))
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
            TokenKind::Keyword(Keyword::Exists) => {
                self.advance();
                self.expect_kind(TokenKind::LParen)?;
                let query = self.parse_query()?;
                self.expect_kind(TokenKind::RParen)?;
                Ok(Expr::Exists {
                    query: Box::new(query),
                    negated: false,
                })
            }
            TokenKind::LParen => {
                self.advance();
                if self.is_kw(Keyword::Select) || self.is_kw(Keyword::With) {
                    let query = self.parse_query()?;
                    self.expect_kind(TokenKind::RParen)?;
                    Ok(Expr::ScalarSubquery(Box::new(query)))
                } else {
                    let inner = self.parse_expr()?;
                    self.expect_kind(TokenKind::RParen)?;
                    Ok(inner)
                }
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
