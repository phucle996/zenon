use zenon_core::{BoxMode, DEFAULT_BOX_LEASE_MS, DEFAULT_BOX_MAX_BYTES, Result, ZenonError};

use crate::ast::*;
use crate::lexer::{Keyword, TokenKind};

use super::Parser;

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
            self.expect_kw(Keyword::On)?;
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
            self.expect_kw(Keyword::On)?;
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
            self.expect_kw(Keyword::Into)?;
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
            if !self.consume_ident_ci("seq") {
                return Err(ZenonError::InvalidSql("BOX ACK requires SEQ <n>".into()));
            }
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
