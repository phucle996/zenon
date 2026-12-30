use std::io::{self, IsTerminal};

use zenon_client::{ClientConfig, WireValue, ZenonConn, ZenonError, ZenonPool};
use zenon_core::CoreClock;

use crate::connect::format::{print_footer, print_result};
use crate::connect::stream;
use crate::term::read_hidden_password;

const SHELL_HELP: &str = "SQL & Stream Commands (Tab to autocomplete, Up/Down for history):\n\
     \x20 <SQL>;                                              Run query (multiline until ';')\n\
     \x20 SHOW TABLES; / DESCRIBE <table>; / SHOW NAMESPACES; Inspect catalog\n\
     \x20 BEGIN / COMMIT / ROLLBACK                           Manage interactive transaction\n\
     \x20 /c <namespace> [user]                               Reconnect to another namespace (fresh TCP + auth)\n\
     \x20 /dt                                                 List tables in current namespace\n\
     \x20 /d <table>                                          Describe table schema\n\
     \x20 /dn                                                 List accessible namespaces\n\
     \x20 /db                                                 List boxes and live stats (SHOW BOXES)\n\
     \x20 /dr                                                 List table<->box rules (SHOW BOX RULES)\n\
     \x20 /dl                                                 List active row & advisory locks (zenon_locks)\n\
     \x20 /map                                                Fetch namespace shard/node/table/box routing map\n\
     \x20 /watch <table> [--group <g>] [--coalesced] [--resume <lsn>]\n\
     \x20                                                     Stream live commits (Ctrl+C returns to prompt)\n\
     \x20 /watch-box <box> [--lease <ms>] [--max-inflight <n>] [--auto-ack]\n\
     \x20                                                     Stream 1-of-N box records (Ctrl+C returns)\n\
     \x20 /listen <channel> [--group <g>]                     Stream live NOTIFY pushes (Ctrl+C returns)\n\
     \x20 /notify <channel> <payload>                         Send NOTIFY (transactional if in BEGIN)\n\
     \x20 /timing                                             Toggle query timing display\n\
     \x20 /help                                               Show this help\n\
     \x20 /q                                                  Disconnect and exit";

pub(crate) enum SlashOutcome {
    Continue,
    Reconnected,
    Quit,
}

pub(crate) struct Session {
    pub(crate) cfg: ClientConfig,
    pub(crate) pool: ZenonPool,
    pub(crate) conn: ZenonConn,
    pub(crate) user: String,
    pub(crate) ns_name: String,
    pub(crate) active_tx: Option<u64>,
    pub(crate) timing: bool,
}

pub(crate) fn is_valid_ident(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

impl Session {
    pub(crate) fn connect(mut cfg: ClientConfig, force_prompt: bool) -> Result<Self, String> {
        let is_tty = io::stdin().is_terminal();
        if force_prompt && cfg.password.is_none() && is_tty {
            let prompt = format!("Password for {}@{}/{}: ", cfg.user, cfg.addr, cfg.ns_name);
            let pw = read_hidden_password(&prompt).map_err(|e| e.to_string())?;
            cfg.password = Some(pw);
        }
        let pool = match ZenonPool::connect(cfg.clone()) {
            Ok(p) => p,
            Err(ZenonError::AuthFailed(_)) if cfg.password.is_none() && is_tty => {
                let prompt = format!("Password for {}@{}/{}: ", cfg.user, cfg.addr, cfg.ns_name);
                let pw = read_hidden_password(&prompt).map_err(|e| e.to_string())?;
                cfg.password = Some(pw);
                ZenonPool::connect(cfg.clone()).map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        let conn = pool.acquire().map_err(|e| e.to_string())?;
        let user = cfg.user.clone();
        let ns_name = cfg.ns_name.clone();
        Ok(Self {
            cfg,
            pool,
            conn,
            user,
            ns_name,
            active_tx: None,
            timing: true,
        })
    }

    fn reconnect(&mut self, args: &[&str]) -> Result<(), String> {
        let Some(&target_ns) = args.first() else {
            return Err("usage: /c <namespace> [user]".into());
        };
        let mut next_cfg = self.cfg.clone();
        next_cfg.ns_name = target_ns.to_owned();
        let mut force_prompt = false;
        if let Some(&new_user) = args.get(1) {
            if new_user != self.user {
                next_cfg.user = new_user.to_owned();
                next_cfg.password = args.get(2).map(|p| (*p).to_owned());
                force_prompt = next_cfg.password.is_none();
            } else if let Some(&pw) = args.get(2) {
                next_cfg.password = Some(pw.to_owned());
            }
        }
        let next = Self::connect(next_cfg, force_prompt)?;
        if let Some(tx_id) = self.active_tx.take() {
            let _ = self.conn.rollback_tx(tx_id);
        }
        let mut old_conn = std::mem::replace(&mut self.conn, next.conn);
        let old_pool = std::mem::replace(&mut self.pool, next.pool);
        old_conn.close();
        old_pool.close();
        self.cfg = next.cfg;
        self.user = next.user;
        self.ns_name = next.ns_name;
        println!(
            "Connected to {} (ns={}, user={}, producer={})",
            self.cfg.addr,
            self.ns_name,
            self.user,
            self.pool.producer_id()
        );
        Ok(())
    }

    pub(crate) fn fetch_table_names(&mut self) -> Vec<String> {
        let Ok(res) = self.conn.query("SHOW TABLES") else {
            return Vec::new();
        };
        res.rows
            .iter()
            .filter_map(|row| match row.get(1) {
                Some(WireValue::Text(name)) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn fetch_box_names(&mut self) -> Vec<String> {
        let Ok(res) = self.conn.query("SHOW BOXES") else {
            return Vec::new();
        };
        res.rows
            .iter()
            .filter_map(|row| match row.get(1) {
                Some(WireValue::Text(name)) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn exec_slash(&mut self, line: &str) -> Result<SlashOutcome, String> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(&cmd) = parts.first() else {
            return Ok(SlashOutcome::Continue);
        };
        let lower = cmd.to_ascii_lowercase();
        match lower.as_str() {
            "/q" | "/quit" | "exit" | "quit" => return Ok(SlashOutcome::Quit),
            "/help" | "/?" => println!("{SHELL_HELP}"),
            "/c" | "/connect" => {
                self.reconnect(&parts[1..])?;
                return Ok(SlashOutcome::Reconnected);
            }
            "/timing" => {
                self.timing = !self.timing;
                println!("Timing is {}.", if self.timing { "on" } else { "off" });
            }
            "/dt" => self.exec_sql("SHOW TABLES")?,
            "/dn" => self.exec_sql("SHOW NAMESPACES")?,
            "/db" => self.exec_sql("SHOW BOXES")?,
            "/dr" => self.exec_sql("SHOW BOX RULES")?,
            "/dl" => self.exec_sql("SELECT * FROM zenon_locks")?,
            "/map" => self.run_map()?,
            "/d" => {
                if parts.len() != 2 || !is_valid_ident(parts[1]) {
                    return Err("usage: /d <table>".into());
                }
                self.exec_sql(&format!("DESCRIBE {}", parts[1]))?;
            }
            "/watch" => stream::run_watch(&self.pool, &parts[1..])?,
            "/watch-box" => stream::run_watch_box(&self.pool, &parts[1..])?,
            "/listen" => stream::run_listen(&self.pool, &parts[1..])?,
            "/notify" => stream::run_notify(&mut self.conn, self.active_tx, line)?,
            _ => return Err(format!("unknown command: {cmd} (try /help)")),
        }
        Ok(SlashOutcome::Continue)
    }

    fn run_map(&mut self) -> Result<(), String> {
        let meta = self
            .conn
            .fetch_metadata(0)
            .map_err(|e| format!("fetch metadata failed: {e}"))?;
        println!(
            "Namespace {} | epoch={} | shards={} | replicas={}",
            meta.ns_id, meta.topology_epoch, meta.shards_count, meta.replicas
        );
        println!("Nodes:");
        for n in &meta.nodes {
            println!(
                "  node={} addr={} alive={}",
                n.node_id, n.client_addr, n.alive
            );
        }
        println!("Shards:");
        for s in &meta.shards {
            println!(
                "  shard={} leader=node:{} writer_lane={} replicas={:?}",
                s.shard_idx, s.leader_node, s.writer_lane, s.replicas
            );
        }
        if !meta.tables.is_empty() {
            println!("Tables:");
            for t in &meta.tables {
                println!(
                    "  table={} (id={}) part_cols={:?} single_i64={} seq_shard={}",
                    t.name, t.table_id, t.part_cols, t.part_key_is_single_i64, t.seq_owner_shard
                );
            }
        }
        if !meta.boxes.is_empty() {
            println!("Boxes:");
            for b in &meta.boxes {
                println!(
                    "  box={} (id={}) home_shard={}",
                    b.name, b.box_id, b.home_shard
                );
            }
        }
        Ok(())
    }

    fn map_conn_err(&mut self, err: ZenonError) -> String {
        if matches!(
            err,
            ZenonError::Io(_) | ZenonError::WireProtocol(_) | ZenonError::TxAborted(_)
        ) {
            self.active_tx = None;
        }
        err.to_string()
    }

    pub(crate) fn exec_sql(&mut self, sql: &str) -> Result<(), String> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let upper = trimmed.to_ascii_uppercase();
        let t0_ns = CoreClock::now_ns();
        if upper == "BEGIN" || upper == "BEGIN TRANSACTION" {
            if self.active_tx.is_some() {
                return Err("already inside an active transaction".into());
            }
            let tx_id = self.conn.begin_tx().map_err(|e| self.map_conn_err(e))?;
            self.active_tx = Some(tx_id);
            print_footer("BEGIN", t0_ns, self.timing);
            return Ok(());
        }
        if upper == "COMMIT" || upper == "COMMIT TRANSACTION" {
            let Some(tx_id) = self.active_tx.take() else {
                return Err("no active transaction".into());
            };
            self.conn
                .commit_tx(tx_id)
                .map_err(|e| self.map_conn_err(e))?;
            print_footer("COMMIT", t0_ns, self.timing);
            return Ok(());
        }
        if upper == "ROLLBACK" || upper == "ROLLBACK TRANSACTION" {
            let Some(tx_id) = self.active_tx.take() else {
                return Err("no active transaction".into());
            };
            self.conn
                .rollback_tx(tx_id)
                .map_err(|e| self.map_conn_err(e))?;
            print_footer("ROLLBACK", t0_ns, self.timing);
            return Ok(());
        }

        let res = if let Some(tx_id) = self.active_tx {
            self.conn.query_tx(tx_id, trimmed)
        } else {
            self.conn.query(trimmed)
        }
        .map_err(|e| self.map_conn_err(e))?;

        print_result(&res, t0_ns, self.timing);
        Ok(())
    }

    pub(crate) fn close(mut self) {
        if let Some(tx_id) = self.active_tx.take() {
            let _ = self.conn.rollback_tx(tx_id);
        }
        self.conn.close();
        self.pool.close();
    }
}
