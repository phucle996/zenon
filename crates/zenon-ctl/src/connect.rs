use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use zenon_client::{
    ClientConfig, CommitOpKind, NotifyFrame, QueryResult, WatchFrame, WatchOpenOptions,
    WatchOpenOutcome, WireValue, ZenonConn, ZenonError, ZenonPool,
};
use zenon_core::{CoreClock, format_ulid_string, format_uuid_string};

use crate::line_edit::{LineEditor, ReadOutcome};

static SIGINT_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_sig: libc::c_int) {
    SIGINT_FLAG.store(true, Ordering::SeqCst);
}

struct SigintGuard {
    prev: libc::sighandler_t,
}

impl SigintGuard {
    fn install() -> Self {
        SIGINT_FLAG.store(false, Ordering::SeqCst);
        // SAFETY: `on_sigint` is async-signal-safe (single atomic store); `libc::signal` returns previous handler.
        let prev = unsafe { libc::signal(libc::SIGINT, on_sigint as *const () as usize) };
        Self { prev }
    }
}

impl Drop for SigintGuard {
    fn drop(&mut self) {
        SIGINT_FLAG.store(false, Ordering::SeqCst);
        // SAFETY: Restores the signal handler previously returned by `libc::signal`.
        unsafe {
            libc::signal(libc::SIGINT, self.prev);
        }
    }
}

fn connect_usage() -> &'static str {
    "Usage:\n\
     \x20 zenonctl connect [zenon://[user[:pass]@]host[:port][/namespace]] [options]\n\n\
     Options:\n\
     \x20 -h, --host <addr>         Server address (env: ZENON_ADDR, default: 127.0.0.1:5432)\n\
     \x20 -u, --user <user>         Username (env: ZENON_USER, default: root)\n\
     \x20 -n, --ns <namespace>      Namespace (env: ZENON_NS, default: default)\n\
     \x20 -p, --password <pass>     Password (env: ZENON_PASSWORD)\n\
     \x20 -W, --prompt-password     Prompt for password interactively (hidden)\n\
     \x20 --producer <id>           Logical producer ID (env: ZENON_PRODUCER)\n\
     \x20 --tls-ca <path>           CA PEM path for TLS 1.3\n\
     \x20 --tls-cert <path>         Client cert PEM for mTLS\n\
     \x20 --tls-key <path>          Client key PEM for mTLS\n\
     \x20 --server-name <name>      TLS SNI server name\n\
     \x20 -c, --command <cmd>       Execute one SQL or /watch|/listen|/notify|/dt command and exit\n\
     \x20 --help                    Show this help"
}

fn shell_help() -> &'static str {
    "SQL & Stream Commands (Tab to autocomplete, Up/Down for history):\n\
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
     \x20 /q                                                  Disconnect and exit"
}

struct ConnectArgs {
    cfg: ClientConfig,
    prompt_password: bool,
    command: Option<String>,
}

fn parse_uri(uri: &str, cfg: &mut ClientConfig) -> Result<(), String> {
    let rest = uri
        .strip_prefix("zenon://")
        .ok_or_else(|| format!("invalid URI (expected zenon://...): {uri}"))?;
    let (auth_part, host_ns) = match rest.split_once('@') {
        Some((a, b)) => (Some(a), b),
        None => (None, rest),
    };
    if let Some(auth) = auth_part {
        match auth.split_once(':') {
            Some((u, p)) => {
                if !u.is_empty() {
                    cfg.user = u.to_owned();
                }
                if !p.is_empty() {
                    cfg.password = Some(p.to_owned());
                }
            }
            None => {
                if !auth.is_empty() {
                    cfg.user = auth.to_owned();
                }
            }
        }
    }
    let (host_port, ns) = match host_ns.split_once('/') {
        Some((h, n)) => (h, Some(n)),
        None => (host_ns, None),
    };
    if !host_port.is_empty() {
        cfg.addr = if host_port.contains(':') {
            host_port.to_owned()
        } else {
            format!("{host_port}:5432")
        };
    }
    if let Some(n) = ns
        && !n.is_empty()
    {
        cfg.ns_name = n.to_owned();
    }
    Ok(())
}

fn parse_connect_args(args: &[String]) -> Result<Option<ConnectArgs>, String> {
    let mut cfg = ClientConfig {
        addr: env::var("ZENON_ADDR").unwrap_or_else(|_| "127.0.0.1:5432".into()),
        ns_name: env::var("ZENON_NS").unwrap_or_else(|_| "default".into()),
        user: env::var("ZENON_USER").unwrap_or_else(|_| "root".into()),
        password: env::var("ZENON_PASSWORD").ok().filter(|s| !s.is_empty()),
        producer_id: env::var("ZENON_PRODUCER").unwrap_or_default(),
        max_conns: 4,
        ..ClientConfig::default()
    };
    let mut prompt_password = false;
    let mut command = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match a {
            "--help" => return Ok(None),
            "-h" | "--host" | "--addr" => cfg.addr = next_val(&mut i, a)?,
            "-u" | "--user" => cfg.user = next_val(&mut i, a)?,
            "-n" | "--ns" | "--namespace" => cfg.ns_name = next_val(&mut i, a)?,
            "-p" | "--password" => cfg.password = Some(next_val(&mut i, a)?),
            "-W" | "--prompt-password" => prompt_password = true,
            "--producer" => cfg.producer_id = next_val(&mut i, a)?,
            "--tls-ca" => cfg.tls_ca_pem = Some(PathBuf::from(next_val(&mut i, a)?)),
            "--tls-cert" => cfg.tls_cert_pem = Some(PathBuf::from(next_val(&mut i, a)?)),
            "--tls-key" => cfg.tls_key_pem = Some(PathBuf::from(next_val(&mut i, a)?)),
            "--server-name" => cfg.server_name = Some(next_val(&mut i, a)?),
            "-c" | "--command" => command = Some(next_val(&mut i, a)?),
            _ if a.starts_with("zenon://") => parse_uri(a, &mut cfg)?,
            _ => return Err(format!("unknown connect option: {a}")),
        }
        i += 1;
    }

    if cfg.producer_id.trim().is_empty() {
        let short_user: String = cfg.user.chars().take(12).collect();
        let pid = std::process::id();
        let prod = format!("zctl-{short_user}-{pid}");
        cfg.producer_id = prod.chars().take(32).collect();
    }

    Ok(Some(ConnectArgs {
        cfg,
        prompt_password,
        command,
    }))
}

fn read_hidden_password(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let fd = libc::STDIN_FILENO;
    // SAFETY: `termios` is POD and initialized by `tcgetattr` before any reads.
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is STDIN_FILENO; `orig` is valid mutable `termios` memory.
    let is_tty = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
    if is_tty {
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        // SAFETY: Restored unconditionally below before returning.
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &noecho);
        }
    }
    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);
    if is_tty {
        // SAFETY: Restores original terminal flags saved by `tcgetattr`.
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &orig);
        }
        eprintln!();
    }
    res?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_owned())
}

enum SlashOutcome {
    Continue,
    Reconnected,
    Quit,
}

struct Session {
    cfg: ClientConfig,
    pool: ZenonPool,
    conn: ZenonConn,
    user: String,
    ns_name: String,
    active_tx: Option<u64>,
    timing: bool,
}

impl Session {
    fn connect(mut cfg: ClientConfig, force_prompt: bool) -> Result<Self, String> {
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

    fn fetch_table_names(&mut self) -> Vec<String> {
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

    fn fetch_box_names(&mut self) -> Vec<String> {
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

    fn exec_slash(&mut self, line: &str) -> Result<SlashOutcome, String> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(&cmd) = parts.first() else {
            return Ok(SlashOutcome::Continue);
        };
        match cmd {
            "/q" | "/quit" | "exit" | "quit" => return Ok(SlashOutcome::Quit),
            "/help" | "/?" => println!("{}", shell_help()),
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
                let Some(&table) = parts.get(1) else {
                    return Err("usage: /d <table>".into());
                };
                self.exec_sql(&format!("DESCRIBE {table}"))?;
            }
            "/watch" => self.run_watch(&parts[1..])?,
            "/watch-box" => self.run_watch_box(&parts[1..])?,
            "/listen" => self.run_listen(&parts[1..])?,
            "/notify" => self.run_notify(line)?,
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

    fn run_watch_box(&mut self, args: &[&str]) -> Result<(), String> {
        let Some(&box_name) = args.first() else {
            return Err(
                "usage: /watch-box <box> [--lease <ms>] [--max-inflight <n>] [--auto-ack]".into(),
            );
        };
        let mut lease_ms = 30_000u64;
        let mut max_inflight = 16u32;
        let mut auto_ack = false;
        let mut i = 1usize;
        while i < args.len() {
            match args[i] {
                "--lease" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--lease requires milliseconds".to_owned())?;
                    lease_ms = raw.parse().map_err(|_| format!("invalid lease: {raw}"))?;
                }
                "--max-inflight" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--max-inflight requires a count".to_owned())?;
                    max_inflight = raw
                        .parse()
                        .map_err(|_| format!("invalid max-inflight: {raw}"))?;
                }
                "--auto-ack" => auto_ack = true,
                other => return Err(format!("unknown /watch-box flag: {other}")),
            }
            i += 1;
        }
        let handle = self
            .conn
            .box_watch_open(box_name, max_inflight, lease_ms)
            .map_err(|e| e.to_string())?;
        println!(
            "Watching box '{box_name}' (#{}, max_inflight={max_inflight}, lease_ms={lease_ms}, auto_ack={auto_ack}, Ctrl+C to stop)...",
            handle.box_id
        );
        let _sig = SigintGuard::install();
        while !SIGINT_FLAG.load(Ordering::SeqCst) {
            match self.conn.next_box_event(Some(Duration::from_millis(150))) {
                Ok(None) => continue,
                Ok(Some((_sid, ev))) => {
                    let op = match ev.op_flags {
                        0 => "MANUAL",
                        1 => "INSERT",
                        2 => "UPDATE",
                        3 => "DELETE",
                        _ => "UNKNOWN",
                    };
                    let key_disp = format_bytes_preview(&ev.key);
                    let pay_disp = format_bytes_preview(&ev.payload);
                    println!(
                        "[box] box={box_name}(#{}) seq={} op={op} src_table={} key={} payload={}",
                        ev.box_id, ev.seq, ev.source_table, key_disp, pay_disp
                    );
                    if auto_ack {
                        let _ = self.conn.box_ack(ev.box_id, &[ev.seq]);
                    }
                }
                Err(e) => {
                    let _ = self.conn.box_watch_close(handle);
                    return Err(e.to_string());
                }
            }
        }
        if SIGINT_FLAG.load(Ordering::SeqCst) {
            println!("^C (box watch closed)");
        }
        let _ = self.conn.box_watch_close(handle);
        Ok(())
    }

    fn run_watch(&self, args: &[&str]) -> Result<(), String> {
        let Some(&table) = args.first() else {
            return Err(
                "usage: /watch <table> [--group <g>] [--coalesced] [--resume <lsn>]".into(),
            );
        };
        let mut opts = WatchOpenOptions::table(table);
        let mut i = 1usize;
        while i < args.len() {
            match args[i] {
                "--group" | "-g" => {
                    i += 1;
                    let g = args
                        .get(i)
                        .ok_or_else(|| "--group requires a value".to_owned())?;
                    opts.group = Some((*g).to_owned());
                }
                "--coalesced" => opts.coalesced = true,
                "--resume" => {
                    i += 1;
                    let raw = args
                        .get(i)
                        .ok_or_else(|| "--resume requires an LSN".to_owned())?;
                    let lsn: u64 = raw.parse().map_err(|_| format!("invalid LSN: {raw}"))?;
                    opts.resume_from_lsn = Some(lsn);
                }
                other => return Err(format!("unknown /watch flag: {other}")),
            }
            i += 1;
        }
        let mut ws = self.pool.open_watch(opts).map_err(|e| e.to_string())?;
        let status = match ws.outcome() {
            WatchOpenOutcome::Fresh => "fresh".to_owned(),
            WatchOpenOutcome::Resumed { replayed } => format!("resumed replayed={replayed}"),
            WatchOpenOutcome::ResumedWithGap => "resumed-with-gap".to_owned(),
        };
        println!("Watching table '{table}' ({status}, Ctrl+C to stop)...");
        let _sig = SigintGuard::install();
        while !SIGINT_FLAG.load(Ordering::SeqCst) {
            match ws.next_event(Some(Duration::from_millis(150))) {
                Ok(None) => continue,
                Ok(Some(WatchFrame::Event(ev))) => {
                    let op = match ev.op {
                        CommitOpKind::Insert => "INSERT",
                        CommitOpKind::Update => "UPDATE",
                        CommitOpKind::Delete => "DELETE",
                    };
                    println!(
                        "[watch] table={table}(#{}) op={op} lsn={} bucket={} count={} producer={}",
                        ev.table_id.0,
                        ev.lsn.0,
                        ev.bucket_id.0,
                        ev.coalesced_count,
                        ev.producer.as_str()
                    );
                    let _ = ws.ack(ev.lsn.0);
                }
                Ok(Some(WatchFrame::Gap(g))) => {
                    println!(
                        "[watch] GAP table={table}(#{}) missed={}..={}",
                        g.table_id.0, g.missed_from_lsn, g.resume_lsn
                    );
                }
                Ok(Some(WatchFrame::Revoked)) => {
                    println!("[watch] REVOKED by server identity policy");
                    break;
                }
                Ok(Some(WatchFrame::Closed)) => {
                    println!("[watch] stream closed");
                    break;
                }
                Err(e) => {
                    ws.close();
                    return Err(e.to_string());
                }
            }
        }
        if SIGINT_FLAG.load(Ordering::SeqCst) {
            println!("^C (watch closed)");
        }
        ws.close();
        Ok(())
    }

    fn run_listen(&self, args: &[&str]) -> Result<(), String> {
        let Some(&channel) = args.first() else {
            return Err("usage: /listen <channel> [--group <g>]".into());
        };
        let mut group: Option<&str> = None;
        let mut i = 1usize;
        while i < args.len() {
            match args[i] {
                "--group" | "-g" => {
                    i += 1;
                    group = Some(
                        *args
                            .get(i)
                            .ok_or_else(|| "--group requires a value".to_owned())?,
                    );
                }
                other => return Err(format!("unknown /listen flag: {other}")),
            }
            i += 1;
        }
        let mut ls = self
            .pool
            .open_listen(channel, group)
            .map_err(|e| e.to_string())?;
        println!(
            "Listening on channel '{channel}' (hash=0x{:016x}, Ctrl+C to stop)...",
            ls.channel_hash()
        );
        let _sig = SigintGuard::install();
        while !SIGINT_FLAG.load(Ordering::SeqCst) {
            match ls.next_notify(Some(Duration::from_millis(150))) {
                Ok(None) => continue,
                Ok(Some(NotifyFrame::Push(p))) => {
                    let payload = String::from_utf8_lossy(&p.payload);
                    println!(
                        "[notify] channel={channel} lsn={} producer={} payload={payload}",
                        p.lsn.0,
                        p.producer.as_str()
                    );
                }
                Ok(Some(NotifyFrame::Revoked)) => {
                    println!("[notify] REVOKED by server identity policy");
                    break;
                }
                Ok(Some(NotifyFrame::Closed)) => {
                    println!("[notify] stream closed");
                    break;
                }
                Err(e) => {
                    ls.close();
                    return Err(e.to_string());
                }
            }
        }
        if SIGINT_FLAG.load(Ordering::SeqCst) {
            println!("^C (listen closed)");
        }
        ls.close();
        Ok(())
    }

    fn run_notify(&mut self, raw_line: &str) -> Result<(), String> {
        let rest = raw_line
            .trim_start()
            .strip_prefix("/notify")
            .unwrap_or("")
            .trim_start();
        let (channel, payload) = match rest.split_once(char::is_whitespace) {
            Some((ch, p)) => (ch, p.trim_start()),
            None if !rest.is_empty() => (rest, ""),
            _ => return Err("usage: /notify <channel> <payload>".into()),
        };
        if let Some(tx_id) = self.active_tx {
            self.conn
                .notify_tx(tx_id, channel, payload.as_bytes())
                .map_err(|e| e.to_string())?;
            println!("NOTIFY STAGED (tx={tx_id})");
        } else {
            let n = self
                .conn
                .notify(channel, payload.as_bytes())
                .map_err(|e| e.to_string())?;
            println!("NOTIFY (delivered={n})");
        }
        Ok(())
    }

    fn exec_sql(&mut self, sql: &str) -> Result<(), String> {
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
            let tx_id = self.conn.begin_tx().map_err(|e| e.to_string())?;
            self.active_tx = Some(tx_id);
            print_footer("BEGIN", t0_ns, self.timing);
            return Ok(());
        }
        if upper == "COMMIT" || upper == "COMMIT TRANSACTION" {
            let Some(tx_id) = self.active_tx.take() else {
                return Err("no active transaction".into());
            };
            self.conn.commit_tx(tx_id).map_err(|e| e.to_string())?;
            print_footer("COMMIT", t0_ns, self.timing);
            return Ok(());
        }
        if upper == "ROLLBACK" || upper == "ROLLBACK TRANSACTION" {
            let Some(tx_id) = self.active_tx.take() else {
                return Err("no active transaction".into());
            };
            self.conn.rollback_tx(tx_id).map_err(|e| e.to_string())?;
            print_footer("ROLLBACK", t0_ns, self.timing);
            return Ok(());
        }

        let res = if let Some(tx_id) = self.active_tx {
            self.conn.query_tx(tx_id, trimmed)
        } else {
            self.conn.query(trimmed)
        }
        .map_err(|e| e.to_string())?;

        print_result(&res, t0_ns, self.timing);
        Ok(())
    }

    fn close(mut self) {
        if let Some(tx_id) = self.active_tx.take() {
            let _ = self.conn.rollback_tx(tx_id);
        }
        self.conn.close();
        self.pool.close();
    }
}

fn format_bytes_preview(b: &[u8]) -> String {
    if b.is_empty() {
        return "\"\"".into();
    }
    if let Ok(s) = std::str::from_utf8(b)
        && s.bytes().all(|c| (0x20..=0x7e).contains(&c))
    {
        return format!("{s:?}");
    }
    let mut out = String::with_capacity(2 + b.len() * 2);
    out.push_str("\\x");
    for byte in b {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn format_cell(v: &WireValue) -> String {
    match v {
        WireValue::Null => "NULL".into(),
        WireValue::Bool(b) => b.to_string(),
        WireValue::Int64(n) | WireValue::Timestamp(n) => n.to_string(),
        WireValue::Float64(f) => f.to_string(),
        WireValue::Text(s) => s.clone(),
        WireValue::Bytes(b) => {
            let mut out = String::with_capacity(2 + b.len() * 2);
            out.push_str("\\x");
            for byte in b {
                out.push_str(&format!("{byte:02x}"));
            }
            out
        }
        WireValue::Uuid(u) => format_uuid_string(u),
        WireValue::Ulid(u) => format_ulid_string(u),
        WireValue::Decimal64 { val, scale } => zenon_core::format_decimal64(*val, *scale),
        WireValue::Decimal128 { raw, scale } => {
            zenon_core::format_decimal128(zenon_core::dec128_to_i128(*raw), *scale)
        }
    }
}

fn print_footer(label: &str, t0_ns: u64, timing: bool) {
    if timing {
        let elapsed_ms = CoreClock::now_ns().saturating_sub(t0_ns) as f64 / 1e6;
        println!("{label} ({elapsed_ms:.2} ms)");
    } else {
        println!("{label}");
    }
}

fn print_result(res: &QueryResult, t0_ns: u64, timing: bool) {
    if res.columns.is_empty() {
        let tag = if res.tag.is_empty() {
            "OK"
        } else {
            res.tag.as_str()
        };
        let label = format!("{tag} (rows_affected={})", res.rows_affected);
        print_footer(&label, t0_ns, timing);
        return;
    }
    let mut widths: Vec<usize> = res.columns.iter().map(|c| c.name.len()).collect();
    let mut formatted: Vec<Vec<String>> = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        let mut frow = Vec::with_capacity(row.len());
        for (i, cell) in row.iter().enumerate() {
            let s = format_cell(cell);
            if i < widths.len() && s.len() > widths[i] {
                widths[i] = s.len();
            }
            frow.push(s);
        }
        formatted.push(frow);
    }

    let mut hdr = String::new();
    let mut sep = String::new();
    for (i, col) in res.columns.iter().enumerate() {
        if i > 0 {
            hdr.push_str(" | ");
            sep.push_str("-+-");
        }
        let w = widths[i];
        hdr.push_str(&format!("{:<w$}", col.name));
        for _ in 0..w {
            sep.push('-');
        }
    }
    println!("{hdr}");
    println!("{sep}");
    for frow in &formatted {
        let mut line = String::new();
        for (i, val) in frow.iter().enumerate() {
            if i > 0 {
                line.push_str(" | ");
            }
            let w = widths[i];
            line.push_str(&format!("{val:<w$}"));
        }
        println!("{line}");
    }
    let suffix = if formatted.len() == 1 { "row" } else { "rows" };
    let label = format!("({} {suffix})", formatted.len());
    print_footer(&label, t0_ns, timing);
}

pub(crate) fn run_connect(args: &[String]) -> i32 {
    let parsed = match parse_connect_args(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            println!("{}", connect_usage());
            return 0;
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let addr = parsed.cfg.addr.clone();
    let mut sess = match Session::connect(parsed.cfg, parsed.prompt_password) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: connect failed: {msg}");
            return 1;
        }
    };

    if let Some(cmd) = parsed.command {
        let trimmed = cmd.trim();
        let res = if is_slash_cmd(trimmed) {
            sess.exec_slash(trimmed).map(|_| ())
        } else {
            sess.exec_sql(trimmed)
        };
        sess.close();
        if let Err(msg) = res {
            eprintln!("error: {msg}");
            return 1;
        }
        return 0;
    }

    let interactive = io::stdin().is_terminal();
    let mut editor = LineEditor::new();
    if interactive {
        editor.set_tables(sess.fetch_table_names());
        editor.set_boxes(sess.fetch_box_names());
        println!(
            "Connected to {addr} (ns={}, user={}, producer={})",
            sess.ns_name,
            sess.user,
            sess.pool.producer_id()
        );
        println!(
            "Type SQL ending with ';', or /dt, /db, /dr, /dl, /watch <table>, /watch-box <box>, /c <ns>, /help, /q"
        );
    }

    let mut sql_buf = String::new();
    let mut exit_code = 0;

    if interactive {
        loop {
            let tx_mark = if sess.active_tx.is_some() { "*" } else { "" };
            let prompt = if sql_buf.is_empty() {
                format!("zenon[{}@{}]{tx_mark}> ", sess.user, sess.ns_name)
            } else {
                format!("zenon[{}@{}]{tx_mark}-> ", sess.user, sess.ns_name)
            };
            let line = match editor.read_line(&prompt) {
                Ok(ReadOutcome::Line(l)) => l,
                Ok(ReadOutcome::Interrupted) => {
                    sql_buf.clear();
                    continue;
                }
                Ok(ReadOutcome::Eof) => break,
                Err(e) => {
                    eprintln!("error: {e}");
                    exit_code = 1;
                    break;
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            editor.push_history(trimmed);
            if sql_buf.is_empty() && is_slash_cmd(trimmed) {
                match sess.exec_slash(trimmed) {
                    Ok(SlashOutcome::Quit) => break,
                    Ok(SlashOutcome::Reconnected) => {
                        editor.set_tables(sess.fetch_table_names());
                        editor.set_boxes(sess.fetch_box_names());
                    }
                    Ok(SlashOutcome::Continue) => {}
                    Err(msg) => eprintln!("error: {msg}"),
                }
                continue;
            }
            if !sql_buf.is_empty() {
                sql_buf.push(' ');
            }
            sql_buf.push_str(trimmed);
            if !is_sql_ready(trimmed) {
                continue;
            }
            let stmt = std::mem::take(&mut sql_buf);
            if let Err(msg) = sess.exec_sql(&stmt) {
                eprintln!("error: {msg}");
            } else if may_change_catalog(&stmt) {
                editor.set_tables(sess.fetch_table_names());
                editor.set_boxes(sess.fetch_box_names());
            }
        }
    } else {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    eprintln!("error: {e}");
                    exit_code = 1;
                    break;
                }
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if sql_buf.is_empty() && is_slash_cmd(trimmed) {
                match sess.exec_slash(trimmed) {
                    Ok(SlashOutcome::Quit) => break,
                    Ok(SlashOutcome::Continue | SlashOutcome::Reconnected) => {}
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        exit_code = 1;
                        break;
                    }
                }
                continue;
            }
            if !sql_buf.is_empty() {
                sql_buf.push(' ');
            }
            sql_buf.push_str(trimmed);
            if !is_sql_ready(trimmed) {
                continue;
            }
            let stmt = std::mem::take(&mut sql_buf);
            if let Err(msg) = sess.exec_sql(&stmt) {
                eprintln!("error: {msg}");
                exit_code = 1;
                break;
            }
        }
    }

    if !sql_buf.trim().is_empty()
        && let Err(msg) = sess.exec_sql(&sql_buf)
    {
        eprintln!("error: {msg}");
        if !interactive {
            exit_code = 1;
        }
    }
    sess.close();
    exit_code
}

fn is_slash_cmd(trimmed: &str) -> bool {
    (trimmed.starts_with('/') && !trimmed.starts_with("/*"))
        || trimmed.eq_ignore_ascii_case("exit")
        || trimmed.eq_ignore_ascii_case("quit")
}

fn is_sql_ready(trimmed: &str) -> bool {
    trimmed.ends_with(';')
        || trimmed.eq_ignore_ascii_case("BEGIN")
        || trimmed.eq_ignore_ascii_case("COMMIT")
        || trimmed.eq_ignore_ascii_case("ROLLBACK")
}

fn may_change_catalog(stmt: &str) -> bool {
    let up = stmt.trim_start().to_ascii_uppercase();
    up.starts_with("CREATE ") || up.starts_with("DROP ")
}
