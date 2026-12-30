use std::env;
use std::path::PathBuf;

use zenon_client::ClientConfig;

pub(crate) const CONNECT_USAGE: &str = "Usage:\n\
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
     \x20 --help                    Show this help";

pub(crate) struct ConnectArgs {
    pub(crate) cfg: ClientConfig,
    pub(crate) prompt_password: bool,
    pub(crate) command: Option<String>,
}

fn format_host_port(host_port: &str) -> String {
    if host_port.starts_with('[') {
        if host_port.contains("]:") {
            host_port.to_owned()
        } else {
            format!("{host_port}:5432")
        }
    } else if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:5432")
    }
}

pub(crate) fn parse_uri(uri: &str, cfg: &mut ClientConfig) -> Result<(), String> {
    let rest = uri
        .strip_prefix("zenon://")
        .ok_or_else(|| format!("invalid URI (expected zenon://...): {uri}"))?;
    let (authority, ns) = match rest.split_once('/') {
        Some((a, n)) => (a, Some(n)),
        None => (rest, None),
    };
    let (auth_part, host_port) = match authority.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, authority),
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
    if !host_port.is_empty() {
        cfg.addr = format_host_port(host_port);
    }
    if let Some(n) = ns
        && !n.is_empty()
    {
        cfg.ns_name = n.to_owned();
    }
    Ok(())
}

pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s[..end].to_owned()
}

pub(crate) fn parse_connect_args(args: &[String]) -> Result<Option<ConnectArgs>, String> {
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
        let short_user = truncate_utf8_bytes(&cfg.user, 12);
        let pid = std::process::id();
        let prod = format!("zctl-{short_user}-{pid}");
        cfg.producer_id = truncate_utf8_bytes(&prod, 32);
    } else if cfg.producer_id.len() > 32 {
        return Err("--producer must be at most 32 UTF-8 bytes".into());
    }

    Ok(Some(ConnectArgs {
        cfg,
        prompt_password,
        command,
    }))
}
