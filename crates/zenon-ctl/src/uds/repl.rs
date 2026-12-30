use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

use zenon_transport::{CtlOp, UdsClient};

use crate::config_cmd::validate_config_file;
use crate::uds::parse::parse_uds_command;
use crate::uds::{is_idempotent_read_op, print_ctl_reply, timeout_for_op};

fn repl_help_text() -> &'static str {
    "Commands:\n\
     \x20 ping | status | hardware | metrics | slowlog | topology | identity | namespaces | wal\n\
     \x20 seal | snapshot <name> | snapshot create|list|rollback|clone|drop ...\n\
     \x20 backup --profile <name> [--namespace <ns>] [--base <archive>]\n\
     \x20 backup verify --profile <name> --archive <name>\n\
     \x20 restore-ns --profile <name> --archive <name> --namespace <ns> [--owner <user>] [--base <archive>]\n\
     \x20 transfer-leader [node_id] | tls reload | tls revoke <hex_serial> | shutdown\n\
     \x20 config validate <path> | help | quit | exit"
}

pub(crate) fn split_shell_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                } else {
                    return Err("unterminated escape sequence".into());
                }
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    out.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                    in_token = true;
                } else {
                    return Err("unterminated trailing backslash".into());
                }
            }
            c => {
                cur.push(c);
                in_token = true;
            }
        }
    }

    if quote.is_some() {
        return Err("unterminated quoted string".into());
    }
    if in_token {
        out.push(cur);
    }
    Ok(out)
}

pub(crate) fn run_repl(socket_path: &Path, pretty: bool) -> i32 {
    let mut client = match UdsClient::connect(socket_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to connect to {}: {e}", socket_path.display());
            return 1;
        }
    };

    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    let mut line = String::new();
    let mut exit_code = 0;

    loop {
        if interactive {
            let _ = write!(stdout, "zenon> ");
            let _ = stdout.flush();
        }
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("error: stdin read failed: {e}");
                return 1;
            }
        };
        if n == 0 {
            break;
        }
        let owned_tokens = match split_shell_tokens(&line) {
            Ok(t) => t,
            Err(msg) => {
                eprintln!("error: {msg}");
                if !interactive {
                    return 2;
                }
                continue;
            }
        };
        if owned_tokens.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = owned_tokens.iter().map(String::as_str).collect();

        match tokens.as_slice() {
            ["quit"] | ["exit"] => break,
            ["help"] => {
                println!("{}", repl_help_text());
                continue;
            }
            ["config", "validate", path] => match validate_config_file(Path::new(path)) {
                Ok(summary) => println!("{summary}"),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    if !interactive {
                        exit_code = 1;
                        break;
                    }
                }
            },
            ["config", ..] => {
                eprintln!("error: usage: config validate <zenon.toml>");
                if !interactive {
                    return 2;
                }
            }
            _ => {
                let (op, payload) = match parse_uds_command(&tokens) {
                    Ok(cmd) => cmd,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        if !interactive {
                            return 2;
                        }
                        continue;
                    }
                };
                let timeout = timeout_for_op(op);
                let _ = client.set_timeout(timeout);
                match client.request(op, &payload) {
                    Ok((status, body)) => {
                        let ok = print_ctl_reply(status, &body, pretty);
                        if !ok && !interactive {
                            exit_code = 1;
                            break;
                        }
                        if ok && op == CtlOp::Shutdown {
                            break;
                        }
                    }
                    Err(first_err) => {
                        if !is_idempotent_read_op(op) {
                            eprintln!("error: {first_err}");
                            if let Ok(fresh) = UdsClient::connect(socket_path) {
                                client = fresh;
                            }
                            if op == CtlOp::Shutdown || !interactive {
                                exit_code = 1;
                                break;
                            }
                            continue;
                        }
                        match UdsClient::connect(socket_path).and_then(|mut fresh| {
                            let _ = fresh.set_timeout(timeout);
                            let res = fresh.request(op, &payload)?;
                            Ok((fresh, res))
                        }) {
                            Ok((fresh, (status, body))) => {
                                client = fresh;
                                let ok = print_ctl_reply(status, &body, pretty);
                                if !ok && !interactive {
                                    exit_code = 1;
                                    break;
                                }
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                                if !interactive {
                                    exit_code = 1;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    exit_code
}
