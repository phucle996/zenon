use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

use zenon_transport::{CtlOp, UdsClient};

use crate::offline_restore::validate_config_file;
use crate::uds_cmd::{parse_uds_command, print_ctl_reply};

fn repl_help_text() -> &'static str {
    "Commands:\n\
     \x20 ping | status | hardware | metrics | topology | identity | namespaces | wal\n\
     \x20 seal | snapshot <name> | snapshot create|list|rollback|clone|drop ...\n\
     \x20 backup --profile <name> [--namespace <ns>] [--base <archive>]\n\
     \x20 backup verify --profile <name> --archive <name>\n\
     \x20 restore-ns --profile <name> --archive <name> --namespace <ns> [--base <archive>]\n\
     \x20 transfer-leader <node_id> | tls reload | tls revoke <hex_serial> | shutdown\n\
     \x20 config validate <path> | help | quit | exit"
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
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        match tokens.as_slice() {
            ["quit"] | ["exit"] => break,
            ["help"] => {
                println!("{}", repl_help_text());
                continue;
            }
            ["config", "validate", path] => match validate_config_file(Path::new(path)) {
                Ok(summary) => println!("{summary}"),
                Err(msg) => eprintln!("error: {msg}"),
            },
            ["config", ..] => {
                eprintln!("error: usage: config validate <zenon.toml>");
            }
            _ => {
                let (op, payload) = match parse_uds_command(&tokens) {
                    Ok(cmd) => cmd,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        continue;
                    }
                };
                match client.request(op, &payload) {
                    Ok((status, body)) => {
                        let ok = print_ctl_reply(status, &body, pretty);
                        if ok && op == CtlOp::Shutdown {
                            break;
                        }
                    }
                    Err(first_err) => {
                        if op == CtlOp::Shutdown {
                            eprintln!("error: {first_err}");
                            break;
                        }
                        match UdsClient::connect(socket_path).and_then(|mut fresh| {
                            let res = fresh.request(op, &payload)?;
                            Ok((fresh, res))
                        }) {
                            Ok((fresh, (status, body))) => {
                                client = fresh;
                                print_ctl_reply(status, &body, pretty);
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                            }
                        }
                    }
                }
            }
        }
    }
    0
}
