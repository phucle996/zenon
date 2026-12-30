use std::time::Duration;

use zenon_client::{
    CommitOpKind, NotifyFrame, WatchFrame, WatchOpenOptions, WatchOpenOutcome, ZenonConn, ZenonPool,
};

use crate::connect::format::format_bytes_preview;
use crate::term::{SigintGuard, sigint_received};

pub(crate) fn run_watch_box(pool: &ZenonPool, args: &[&str]) -> Result<(), String> {
    let mut box_name: Option<&str> = None;
    let mut lease_ms = 30_000u64;
    let mut max_inflight = 16u32;
    let mut auto_ack = false;
    let mut i = 0usize;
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
            other if !other.starts_with('-') && box_name.is_none() => box_name = Some(other),
            other => return Err(format!("unknown /watch-box flag: {other}")),
        }
        i += 1;
    }
    let Some(box_name) = box_name else {
        return Err(
            "usage: /watch-box <box> [--lease <ms>] [--max-inflight <n>] [--auto-ack]".into(),
        );
    };
    if lease_ms == 0 {
        return Err("--lease must be > 0".into());
    }
    if max_inflight == 0 {
        return Err("--max-inflight must be > 0".into());
    }

    let mut conn = pool.acquire().map_err(|e| e.to_string())?;
    let handle = conn
        .box_watch_open(box_name, max_inflight, lease_ms)
        .map_err(|e| e.to_string())?;
    println!(
        "Watching box '{box_name}' (#{}, max_inflight={max_inflight}, lease_ms={lease_ms}, auto_ack={auto_ack}, Ctrl+C to stop)...",
        handle.box_id
    );
    let _sig = SigintGuard::install();
    let mut err_out: Option<String> = None;
    while !sigint_received() {
        match conn.next_box_event(Some(Duration::from_millis(150))) {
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
                if auto_ack && let Err(e) = conn.box_ack(ev.box_id, &[ev.seq]) {
                    eprintln!("warning: box_ack seq={} failed: {e}", ev.seq);
                }
            }
            Err(e) => {
                err_out = Some(e.to_string());
                break;
            }
        }
    }
    if sigint_received() {
        println!("^C (box watch closed)");
    }
    let _ = conn.box_watch_close(handle);
    conn.close();
    match err_out {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub(crate) fn run_watch(pool: &ZenonPool, args: &[&str]) -> Result<(), String> {
    let mut table: Option<&str> = None;
    let mut group: Option<String> = None;
    let mut coalesced = false;
    let mut resume_from_lsn: Option<u64> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "--group" | "-g" => {
                i += 1;
                let g = args
                    .get(i)
                    .ok_or_else(|| "--group requires a value".to_owned())?;
                group = Some((*g).to_owned());
            }
            "--coalesced" => coalesced = true,
            "--resume" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--resume requires an LSN".to_owned())?;
                let lsn: u64 = raw.parse().map_err(|_| format!("invalid LSN: {raw}"))?;
                resume_from_lsn = Some(lsn);
            }
            other if !other.starts_with('-') && table.is_none() => table = Some(other),
            other => return Err(format!("unknown /watch flag: {other}")),
        }
        i += 1;
    }
    let Some(table) = table else {
        return Err("usage: /watch <table> [--group <g>] [--coalesced] [--resume <lsn>]".into());
    };
    let mut opts = WatchOpenOptions::table(table);
    opts.group = group;
    opts.coalesced = coalesced;
    opts.resume_from_lsn = resume_from_lsn;

    let mut ws = pool.open_watch(opts).map_err(|e| e.to_string())?;
    let status = match ws.outcome() {
        WatchOpenOutcome::Fresh => "fresh".to_owned(),
        WatchOpenOutcome::Resumed { replayed } => format!("resumed replayed={replayed}"),
        WatchOpenOutcome::ResumedWithGap => "resumed-with-gap".to_owned(),
    };
    println!("Watching table '{table}' ({status}, Ctrl+C to stop)...");
    let _sig = SigintGuard::install();
    while !sigint_received() {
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
                if let Err(e) = ws.ack(ev.lsn.0) {
                    eprintln!("warning: watch ack lsn={} failed: {e}", ev.lsn.0);
                }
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
    if sigint_received() {
        println!("^C (watch closed)");
    }
    ws.close();
    Ok(())
}

pub(crate) fn run_listen(pool: &ZenonPool, args: &[&str]) -> Result<(), String> {
    let mut channel: Option<&str> = None;
    let mut group: Option<&str> = None;
    let mut i = 0usize;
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
            other if !other.starts_with('-') && channel.is_none() => channel = Some(other),
            other => return Err(format!("unknown /listen flag: {other}")),
        }
        i += 1;
    }
    let Some(channel) = channel else {
        return Err("usage: /listen <channel> [--group <g>]".into());
    };
    let mut ls = pool
        .open_listen(channel, group)
        .map_err(|e| e.to_string())?;
    println!(
        "Listening on channel '{channel}' (hash=0x{:016x}, Ctrl+C to stop)...",
        ls.channel_hash()
    );
    let _sig = SigintGuard::install();
    while !sigint_received() {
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
    if sigint_received() {
        println!("^C (listen closed)");
    }
    ls.close();
    Ok(())
}

pub(crate) fn run_notify(
    conn: &mut ZenonConn,
    active_tx: Option<u64>,
    raw_line: &str,
) -> Result<(), String> {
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
    if let Some(tx_id) = active_tx {
        conn.notify_tx(tx_id, channel, payload.as_bytes())
            .map_err(|e| e.to_string())?;
        println!("NOTIFY STAGED (tx={tx_id})");
    } else {
        let n = conn
            .notify(channel, payload.as_bytes())
            .map_err(|e| e.to_string())?;
        println!("NOTIFY (delivered={n})");
    }
    Ok(())
}
