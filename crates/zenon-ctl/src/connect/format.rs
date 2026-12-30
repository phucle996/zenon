use std::fmt::Write as _;

use zenon_client::{QueryResult, WireValue};
use zenon_core::{CoreClock, format_ulid_string, format_uuid_string};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    out.push_str("\\x");
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

pub(crate) fn format_bytes_preview(b: &[u8]) -> String {
    if b.is_empty() {
        return "\"\"".into();
    }
    if let Ok(s) = std::str::from_utf8(b)
        && s.bytes().all(|c| (0x20..=0x7e).contains(&c))
    {
        return format!("{s:?}");
    }
    let mut out = String::with_capacity(2 + b.len() * 2);
    push_hex_bytes(&mut out, b);
    out
}

pub(crate) fn format_cell(v: &WireValue) -> String {
    match v {
        WireValue::Null => "NULL".into(),
        WireValue::Bool(b) => b.to_string(),
        WireValue::Int64(n) | WireValue::Timestamp(n) => n.to_string(),
        WireValue::Float64(f) => f.to_string(),
        WireValue::Text(s) => s.clone(),
        WireValue::Bytes(b) => {
            let mut out = String::with_capacity(2 + b.len() * 2);
            push_hex_bytes(&mut out, b);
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

pub(crate) fn print_footer(label: &str, t0_ns: u64, timing: bool) {
    if timing {
        let elapsed_ms = CoreClock::now_ns().saturating_sub(t0_ns) as f64 / 1e6;
        println!("{label} ({elapsed_ms:.2} ms)");
    } else {
        println!("{label}");
    }
}

fn push_padded(out: &mut String, text: &str, width: usize) {
    out.push_str(text);
    let len = text.chars().count();
    for _ in len..width {
        out.push(' ');
    }
}

pub(crate) fn render_result_table(res: &QueryResult) -> String {
    let mut widths: Vec<usize> = res.columns.iter().map(|c| c.name.chars().count()).collect();
    let mut formatted: Vec<Vec<String>> = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        let mut frow = Vec::with_capacity(row.len());
        for (i, cell) in row.iter().enumerate() {
            let s = format_cell(cell);
            let w = s.chars().count();
            if i < widths.len() {
                if w > widths[i] {
                    widths[i] = w;
                }
            } else {
                widths.push(w);
            }
            frow.push(s);
        }
        formatted.push(frow);
    }

    let mut out = String::with_capacity(256);
    for (i, col) in res.columns.iter().enumerate() {
        if i > 0 {
            out.push_str(" | ");
        }
        push_padded(&mut out, &col.name, widths[i]);
    }
    for (i, &w) in widths.iter().enumerate().skip(res.columns.len()) {
        if i > 0 {
            out.push_str(" | ");
        }
        push_padded(&mut out, "", w);
    }
    out.push('\n');

    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("-+-");
        }
        for _ in 0..w {
            out.push('-');
        }
    }
    out.push('\n');

    for frow in &formatted {
        for (i, val) in frow.iter().enumerate() {
            if i > 0 {
                out.push_str(" | ");
            }
            let w = widths.get(i).copied().unwrap_or(0);
            push_padded(&mut out, val, w);
        }
        out.push('\n');
    }
    out
}

pub(crate) fn print_result(res: &QueryResult, t0_ns: u64, timing: bool) {
    if res.columns.is_empty() {
        let tag = if res.tag.is_empty() {
            "OK"
        } else {
            res.tag.as_str()
        };
        let mut label = String::with_capacity(tag.len() + 32);
        let _ = write!(label, "{tag} (rows_affected={})", res.rows_affected);
        print_footer(&label, t0_ns, timing);
        return;
    }
    print!("{}", render_result_table(res));
    let suffix = if res.rows.len() == 1 { "row" } else { "rows" };
    let mut label = String::with_capacity(24);
    let _ = write!(label, "({} {suffix})", res.rows.len());
    print_footer(&label, t0_ns, timing);
}
