//! Raw HTTP requests (BlazeHTTP's sample files, or any file holding one
//! request as sent) through a rule configuration, one verdict a line:
//! `<blocked 0|1>\t<Content-Type>\t<matched rule IDs>\t<file>`, and with
//! `WHY=1` the intervention's log. For explaining a detection difference
//! sample by sample against another engine's statuses
//! (docs/development/engineering-lessons.md, §3 item 12):
//!
//!   cargo run --release -p wafi-modsec --example replay_raw -- <conf> <file>...
//!
//! The request is replayed as BlazeHTTP sends it: Host set to bench.test,
//! Connection: close, Content-Length recomputed.

use std::io::{self, BufReader, BufWriter, Read, Write};
use wafi_modsec::ModSecurity;

fn replay_one(
    modsec: &ModSecurity,
    raw_bytes: &[u8],
    label: &str,
    why: bool,
    out: &mut impl Write,
) {
    let raw = String::from_utf8_lossy(raw_bytes).replace("\r\n", "\n");
    let (head, body) = raw.split_once("\n\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("GET");
    let uri = first.next().unwrap_or("/");
    let mut tx = modsec.new_transaction();
    tx.process_uri(uri, method, "HTTP/1.1").ok();
    let mut content_type = String::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if ["host", "content-length", "connection"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
        {
            continue;
        }
        if name.eq_ignore_ascii_case("content-type") {
            content_type = value.trim().to_string();
        }
        tx.add_request_header(name, value.trim()).ok();
    }
    tx.add_request_header("Host", "bench.test").ok();
    tx.add_request_header("Connection", "close").ok();
    if !body.is_empty() {
        tx.add_request_header("Content-Length", &body.len().to_string())
            .ok();
    }
    tx.process_request_headers().ok();
    if tx.intervention().is_none() {
        tx.append_request_body(body.as_bytes()).ok();
        tx.process_request_body().ok();
    }
    let blocked = tx.intervention().is_some();
    let log = if why {
        format!(
            "\t{}",
            tx.intervention()
                .and_then(|i| i.log.clone())
                .unwrap_or_default()
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{}\t{content_type}\t{}\t{label}{log}",
        u8::from(blocked),
        tx.matched_rules().join(",")
    );
}

fn read_u32_le(r: &mut impl Read) -> io::Result<Option<usize>> {
    let mut buf = [0u8; 4];
    match r.read_exact(&mut buf) {
        Ok(()) => Ok(Some(u32::from_le_bytes(buf) as usize)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(conf) = args.get(1) else {
        eprintln!("usage: replay_raw <rules.conf> [--stream | <request file>...]");
        std::process::exit(2);
    };
    let modsec = ModSecurity::from_file(conf).expect("rules load");
    let why = std::env::var_os("WHY").is_some();
    let mut out = BufWriter::new(io::stdout().lock());

    if args.get(2).map(String::as_str) == Some("--stream") {
        let mut stdin = BufReader::new(io::stdin().lock());
        let mut id_buf = Vec::new();
        let mut raw_buf = Vec::new();
        let mut n_stream = 0u64;
        while let Some(id_len) = read_u32_le(&mut stdin).expect("stream id len") {
            id_buf.resize(id_len, 0);
            stdin.read_exact(&mut id_buf).expect("stream id bytes");
            let raw_len = read_u32_le(&mut stdin)
                .expect("stream raw len")
                .expect("missing raw len");
            raw_buf.resize(raw_len, 0);
            stdin.read_exact(&mut raw_buf).expect("stream raw bytes");
            let id = String::from_utf8_lossy(&id_buf);
            replay_one(&modsec, &raw_buf, &id, why, &mut out);
            n_stream += 1;
            if n_stream.is_multiple_of(64) {
                let _ = out.flush();
            }
        }
        let _ = out.flush();
        return;
    }

    for path in &args[2..] {
        let raw = std::fs::read(path).expect("request file");
        replay_one(&modsec, &raw, path, why, &mut out);
    }
    let _ = out.flush();
}
