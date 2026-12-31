//! The fields a content classifier reads of each request
//! ([`wafi_inspect::fields`]), for building and measuring its dataset.
//!
//! Reads one request a line from standard input, as wafi-datasets writes
//! them (`{"method", "uri", "http_version", "headers": [[name, value]],
//! "body", "body_b64"}`; other keys are ignored), and answers each with one
//! line, a list of `[slot, name, value]`. Bytes that are not UTF-8 become
//! U+FFFD. A line that is no request is answered with `null`, so answers
//! stay in step.
//!
//! It judges nothing and keeps nothing, so the holdout rule
//! (docs/benchmarks/evaluation.md) does not concern it.
//!
//!     cargo run --release -p wafi-inspect --example classifier_fields < requests.jsonl

use std::io::{self, BufRead, Write};
use std::sync::Arc;

use wafi_inspect::fields::classifier_fields;
use wafi_inspect::{Config, Ir, Processor, Request};

#[derive(serde::Deserialize)]
struct Record {
    method: String,
    uri: String,
    #[serde(default = "http_1_1")]
    http_version: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    body_b64: Option<String>,
}

fn http_1_1() -> String {
    "HTTP/1.1".into()
}

fn request(line: &str) -> Option<Request> {
    let r: Record = wafi_common::json::from_str(line).ok()?;
    let body = match r.body_b64 {
        Some(encoded) => wafi_common::base64::decode(encoded.as_bytes()).ok()?,
        None => r.body.unwrap_or_default().into_bytes(),
    };
    Some(Request {
        method: r.method,
        target: r.uri,
        protocol: r.http_version,
        headers: r.headers,
        body: body.into(),
        processor: Processor::Auto,
    })
}

fn main() -> io::Result<()> {
    let config = Arc::new(Config::default());
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut input = io::stdin().lock();
    let mut line = String::new();
    while input.read_line(&mut line)? > 0 {
        let answer = request(line.trim_end()).map(|request| {
            let ir = Ir::new(config.clone(), &request);
            classifier_fields(&ir)
                .into_iter()
                .map(|f| {
                    (
                        f.slot.as_str(),
                        f.name.into_owned(),
                        String::from_utf8_lossy(&f.value).into_owned(),
                    )
                })
                .collect::<Vec<_>>()
        });
        wafi_common::json::to_writer(&mut out, &answer).map_err(io::Error::other)?;
        out.write_all(b"\n")?;
        // The caller waits for this answer before it sends the next request.
        out.flush()?;
        line.clear();
    }
    Ok(())
}
