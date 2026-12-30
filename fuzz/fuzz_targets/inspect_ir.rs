//! wafi-inspect's IR on arbitrary requests: every part built (values,
//! decoded variants, profiles) within its budgets, and its request model
//! identical to wafi-modsec's own (`RequestData`) on the same input, as
//! tests/differential.rs checks on the corpora.
//!
//! Input: byte 0 picks the Content-Type and configuration, then the target
//! and the body, split at the first `\n`.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use wafi_inspect::model::{BodyLimits, XmlArgsMode};
use wafi_inspect::{Config, Ir, Processor, Request};

const TYPES: [&str; 8] = [
    "application/x-www-form-urlencoded",
    "application/json",
    "application/xml",
    "multipart/form-data; boundary=b",
    "text/plain",
    "application/x-ndjson",
    "multipart/form-data; boundary=\"q q\"",
    "",
];

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let (target, body) = match rest.iter().position(|&b| b == b'\n') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &[][..]),
    };
    let target = format!(
        "/{}",
        String::from_utf8_lossy(target).replace(['#', ' ', '\r', '\0'], "")
    );
    let ct = TYPES[(sel & 7) as usize];
    let config = Config {
        json_v2_names: sel & 8 != 0,
        xml_args: if sel & 16 != 0 { XmlArgsMode::On } else { XmlArgsMode::Off },
        unknown_body_args: sel & 32 == 0,
        limits: if sel & 64 != 0 {
            BodyLimits {
                arguments: Some(5),
                no_files: Some(64),
                json_depth: Some(4),
                ..BodyLimits::default()
            }
        } else {
            BodyLimits::default()
        },
        ..Config::default()
    };
    let mut headers = vec![("Host".to_string(), "h".to_string())];
    if !ct.is_empty() {
        headers.push(("Content-Type".into(), ct.into()));
    }
    if sel & 128 != 0 {
        headers.push(("Cookie".into(), String::from_utf8_lossy(body).into_owned()));
    }
    let request = Request {
        method: "POST".into(),
        target: target.clone(),
        protocol: "HTTP/1.1".into(),
        headers: headers.clone(),
        body: bytes::Bytes::copy_from_slice(body),
        processor: Processor::Auto,
    };
    let ir = Ir::new(Arc::new(config.clone()), &request);
    // Every part, within its budgets.
    let budget = config.decode;
    for v in ir.values() {
        let len = v.bytes().len();
        let variants = v.decoded(&budget);
        assert!(variants.len() <= budget.max_variants);
        let total: usize = variants.iter().map(|x| x.bytes.len()).sum();
        assert!(total <= budget.max_bytes + 4 * len);
        assert!(variants.iter().all(|x| x.path.len() <= budget.max_depth));
        assert_eq!(v.profile().len, len);
    }
    // The model equals wafi-modsec's.
    if matches!(ir.processor(), Processor::Ndjson | Processor::None) {
        return;
    }
    let mut r = wafi_modsec::variables::RequestData::new();
    let l = &config.limits;
    r.limits = wafi_modsec::variables::BodyLimits {
        arguments: l.arguments,
        no_files: l.no_files,
        no_files_partial: l.no_files_partial,
        json_depth: l.json_depth,
        response_json_depth: l.response_json_depth,
        argument_separator: l.argument_separator,
    };
    r.set_method("POST");
    r.set_protocol("HTTP/1.1");
    // The request's own text, as the transaction (`add_request_header`) and
    // the IR make it: a code point of the stand-ins' range it sends becomes
    // the stand-ins of its bytes (wafi_inspect::bytes).
    let text = wafi_inspect::bytes::text_str;
    r.set_uri(&text(&target));
    for (n, v) in &headers {
        r.add_header(&text(n), &text(v));
    }
    // The IR processes an empty body too, as the transaction does.
    {
        r.append_body(body);
        match ir.processor() {
            Processor::Urlencoded => r.parse_form_body(),
            Processor::Multipart => {
                r.parse_multipart_body(ct);
            }
            Processor::Json => {
                let _ = r.parse_json_body(config.json_v2_names);
            }
            Processor::Xml => {
                let _ = r.parse_xml_body(if config.xml_args == XmlArgsMode::On {
                    wafi_modsec::parser::XmlArgsMode::On
                } else {
                    wafi_modsec::parser::XmlArgsMode::Off
                });
            }
            // A type no processor takes: JSON if the body is one strict
            // JSON document, else a form, as the transaction reads it.
            Processor::Auto => {
                if config.unknown_body_args {
                    r.parse_unknown_body(config.json_v2_names);
                }
            }
            Processor::Ndjson | Processor::None => unreachable!(),
        }
    }
    let ours: Vec<_> = ir.arguments().collect();
    let theirs = r.all_args();
    assert_eq!(ours, theirs, "arguments");
    let m = ir.model();
    // An ambiguous or malformed Content-Type adds the transaction's own body
    // error (and marks multipart fatal), which the bare model lacks.
    if !ir.content_type_ambiguous() {
        assert_eq!(m.body_error, r.body_error, "body error");
        assert_eq!(format!("{:?}", m.multipart), format!("{:?}", r.multipart));
    }
    let cookies: Vec<_> = m.cookies.iter().collect();
    let their_cookies: Vec<_> = r.cookies.iter().collect();
    assert_eq!(cookies, their_cookies, "cookies");
});
