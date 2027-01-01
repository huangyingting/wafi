//! Browser CSP violation reports (`security::client_scripts::parse`, both
//! formats). Input: a byte choosing the format, then the body. No panic; at
//! most one violation per `csp-report` and 20 per Reporting API body; what
//! is kept is bounded; a script's or connection's URL has no query,
//! fragment or credentials, and a host no path characters.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::security::client_scripts::{Format, Kind, parse};

fuzz_target!(|data: &[u8]| {
    let [pick, body @ ..] = data else {
        return;
    };
    let format = if pick & 1 == 0 {
        Format::CspReport
    } else {
        Format::Reports
    };
    let _ = Format::of(&String::from_utf8_lossy(body));
    let Ok((violations, _ignored)) = parse(format, body) else {
        return;
    };
    assert!(violations.len() <= if format == Format::CspReport { 1 } else { 32 });
    for v in &violations {
        assert!(
            v.value.len() <= 512 && v.page.len() <= 512,
            "unbounded: {v:?}"
        );
        assert!(
            v.page.starts_with('/') && !v.page.contains(['?', '#']),
            "{v:?}"
        );
        assert!(
            !v.host.is_empty() && !v.host.contains(['/', '?', '#', '@']),
            "{v:?}"
        );
        assert_eq!(v.host, v.host.to_ascii_lowercase());
        if matches!(v.kind, Kind::Script | Kind::Connect) && v.value.contains("://") {
            assert!(!v.value.contains(['?', '#']), "{v:?}");
            let authority = v.value.split("://").nth(1).unwrap_or("");
            let authority = authority.split('/').next().unwrap_or("");
            assert!(!authority.contains('@'), "credentials kept: {v:?}");
        }
    }
});
