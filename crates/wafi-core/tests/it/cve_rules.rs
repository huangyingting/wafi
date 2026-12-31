//! The CVE request shapes of semantic.conf (rules 210030-210033, #117): each
//! with its attack and a benign look-alike, through the rules the gateway
//! loads by default without the CRS.

use wafi_core::waf::{RequestHead, Waf, WafConfig};
use wafi_http_types::HeaderMap;

fn waf(tuning: &str) -> Waf {
    let config = WafConfig {
        crs: None,
        semantic: true,
        before_crs: Vec::new(),
        rules: Vec::new(),
    };
    Waf::load(&config, 1 << 20, tuning).expect("the built-in rules")
}

/// Whether the request is refused.
fn refused(
    waf: &Waf,
    uri: &str,
    extra: &[(&'static str, &str)],
    body: Option<(&str, &str)>,
) -> bool {
    let mut headers = HeaderMap::new();
    headers.insert("host", "app.example".parse().unwrap());
    headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
    for (name, value) in extra {
        headers.insert(*name, value.parse().unwrap());
    }
    if let Some((content_type, body)) = body {
        headers.insert("content-type", content_type.parse().unwrap());
        headers.insert("content-length", body.len().into());
    }
    let head = RequestHead {
        method: if body.is_some() { "POST" } else { "GET" },
        uri,
        version: "HTTP/1.1",
        headers: &headers,
        authority: None,
        peer: "203.0.113.7:5000".parse().unwrap(),
        scope: None,
    };
    waf.check_body(&head, body.map_or(&b""[..], |(_, b)| b.as_bytes()))
        .is_some_and(|v| !v.detect_only)
}

const FORM: &str = "application/x-www-form-urlencoded";

/// A rule id or none, the URI, extra headers, and a body with its type.
type Case<'a> = (
    &'a str,
    &'a str,
    &'a [(&'static str, &'a str)],
    Option<(&'a str, &'a str)>,
);

#[test]
fn product_cve_shapes_are_refused_and_look_alikes_pass() {
    let (gateway, without_pack) = (
        waf(""),
        // What a site's `disable_rules` does.
        waf("SecAction \"id:9000200,phase:1,pass,nolog,t:none,\
             ctl:ruleRemoveById=210030-210033\"\n"),
    );
    let attacks: [Case; 6] = [
        (
            "210030",
            "/user/register?element_parents=account%2Fmail&ajax_form=1",
            &[],
            Some((FORM, "mail[%23post_render][]=passthru&mail[%23type]=markup")),
        ),
        (
            "210030",
            "/api/render",
            &[],
            Some((
                "application/json",
                r##"{"block":{"#lazy_builder":["x",[]]}}"##,
            )),
        ),
        (
            "210031",
            "/user/register?element_parents=account%2Fmail%2F%23value",
            &[],
            None,
        ),
        (
            "210032",
            "/autodiscover/autodiscover.json?@evil.invalid/mapi/nspi/?&Email=autodiscover/autodiscover.json%3F@evil.invalid",
            &[],
            None,
        ),
        (
            "210032",
            "/autodiscover/autodiscover.json?a=b&Email=autodiscover%2Fautodiscover.json%3Fa@foo.invalid&Protocol=x",
            &[],
            None,
        ),
        (
            "210033",
            "/mgmt/tm/util/bash",
            &[
                ("connection", "keep-alive, X-F5-Auth-Token"),
                ("x-f5-auth-token", "a"),
            ],
            Some(("application/json", r#"{"command":"run"}"#)),
        ),
    ];
    for (rule, uri, headers, body) in attacks {
        assert!(refused(&gateway, uri, headers, body), "{rule} {uri}");
        // No other rule catches it: the pack closes this gap.
        assert!(!refused(&without_pack, uri, headers, body), "{rule} {uri}");
    }
    let benign: [Case; 6] = [
        (
            "",
            "/user/register?element_parents=account%2Fmail&ajax_form=1",
            &[],
            Some((FORM, "mail[value]=a%40example.com&tags[%23]=1&color=%23fff")),
        ),
        (
            "",
            "/autodiscover/autodiscover.json?Protocol=ActiveSync&Email=alex%40contoso.com",
            &[],
            None,
        ),
        (
            "",
            "/autodiscover/autodiscover.json/v1.0/alex@contoso.com?Protocol=Autodiscoverv1",
            &[],
            None,
        ),
        (
            "",
            "/mgmt/tm/sys/version",
            &[
                ("connection", "keep-alive"),
                ("x-f5-auth-token", "ABCDEF123456"),
            ],
            None,
        ),
        (
            "",
            "/api",
            &[("access-control-request-headers", "x-f5-auth-token")],
            None,
        ),
        ("", "/search?q=%23post_render+hook+documentation", &[], None),
    ];
    for (_, uri, headers, body) in benign {
        assert!(!refused(&gateway, uri, headers, body), "{uri}");
    }
}
