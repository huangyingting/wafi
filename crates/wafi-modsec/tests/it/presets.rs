//! Presets (`tag:'wafi-preset/<name>'`): a transaction of a preset runs the
//! rules of that preset and the rules of none, and the ruleset prepares the
//! leading rules that only set `TX` once for each preset.
//!
//! A preset does what a rule matching the request's host did before it: the
//! same rules, in the same place, for the same requests. Each test here runs
//! a rule set both ways, with the per-site rules behind a rule matching the
//! Host header and as presets chosen by the host, and compares everything a
//! caller can read of the transactions.

use wafi_modsec::ModSecurity;

/// The per-site settings of a rule set, as a list of sites: each one's hosts
/// and the actions and path exclusions it applies.
struct Site {
    hosts: &'static [&'static str],
    actions: &'static str,
    /// The path prefix and the `ctl:`s for requests under it.
    paths: &'static [(&'static str, &'static str)],
}

/// The sites' rules matching the Host header, as the gateway wrote them.
fn host_rules(sites: &[Site]) -> String {
    let mut out = String::new();
    let mut id = 9_000_100;
    for site in sites {
        let host = format!(
            "SecRule REQUEST_HEADERS:Host \"@rx ^(?:{})(?::[0-9]+)?$\" \"phase:1,pass,nolog,t:none,t:lowercase",
            site.hosts
                .iter()
                .map(|h| h.replace('.', "\\."))
                .collect::<Vec<_>>()
                .join("|")
        );
        if !site.actions.is_empty() {
            out += &format!("{host},id:{id},{}\"\n", site.actions);
            id += 1;
        }
        for (path, ctls) in site.paths {
            out += &format!("{host},id:{id},chain,{ctls}\"\n");
            out += &format!("  SecRule REQUEST_FILENAME \"@beginsWith {path}\" \"t:none\"\n");
            id += 1;
        }
    }
    out
}

/// The same as presets, one a site, named by its position.
fn presets(sites: &[Site]) -> String {
    let mut out = String::new();
    let mut id = 9_000_100;
    for (n, site) in sites.iter().enumerate() {
        let tag = format!("tag:'wafi-preset/{n}'");
        if !site.actions.is_empty() {
            out += &format!(
                "SecAction \"id:{id},phase:1,pass,nolog,t:none,{tag},{}\"\n",
                site.actions
            );
            id += 1;
        }
        for (path, ctls) in site.paths {
            out += &format!(
                "SecRule REQUEST_FILENAME \"@beginsWith {path}\" \"id:{id},phase:1,pass,nolog,t:none,{tag},{ctls}\"\n"
            );
            id += 1;
        }
    }
    out
}

/// What a caller can read of a transaction, without the per-site rules'
/// own records (their ids, and whether a Host rule matched, differ).
fn trace(engine: &ModSecurity, preset: Option<u16>, request: &Request) -> String {
    let mut tx = engine.new_transaction_with_preset(preset);
    tx.process_uri(request.uri, request.method, "HTTP/1.1")
        .unwrap();
    if let Some(host) = request.host {
        tx.add_request_header("Host", host).unwrap();
    }
    tx.add_request_header("User-Agent", "test").unwrap();
    if !request.body.is_empty() {
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
    }
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.append_request_body(request.body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
    }
    let own = |id: &Option<String>| {
        !id.as_deref()
            .is_some_and(|id| id.len() == 7 && id.starts_with("90001"))
    };
    let mut out = String::new();
    if let Some(i) = tx.intervention() {
        out += &format!("intervention {} {:?} {:?}\n", i.status, i.rule_ids, i.log);
    }
    let rules: Vec<_> = tx
        .matched_rules()
        .iter()
        .filter(|id| own(&Some(id.to_string())))
        .collect();
    out += &format!("rules {rules:?}\n");
    for m in tx.messages().iter().filter(|m| own(&m.rule_id)) {
        out += &format!("message {:?} {:?} {:?}\n", m.rule_id, m.msg, m.data);
    }
    for d in tx.matched_data().iter().filter(|d| own(&d.rule_id)) {
        out += &format!("data {:?} {:?} {:?}\n", d.rule_id, d.variable, d.value);
    }
    let mut variables: Vec<_> = tx.tx().iter().collect();
    variables.sort();
    out += &format!("tx {variables:?}\n");
    out
}

struct Request {
    host: Option<&'static str>,
    method: &'static str,
    uri: &'static str,
    body: &'static str,
}

/// The preset a host takes: the first site that names it.
fn preset_of(engine: &ModSecurity, sites: &[Site], host: Option<&str>) -> Option<u16> {
    let host = host?.to_ascii_lowercase();
    let host = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            name.to_string()
        }
        _ => host,
    };
    let n = sites
        .iter()
        .position(|site| site.hosts.contains(&host.as_str()))?;
    engine.preset(&n.to_string())
}

/// Load `before`, the sites' rules both ways, then `rules`, and compare
/// every request on every host. Returns the engines, host rules first.
fn same_both_ways(
    before: &str,
    sites: &[Site],
    rules: &str,
    requests: &[Request],
) -> (ModSecurity, ModSecurity) {
    let old = ModSecurity::from_string(&format!("{before}\n{}\n{rules}", host_rules(sites)))
        .expect("host rules load");
    let new = ModSecurity::from_string(&format!("{before}\n{}\n{rules}", presets(sites)))
        .expect("presets load");
    for request in requests {
        let preset = preset_of(&new, sites, request.host);
        assert_eq!(
            trace(&new, preset, request),
            trace(&old, None, request),
            "{:?} {} {} {}",
            request.host,
            request.method,
            request.uri,
            request.body
        );
    }
    (old, new)
}

/// A rule set of its own, not CRS: it defaults its settings when unset,
/// scores its detections and blocks at a threshold, as CRS does, under
/// other names and ids.
const SCORING: &str = r#"
SecRequestBodyAccess On
SecRule &TX:limit "@eq 0" "id:100,phase:1,pass,nolog,setvar:'tx.limit=5'"
SecRule &TX:mode "@eq 0" "id:101,phase:1,pass,nolog,setvar:'tx.mode=lenient'"
SecAction "id:102,phase:1,pass,nolog,setvar:'tx.score=0'"
SecRule TX:mode "@streq strict" "id:103,phase:1,pass,log,msg:'strict mode, limit %{tx.limit}',setvar:'tx.limit=1'"
SecRule TX:limit "@gt 8" "id:104,phase:1,pass,nolog,setvar:'tx.relaxed=1'"
SecRule ARGS "@rx (?i)select\s" "id:200,phase:2,pass,log,msg:'sql',tag:'sqli',setvar:'tx.score=+3'"
SecRule ARGS:q "@rx (?i)<script" "id:201,phase:2,pass,log,msg:'xss',tag:'xss',setvar:'tx.score=+3'"
SecRule REQUEST_METHOD "!@within %{tx.methods}" "id:202,phase:1,pass,log,msg:'method',setvar:'tx.score=+5'"
SecRule TX:score "@ge %{tx.limit}" "id:299,phase:2,deny,status:403,log,msg:'score %{tx.score} over %{tx.limit}'"
"#;

const SITES: &[Site] = &[
    Site {
        hosts: &["strict.example"],
        actions: "setvar:'tx.mode=strict',setvar:'tx.methods=GET'",
        paths: &[],
    },
    Site {
        hosts: &["lenient.example", "www.lenient.example"],
        actions: "setvar:'tx.limit=10',setvar:'tx.methods=GET POST PUT',ctl:ruleRemoveById=201",
        paths: &[("/search", "ctl:ruleRemoveTargetById=200;ARGS:q")],
    },
    Site {
        hosts: &["paths.example"],
        actions: "",
        paths: &[
            ("/editor", "ctl:ruleRemoveTargetByTag=xss;ARGS:q"),
            ("/raw", "ctl:ruleRemoveByTag=sqli"),
        ],
    },
];

fn requests() -> Vec<Request> {
    let mut requests = Vec::new();
    for host in [
        Some("strict.example"),
        Some("lenient.example"),
        Some("WWW.Lenient.example:8080"),
        Some("paths.example"),
        Some("other.example"),
        Some("strict.example:"),
        None,
    ] {
        for (method, uri, body) in [
            ("GET", "/", ""),
            ("GET", "/?q=select%20password", ""),
            ("GET", "/search?q=select%20password", ""),
            ("POST", "/", "q=<script>alert(1)</script>"),
            ("POST", "/editor", "q=<script>alert(1)</script>"),
            ("POST", "/raw", "q=select%20a&x=select%20b"),
            ("PUT", "/item", "q=a"),
            ("DELETE", "/item", ""),
        ] {
            requests.push(Request {
                host,
                method,
                uri,
                body,
            });
        }
    }
    requests
}

#[test]
fn presets_do_what_host_rules_did_in_another_rule_set() {
    let defaults = "SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.methods=GET POST'\"\n";
    let (old, new) = same_both_ways(defaults, SITES, SCORING, &requests());
    // The Host rule reads the request and writes TX, which ends the
    // prepared rules; a preset's rules do not.
    assert_eq!(old.prepared_rule_count(), 1);
    assert_eq!(new.prepared_rule_count(), 1 + 5);
    // Each preset prepares its own actions too; the path exclusions are
    // left to the transaction around them.
    for (n, extra) in [(0, 1), (1, 1), (2, 0)] {
        let preset = new.preset(&n.to_string());
        assert!(preset.is_some(), "preset {n}");
        assert_eq!(
            new.prepared_rule_count_for(preset),
            1 + 5 + extra,
            "preset {n}"
        );
    }
    // A preset no rule has runs the rules of none.
    assert_eq!(new.preset("9"), None);
    let request = &requests()[1];
    assert_eq!(trace(&new, Some(999), request), trace(&new, None, request));
}

#[test]
fn user_rules_before_the_presets_keep_their_place() {
    // A rule of the request that writes TX ahead of the sites' rules ends
    // the prepared rules for every preset, so all run per request, still in
    // order; one that only reads the request leaves them prepared.
    let writer = "SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.methods=GET POST'\"\n\
        SecRule ARGS:debug \"@streq 1\" \"id:2,phase:1,pass,nolog,setvar:'tx.limit=50'\"\n";
    let (_, new) = same_both_ways(writer, SITES, SCORING, &requests());
    assert_eq!(new.prepared_rule_count(), 1);
    for n in 0..3 {
        assert_eq!(new.prepared_rule_count_for(new.preset(&n.to_string())), 1);
    }
    let reader = "SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.methods=GET POST'\"\n\
        SecRule REQUEST_URI \"@beginsWith /admin\" \"id:2,phase:1,pass,log,msg:'admin'\"\n";
    let (_, new) = same_both_ways(reader, SITES, SCORING, &requests());
    assert_eq!(new.prepared_rule_count(), 1 + 5);
}

#[test]
fn a_removal_of_a_rule_that_would_be_prepared_is_not_prepared_around() {
    // A path exclusion that removes one of the initialization rules: the
    // transaction must run the rules after it itself, or the removal would
    // not hold.
    let sites = &[Site {
        hosts: &["a.example"],
        actions: "",
        paths: &[("/x", "ctl:ruleRemoveById=103")],
    }];
    let defaults = "SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.methods=GET POST'\"\n\
        SecAction \"id:5,phase:1,pass,nolog,setvar:'tx.mode=strict'\"\n";
    let mut requests = requests();
    for request in &mut requests {
        if request.host == Some("strict.example") {
            request.host = Some("a.example");
        }
    }
    requests.push(Request {
        host: Some("a.example"),
        method: "GET",
        uri: "/x?q=select%20a",
        body: "",
    });
    let (_, new) = same_both_ways(defaults, sites, SCORING, &requests);
    let preset = new.preset("0");
    assert_eq!(new.prepared_rule_count_for(preset), 2);
    assert_eq!(new.prepared_rule_count(), 2 + 5);
}

#[test]
fn a_rule_in_two_presets_or_a_link_with_one_is_refused() {
    assert!(ModSecurity::from_string(
        "SecAction \"id:1,phase:1,pass,nolog,tag:'wafi-preset/a',tag:'wafi-preset/b'\""
    )
    .is_err());
    assert!(ModSecurity::from_string(
        "SecRule ARGS \"@rx a\" \"id:1,phase:1,pass,nolog,chain\"\n\
             SecRule ARGS \"@rx b\" \"tag:'wafi-preset/a'\""
    )
    .is_err());
    // The same preset twice on a rule is one preset.
    let engine = ModSecurity::from_string(
        "SecAction \"id:1,phase:1,pass,nolog,tag:'wafi-preset/a',tag:'wafi-preset/a'\"",
    )
    .unwrap();
    assert_eq!(engine.preset("a"), Some(0));
}
