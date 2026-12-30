//! Full OWASP CRS, one transaction per request, as the gateway runs it: the
//! rules the gateway loads (crates/wafi-core/waf with third_party/coreruleset),
//! blocking mode, and the four requests of scripts/perf/profile (a GET with a
//! query and browser headers, a 1.8 KB JSON POST, a form POST and a blocked
//! SQL injection), then the WAF head-to-head fixtures
//! (scripts/perf/waf-engine/fixtures.json, named `wc_<name>`, with the
//! tuned site's host and a Content-Length). Each transaction covers
//! creation, the request line and headers, phase 1, the body and phase 2,
//! and drop.
//!
//! Instructions per transaction: `CRS_TX_ITERS=<n>` under
//! `valgrind --tool=callgrind --toggle-collect='*Engine*run*'`, the count
//! over `n` (docs/performance/component-results.md, "The WAF engine").
//!
//! The engine is `super::engine`, so that an A/B comparison can include this
//! file once per engine version; common.rs times it.
//!
//! Environment: `WAFI_REPO` (default: the repository this file is in),
//! `CRS_TX_ONLY` (the scenario of that name, else those whose names contain
//! it), `CRS_TX_OUTCOMES` (a
//! directory to write what each scenario's transaction did, for comparing
//! engine versions).

use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use super::engine::{ModSecurity, Transaction};

pub struct Scenario {
    pub name: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Whether the rules must block it.
    blocked: bool,
}

const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";

/// scripts/perf/profile/profile.sh's body.json, as Python's json.dumps writes it.
fn order_json() -> String {
    let items: Vec<String> = (0..18)
        .map(|i| {
            format!(
                r#"{{"sku": "SKU-{i}", "qty": {}, "price": {}, "note": "fragile, handle with care"}}"#,
                i % 5 + 1,
                9.99 + f64::from(i)
            )
        })
        .collect();
    format!(
        r#"{{"user": {{"name": "Alice Example", "email": "alice@example.com", "tags": ["a", "b", "c"]}}, "order": {{"id": 12345, "items": [{}]}}, "comment": "Please deliver after 5pm. Thanks!"}}"#,
        items.join(", ")
    )
}

/// scripts/perf/waf-engine/fixtures.json, as `wc_<name>`.
fn waf_compare() -> Vec<Scenario> {
    use wafi_common::json::Value;
    let path = repo().join("scripts/perf/waf-engine/fixtures.json");
    let text = std::fs::read_to_string(&path).expect("the WAF fixtures");
    let list: Value = wafi_common::json::from_str(&text).expect("JSON");
    let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_string();
    list.as_array()
        .expect("an array")
        .iter()
        .map(|f| {
            let body = s(f.get("body")).into_bytes();
            // The tuned site's host, and a length, as the harnesses add.
            let mut headers: Vec<(String, String)> = f
                .get("headers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|h| (s(h.get(0)), s(h.get(1))))
                .map(|(n, v)| match n.eq_ignore_ascii_case("host") {
                    true => (n, "app.test".into()),
                    false => (n, v),
                })
                .collect();
            if !body.is_empty() {
                headers.push(("Content-Length".into(), body.len().to_string()));
            }
            Scenario {
                name: format!("wc_{}", s(f.get("name"))),
                method: s(f.get("method")),
                uri: s(f.get("uri")),
                headers,
                body,
                blocked: f.get("expect").and_then(Value::as_u64) == Some(403),
            }
        })
        .collect()
}

pub fn scenarios() -> Vec<Scenario> {
    let form = b"username=alice&password=correct-horse-battery-staple&remember=1&redirect=%2Fdashboard%3Ftab%3Dorders".to_vec();
    let json = order_json().into_bytes();
    let ids: Vec<String> = (0..4000).map(|i| (i * 7919 % 50000).to_string()).collect();
    let tokens = format!(r#"{{"input":[{}]}}"#, ids.join(",")).into_bytes();
    vec![
        Scenario {
            name: "get_query".into(),
            method: "GET".into(),
            uri: "/products/search?q=wireless+headphones&category=audio&sort=price_asc&page=2"
                .into(),
            headers: vec![
                ("host".into(), "app.test".into()),
                ("user-agent".into(), USER_AGENT.into()),
                (
                    "accept".into(),
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into(),
                ),
                ("accept-language".into(), "en-US,en;q=0.9".into()),
                (
                    "cookie".into(),
                    "session=0123456789abcdef; theme=dark".into(),
                ),
            ],
            body: Vec::new(),
            blocked: false,
        },
        Scenario {
            name: "post_json".into(),
            method: "POST".into(),
            uri: "/api/orders".into(),
            headers: vec![
                ("host".into(), "app.test".into()),
                ("content-type".into(), "application/json".into()),
                ("content-length".into(), json.len().to_string()),
            ],
            body: json,
            blocked: false,
        },
        Scenario {
            name: "post_form".into(),
            method: "POST".into(),
            uri: "/login".into(),
            headers: vec![
                ("host".into(), "app.test".into()),
                (
                    "content-type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("content-length".into(), form.len().to_string()),
            ],
            body: form,
            blocked: false,
        },
        Scenario {
            name: "attack".into(),
            method: "GET".into(),
            uri: "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--".into(),
            headers: vec![("host".into(), "app.test".into())],
            body: Vec::new(),
            blocked: true,
        },
        // An embeddings request of token ids: 4000 values, and as many
        // identical argument names (`input.input`).
        Scenario {
            name: "tokens".into(),
            method: "POST".into(),
            uri: "/api/embed".into(),
            headers: vec![
                ("host".into(), "app.test".into()),
                ("content-type".into(), "application/json".into()),
                ("content-length".into(), tokens.len().to_string()),
            ],
            body: tokens,
            blocked: false,
        },
    ]
    .into_iter()
    .chain(waf_compare())
    .collect()
}

fn repo() -> PathBuf {
    std::env::var_os("WAFI_REPO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")))
}

/// What the gateway generates for scripts/perf/profile's proxy site
/// (wafi-core's security/waf_tuning.rs): the CRS defaults for methods and
/// content types, as the preset of its hosts (`PRESET`), which every
/// scenario's Host is.
const TUNING: &str = r#"SecAction "id:9000100,phase:1,pass,nolog,t:none,tag:'wafi-preset/1',setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|'""#;

/// The rules as the gateway loads them (scripts/perf/profile/gateway.toml.in),
/// with the tuning it generates inserted before the CRS rules.
pub fn load() -> ModSecurity {
    let repo = repo().canonicalize().expect("the repository");
    let r = repo.display();
    let directives = format!(
        "Include \"{r}/crates/wafi-core/waf/engine.conf\"\n\
         SecRequestBodyLimit 1048576\n\
         Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
         Include \"{r}/crates/wafi-modsec/tests/data/llm-api-crs.conf\"\n\
         {TUNING}\n\
         Include \"{r}/third_party/coreruleset/rules/*.conf\"\n"
    );
    ModSecurity::from_string(&directives).expect("load the gateway's rules")
}

/// The preset of the tuned site's hosts.
const PRESET: &str = "1";

/// One request as the gateway's body phase evaluates it (`Waf::check_body`),
/// with its site's preset (`Waf::transaction`).
pub fn inspect(engine: &ModSecurity, s: &Scenario) -> Transaction {
    let mut tx = engine.new_transaction_with_preset(engine.preset(PRESET));
    tx.set_client_addr("127.0.0.1", 40000);
    tx.process_uri(&s.uri, &s.method, "HTTP/1.1").unwrap();
    for (name, value) in &s.headers {
        tx.add_request_header_bytes(name.as_bytes(), value.as_bytes())
            .unwrap();
    }
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.append_request_body(&s.body).unwrap();
        tx.process_request_body().unwrap();
    }
    tx
}

/// What the transaction did, to compare across engine versions.
pub fn outcome(tx: &Transaction) -> String {
    let mut out = format!(
        "intervention={:?}\nrules={:?}\n",
        tx.intervention()
            .map(|i| (i.status, i.rule_ids.clone(), i.log.clone())),
        tx.matched_rules()
    );
    for m in tx.messages() {
        out += &format!(
            "msg {:?} {:?} {:?} {:?}\n",
            m.rule_id, m.msg, m.data, m.severity
        );
    }
    for d in tx.matched_data() {
        out += &format!(
            "data {:?} {:?} {:?} {:?}\n",
            d.rule_id, d.variable, d.value, d.matched_portion
        );
    }
    out
}

/// The gateway's rules and the scenarios, checked.
pub struct Bench {
    engine: ModSecurity,
    scenarios: Vec<Scenario>,
}

impl Bench {
    pub fn new() -> Self {
        let engine = load();
        let only = std::env::var("CRS_TX_ONLY").unwrap_or_default();
        let all = scenarios();
        // A name, or else the names that contain it.
        let exact = all.iter().any(|s| s.name == only);
        let scenarios: Vec<Scenario> = all
            .into_iter()
            .filter(|s| {
                if exact {
                    s.name == only
                } else {
                    s.name.contains(only.as_str())
                }
            })
            .collect();
        for s in &scenarios {
            let tx = inspect(&engine, s);
            assert_eq!(
                tx.intervention().is_some(),
                s.blocked,
                "{}: {}",
                s.name,
                outcome(&tx)
            );
            if let Some(dir) = std::env::var_os("CRS_TX_OUTCOMES") {
                std::fs::write(PathBuf::from(dir).join(&s.name), outcome(&tx)).unwrap();
            }
        }
        Self { engine, scenarios }
    }
}

impl crate::common::Engine for Bench {
    fn names(&self) -> Vec<&str> {
        self.scenarios.iter().map(|s| s.name.as_str()).collect()
    }

    fn run(&self, i: usize, n: u64) -> f64 {
        let s = &self.scenarios[i];
        let start = Instant::now();
        for _ in 0..n {
            drop(black_box(inspect(&self.engine, s)));
        }
        start.elapsed().as_nanos() as f64 / n as f64
    }

    fn allocations(&self, i: usize) -> (u64, u64) {
        crate::common::allocations(|| drop(black_box(inspect(&self.engine, &self.scenarios[i]))))
    }
}
