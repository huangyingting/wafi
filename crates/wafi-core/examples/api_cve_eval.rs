//! What WaFi's API protection (`wafi_core::api`) catches of wafi-datasets'
//! API security proofs of concept (`02_splits/api_security/*.jsonl.zst`,
//! Canonical HTTP v3), by the class of flaw each exploits, under the
//! method of docs/benchmarks/evaluation.md ("API security: what catches
//! the API CVEs"). No rule here knows a CVE.
//!
//! 1. Each record is classed by the flaw its advisory names (the title in
//!    `meta.cve_name`, "Product - Flaw"; the dataset's `graphql` and
//!    `idor_bola` labels first): injection, missing authentication, broken
//!    function-level authorization, ... ([`classify`]).
//! 2. Each request is judged under two deployments, in the gateway's order
//!    (contract-free head checks and the contract's request checks, then
//!    the body's):
//!    - **no contract**: `[sites.<name>.api] mode = "block"` and nothing
//!      else: only the checks that need no contract (`api::generic`);
//!    - **product contract**: the contract an operator documenting the
//!      vulnerable product's API would have, built per CVE by fixed rules
//!      ([`product_contract`]): every endpoint the proof of concept calls is
//!      documented with the parameters and media types it sends (so an
//!      unknown endpoint or schema drift is never credited); an operation
//!      requires authentication when the advisory says the flaw is reaching
//!      it without authentication or authorization, unless it is a public
//!      entry point (login, registration, password reset, ...). On a shared
//!      dispatcher (one script serving many functions by a parameter) the
//!      action called requires it (`x-wafi-selector`) and the others stay
//!      public; one whose selecting parameter the rules do not find is left
//!      open. The gateway verifies
//!      credentials, so the proof of concept's forged or default ones do
//!      not verify. A GraphQL CVE's endpoint gets the GraphQL guard.
//!
//!    `--before` leaves the contract-free checks out (the engine before
//!    they were added).
//! 3. With `--waf <lines>` (the `waf_verdicts` example's output on the same
//!    file), the WAF's verdict per class and the union with each.
//! 4. Real IDOR/BOLA endpoints replayed as multi-ID traversals through
//!    `BolaTracker` (both path-ID and query-ID slots).
//! 5. With `--benign <file>` (repeatable): the share of legitimate requests
//!    the contract-free checks refuse; and per site (Host), a contract
//!    learned from every other request (`Inventory::openapi`) and enforced
//!    on the rest.
//!
//! Usage:
//!   cargo run --release -p wafi-core --example api_cve_eval -- \
//!     --cves $WAFI_DATASETS_DIR/02_splits/api_security/cves_api_security_temporal.jsonl.zst \
//!     [--waf waf_verdicts.jsonl] [--before] \
//!     [--benign $WAFI_DATASETS_DIR/02_splits/val/benign_full.jsonl.zst]... \
//!     [--benign-limit 5000]
//!
//! A `locked_holdout` file, and a record the dataset assigns to
//! `locked_holdout` (its `eval_split`), stops the run (`common/holdout.rs`):
//! `cves_api_security` holds 944 such records, so the CVEs to measure are
//! `cves_api_security_temporal`, and the legitimate requests `val`'s
//! (docs/benchmarks/evaluation.md, "Holdout rule").

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::process::{Child, ChildStdout, Command, Stdio};

use serde::Deserialize;

#[path = "../../wafi-modsec/examples/common/holdout.rs"]
mod holdout;
use wafi_common::json::{Map, Value};
use wafi_core::api::{
    ActorIdentity, ApiConfig, BolaConfig, ContractDeviation, ContractRequest, CustomEndpointSpec,
    CustomParamSpec, DeviationKind, GraphQlGuard, GraphQlSiteConfig, Inventory, Mode, SiteApi,
    Spec, extract_object_access, generic,
};
use wafi_core::security::policy::normalize_path;

#[derive(Debug, Default, Deserialize)]
struct Meta {
    #[serde(default)]
    cve_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiCveRecord {
    id: String,
    group_id: String,
    attack_class: String,
    #[serde(default)]
    is_kev: bool,
    #[serde(default)]
    meta: Meta,
    method: String,
    uri: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default)]
    eval_split: Option<String>,
}

impl ApiCveRecord {
    fn body(&self) -> Vec<u8> {
        match &self.body_b64 {
            Some(b64) => wafi_common::base64::decode(b64.as_bytes()).unwrap_or_default(),
            None => self.body.as_bytes().to_vec(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Deserialize)]
struct BenignRecord {
    method: String,
    uri: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default)]
    eval_split: Option<String>,
}

/// The classes of flaw, in the order [`classify`] tries them, with the
/// phrases and words of an advisory's flaw that name each.
#[rustfmt::skip]
const CLASSES: &[(&str, &[&str], &[&str])] = &[
    ("graphql", &["graphql"], &[]),
    ("injection", &[
        "sql injection", "sqlinjection", "cross-site scripting", "cross site scripting",
        "remote code execution", "command injection", "code injection", "code execution",
        "path traversal", "directory traversal", "local file inclusion", "file read",
        "deserializ", "template injection", "file upload", "arbitrary file",
        "shortcode execution", "smart tag injection", "condition injection",
    ], &["sqli", "xss", "rce", "lfi", "ssti", "xxe"]),
    ("routing_desync", &[
        "path confusion", "trailing slash", "trailing space", "path_info", "middleware",
        "host header", "forwarded header", "header spoofing", "path based", "path suffix",
        "health check path", "unprefixed", "url injection", "reverse proxy header",
        "unsafe equivalence", "login-path", "format mismatch", "client path traversal",
        "eager-loading",
    ], &[]),
    ("ssrf", &[
        "server-side request forgery", "server side request forgery", "dns rebinding",
    ], &["ssrf", "proxy"]),
    ("open_redirect", &["open redirect"], &[]),
    ("rate_quantity", &["enumeration", "brute", "predictable", "batch", "rate limit"], &[]),
    ("forged_credential", &[
        "hardcoded", "hard-coded", "default jwt", "default app_secret", "default secret",
        "default token", "default key", "default credential", "default password",
        "default signing", "empty token", "empty api token", "empty hmac", "blank",
        "guest token", "signature", "webhook", "ipn ", "preshared", "join key",
        "token scope", "challenge token", "oauth state", "impersonation", "authdata",
    ], &["jwt"]),
    ("idor_bola", &[
        "insecure direct object", "cross-tenant", "object pointer", "attachment deletion",
        "revert_to",
    ], &["idor"]),
    ("exposed_resource", &[
        "log file", "debug", "backup", "heap dump", "actuator", "installer", "dev server",
        "phpinfo", "configuration export", "directory listing", "database dump",
        "database export", "metrics api", "tracking file", "maintenance file", "bull board",
        "queue dashboard", "monitor agent",
    ], &["dump"]),
    ("privilege_escalation", &[
        "privilege escalation", "account creation", "account takeover", "admin account",
        "administrator account", "options update", "settings update", "arbitrary data write",
        "arbitrary json", "admin password reset", "superadmin", "super-admin", "superuser",
        "takeover",
    ], &[]),
    ("bfla", &[
        "missing authorization", "broken access control", "authorization bypass",
        "access control", "incorrect authorization", "unauthorized", "authorization",
    ], &[]),
    ("missing_authentication", &[
        "unauthenticated", "missing authentication", "authentication bypass", "anonymous",
        "auth bypass",
    ], &[]),
    ("data_exposure", &[
        "disclosure", "exposure", "leak", "exposed", "enumeration", "memory overread",
        "bleed", "oracle", "inference", "exfiltration",
    ], &[]),
];

/// Classes whose flaw is reaching an operation without the authentication
/// or authorization it needs: the operator's contract requires
/// authentication for it.
const AUTH_CLASSES: &[&str] = &[
    "missing_authentication",
    "bfla",
    "privilege_escalation",
    "idor_bola",
    "forged_credential",
    "routing_desync",
];

/// The class of flaw a record's proof of concept exploits: the dataset's
/// `graphql` and `idor_bola` labels, else the first class whose phrases or
/// words its advisory's flaw names ("Product - Flaw": the product's name
/// is not read), else `other`.
fn classify(rec: &ApiCveRecord) -> &'static str {
    if rec.attack_class == "graphql" {
        return "graphql";
    }
    if rec.attack_class == "idor_bola" {
        return "idor_bola";
    }
    let title = rec.meta.cve_name.as_deref().unwrap_or("");
    let flaw = title
        .split_once(" - ")
        .map_or(title, |(_, f)| f)
        .to_ascii_lowercase();
    let words: BTreeSet<&str> = flaw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    // "X-Foo-Bar header": a named header.
    let names_header =
        flaw.contains("header") && flaw.split_whitespace().any(|w| w.starts_with("x-"));
    for &(class, phrases, class_words) in CLASSES {
        if phrases.iter().any(|p| flaw.contains(p))
            || class_words.iter().any(|w| words.contains(w))
            || (class == "routing_desync" && names_header)
        {
            return class;
        }
    }
    "other"
}

fn split_uri(uri: &str) -> (&str, &str) {
    match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    }
}

fn zstd_lines(path: &str) -> anyhow::Result<(Child, std::io::Lines<BufReader<ChildStdout>>)> {
    let mut child = Command::new("zstdcat")
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()?;
    let reader = BufReader::new(child.stdout.take().unwrap());
    Ok((child, reader.lines()))
}

/// A record's split, for the holdout rule.
trait Split {
    fn split(&self) -> Option<&str>;
}

impl Split for ApiCveRecord {
    fn split(&self) -> Option<&str> {
        self.eval_split.as_deref()
    }
}

impl Split for BenignRecord {
    fn split(&self) -> Option<&str> {
        self.eval_split.as_deref()
    }
}

/// The records of `path` (at most `limit`, 0: all); the run stops on
/// `locked_holdout` data, which is never measured here.
fn read_records<T: serde::de::DeserializeOwned + Split + 'static>(
    path: &str,
    limit: usize,
) -> anyhow::Result<Vec<T>> {
    holdout::check_path(std::path::Path::new(path));
    let (mut child, lines) = zstd_lines(path)?;
    let mut out = Vec::new();
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: T = wafi_common::json::from_str(&line)?;
        holdout::check_record(rec.split(), std::path::Path::new(path));
        out.push(rec);
        if limit != 0 && out.len() >= limit {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(out)
}

/// `--before`: leave out the checks that need no contract (`api::generic`),
/// to measure the engine as it was before they were added.
static BEFORE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn generic_head(query: &str, headers: &[(String, String)]) -> Vec<ContractDeviation> {
    if BEFORE.load(std::sync::atomic::Ordering::Relaxed) {
        return Vec::new();
    }
    generic::check_head(query, headers, &[])
}

fn generic_body(
    method: &str,
    credentials: bool,
    content_type: Option<&str>,
    body: &[u8],
) -> Option<ContractDeviation> {
    if BEFORE.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    generic::check_body(method, credentials, content_type, body)
}

/// The deviations a site in `block` mode refuses.
fn refusing(cfg: &ApiConfig, devs: &[ContractDeviation]) -> Option<DeviationKind> {
    devs.iter()
        .map(|d| d.kind)
        .find(|&k| cfg.action_for(k) == Mode::Block)
}

/// The checks that need no contract, on one request (head, then body).
fn contract_free(
    method: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<ContractDeviation> {
    let mut devs = generic_head(query, headers);
    let credentials = generic::carries_credentials(headers.iter().map(|(k, _)| k.as_str()), query);
    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str());
    devs.extend(generic_body(method, credentials, content_type, body));
    devs
}

/// A path's segments as an OpenAPI template: identifiers (numbers, UUIDs,
/// long hex or tokens, as `api::template` sees them) and segments OpenAPI
/// cannot hold as literals become parameters `p1`, `p2`, ...
fn path_template(path: &str) -> (String, Vec<String>) {
    let generic = wafi_core::api::template(path);
    let mut params = Vec::new();
    let segs: Vec<String> = generic
        .split('/')
        .map(|seg| {
            if seg.starts_with('{') || seg.contains(['{', '}', '#', '?']) {
                params.push(format!("p{}", params.len() + 1));
                format!("{{{}}}", params.last().unwrap())
            } else {
                seg.to_string()
            }
        })
        .collect();
    (segs.join("/"), params)
}

/// A public entry point: an operation clients call before they are
/// authenticated, or that a product serves to everyone (the site's root,
/// sign-in, registration, password recovery, OAuth/SSO, health, static
/// files).
fn is_public_entry(path: &str) -> bool {
    const SEGMENT_WORDS: &[&str] = &[
        "login",
        "logout",
        "signin",
        "sign-in",
        "signup",
        "sign-up",
        "register",
        "registration",
        "lostpassword",
        "forgot",
        "reset",
        "password",
        "recover",
        "oauth",
        "authorize",
        "sso",
        "saml",
        "callback",
        ".well-known",
    ];
    const SEGMENTS: &[&str] = &[
        "token", "session", "sessions", "health", "healthz", "status", "ping", "version",
    ];
    const STATIC: &[&str] = &[
        ".js", ".css", ".png", ".jpg", ".gif", ".svg", ".ico", ".txt", ".woff", ".woff2", ".map",
        ".html", ".htm",
    ];
    let path = path.to_ascii_lowercase();
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/wp-json" {
        return true;
    }
    trimmed
        .split('/')
        .any(|seg| SEGMENTS.contains(&seg) || SEGMENT_WORDS.iter().any(|w| seg.contains(w)))
        || STATIC.iter().any(|ext| trimmed.ends_with(ext))
}

/// The parameters a dispatcher selects by.
const SELECTORS: &[&str] = &[
    "action",
    "rest_route",
    "route",
    "option",
    "task",
    "method",
    "cmd",
    "op",
    "controller",
    "module",
    "function",
    "do",
];

/// A shared dispatcher: one endpoint serving many functions chosen by a
/// parameter (WordPress `admin-ajax.php`, `admin-post.php`, `xmlrpc.php`
/// or `?rest_route=`, a front controller's `?action=`, SOAP, JSON-RPC).
fn is_dispatcher(rec: &ApiCveRecord, path: &str, query: &str, body: &[u8]) -> bool {
    const SCRIPTS: &[&str] = &["admin-ajax.php", "admin-post.php", "xmlrpc.php"];
    let lower = path.to_ascii_lowercase();
    if SCRIPTS.iter().any(|s| lower.ends_with(s))
        || rec.header("soapaction").is_some()
        || body
            .windows(9)
            .any(|w| w.eq_ignore_ascii_case(b"\"jsonrpc\""))
    {
        return true;
    }
    let script = lower.ends_with('/')
        || [".php", ".asp", ".aspx", ".jsp", ".cgi", ".do"]
            .iter()
            .any(|e| lower.ends_with(e));
    let form = std::str::from_utf8(body).unwrap_or("");
    script
        && query.split('&').chain(form.split('&')).any(|pair| {
            let k = pair.split_once('=').map_or(pair, |(k, _)| k);
            SELECTORS.iter().any(|s| k.eq_ignore_ascii_case(s))
        })
}

/// Where a dispatcher's action is and which one `rec` calls: `in`, `name`
/// and the value.
fn selection(rec: &ApiCveRecord, path: &str, query: &str, body: &[u8]) -> Option<[String; 3]> {
    let found = |location: &str, name: &str, value: String| {
        let usable =
            !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control);
        usable.then(|| [location.to_string(), name.to_string(), value])
    };
    if let Some(action) = rec.header("soapaction") {
        return found(
            "header",
            "SOAPAction",
            action.trim().trim_matches('"').into(),
        );
    }
    if let Ok(Value::Object(call)) = wafi_common::json::from_slice(body)
        && call.contains_key("jsonrpc")
    {
        let method = call.get("method")?.as_str()?.to_string();
        return found("json", "/method", method);
    }
    if path.to_ascii_lowercase().ends_with("xmlrpc.php") {
        let text = std::str::from_utf8(body).ok()?;
        let name = text.split_once("<methodName>")?.1.split_once('<')?.0;
        return found("xml-rpc", "", name.into());
    }
    let form = std::str::from_utf8(body).unwrap_or("");
    query
        .split('&')
        .chain(form.split('&'))
        .find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            let k = percent_decode(k);
            SELECTORS
                .contains(&k.as_str())
                .then(|| (k, percent_decode(v)))
        })
        .and_then(|(k, v)| found("query-or-form", &k, v))
}

/// Require authentication for one action of the operation `op`.
fn require_action(op: &mut Map, [location, name, value]: &[String; 3]) {
    let selector = op.entry("x-wafi-selector".to_string()).or_insert_with(|| {
        let mut selector = wafi_common::json!({"in": location, "operations": {},
            "default": {"security": []}});
        if !name.is_empty() {
            selector["name"] = Value::String(name.clone());
        }
        selector
    });
    let same = selector["in"].as_str() == Some(location)
        && selector["name"].as_str().unwrap_or("") == name;
    if let Some(actions) = selector["operations"].as_object_mut()
        && same
        && !actions.keys().any(|k| k.eq_ignore_ascii_case(value))
    {
        actions.insert(
            value.clone(),
            wafi_common::json!({"security": [{"bearerAuth": []}]}),
        );
    }
}

/// The contract of the vulnerable product an operator would have, for one
/// CVE's requests (see the module's documentation), and the GraphQL
/// endpoints to guard.
fn product_contract(class: &str, recs: &[&ApiCveRecord]) -> (Value, Vec<String>) {
    let mut paths: BTreeMap<String, Map> = BTreeMap::new();
    let mut graphql_paths = Vec::new();
    for rec in recs {
        let (raw_path, query) = split_uri(&rec.uri);
        if !raw_path.starts_with('/') {
            continue;
        }
        let path = normalize_path(raw_path);
        if class == "graphql" {
            graphql_paths.push(path.clone());
        }
        let (template, path_params) = path_template(&path);
        let body = rec.body();
        let mut params: Vec<Value> = path_params
            .iter()
            .map(|p| {
                wafi_common::json!({"name": p, "in": "path", "required": true,
                    "schema": {"type": "string"}})
            })
            .collect();
        let mut seen = BTreeSet::new();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let k = pair.split_once('=').map_or(pair, |(k, _)| k);
            let name = percent_decode(k);
            if seen.insert(name.clone()) {
                params.push(wafi_common::json!({"name": name, "in": "query",
                    "schema": {"type": "string"}}));
            }
        }
        let protected = AUTH_CLASSES.contains(&class) && !is_public_entry(&path);
        let dispatcher = is_dispatcher(rec, &path, query, &body);
        let auth = protected && !dispatcher;
        let action = (protected && dispatcher)
            .then(|| selection(rec, &path, query, &body))
            .flatten();
        let mut op = Map::new();
        op.insert("parameters".into(), Value::Array(params));
        op.insert(
            "security".into(),
            if auth {
                wafi_common::json!([{"bearerAuth": []}])
            } else {
                wafi_common::json!([])
            },
        );
        if let Some(ct) = rec.header("content-type")
            && !body.is_empty()
        {
            let media = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let mut content = Map::new();
            content.insert(media, wafi_common::json!({}));
            op.insert(
                "requestBody".into(),
                wafi_common::json!({"content": Value::Object(content)}),
            );
        }
        op.insert(
            "responses".into(),
            wafi_common::json!({"default": {"description": "any"}}),
        );
        let item = paths.entry(template).or_default();
        let method = rec.method.to_ascii_lowercase();
        // The first request of a method on a path describes it; a later one
        // adds its query parameters.
        match item.get_mut(&method) {
            Some(Value::Object(existing)) => {
                if let (Some(Value::Array(have)), Some(Value::Array(more))) = (
                    existing.get("parameters").cloned(),
                    op.get("parameters").cloned(),
                ) {
                    let mut all = have.clone();
                    for p in more {
                        if !have
                            .iter()
                            .any(|h| h["name"] == p["name"] && h["in"] == p["in"])
                        {
                            all.push(p);
                        }
                    }
                    existing.insert("parameters".into(), Value::Array(all));
                }
                if auth {
                    existing.insert("security".into(), wafi_common::json!([{"bearerAuth": []}]));
                }
            }
            _ => {
                item.insert(method.clone(), Value::Object(op));
            }
        }
        if let Some(action) = &action
            && let Some(Value::Object(op)) = item.get_mut(&method)
        {
            require_action(op, action);
        }
    }
    let mut path_map = Map::new();
    for (k, v) in paths {
        path_map.insert(k, Value::Object(v));
    }
    let doc = wafi_common::json!({
        "openapi": "3.0.3",
        "info": {"title": "product", "version": "1"},
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": Value::Object(path_map),
    });
    (doc, graphql_paths)
}

fn percent_decode(s: &str) -> String {
    String::from_utf8_lossy(&wafi_common::percent::decode_form_part(s.as_bytes())).into_owned()
}

/// One deployment's tally: per class, requests and CVEs refused.
#[derive(Default)]
struct Tally {
    by_class: BTreeMap<&'static str, (usize, BTreeSet<String>)>,
    by_kind: BTreeMap<&'static str, usize>,
    refused: BTreeSet<String>,
}

impl Tally {
    fn refuse(&mut self, rec: &ApiCveRecord, class: &'static str, why: &'static str) {
        let e = self.by_class.entry(class).or_default();
        e.0 += 1;
        e.1.insert(rec.group_id.clone());
        *self.by_kind.entry(why).or_default() += 1;
        self.refused.insert(rec.id.clone());
    }
}

fn pct(a: usize, b: usize) -> f64 {
    100.0 * a as f64 / b.max(1) as f64
}

/// Contract-free refusals on legitimate traffic, and the learned contract's
/// (per Host, even requests teach the inventory, odd ones are checked
/// against `Spec::compile(inventory.openapi())`).
fn benign(path: &str, limit: usize) -> anyhow::Result<()> {
    let recs: Vec<BenignRecord> = read_records(path, limit)?;
    let cfg = ApiConfig {
        mode: Mode::Block,
        ..Default::default()
    };
    let mut refused = 0usize;
    let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    for rec in &recs {
        let (_, q) = split_uri(&rec.uri);
        let body = match &rec.body_b64 {
            Some(b64) => wafi_common::base64::decode(b64.as_bytes()).unwrap_or_default(),
            None => rec.body.as_bytes().to_vec(),
        };
        if let Some(kind) = refusing(&cfg, &contract_free(&rec.method, q, &rec.headers, &body)) {
            refused += 1;
            *kinds.entry(kind.as_str()).or_default() += 1;
        }
    }
    println!(
        "Benign {path}\n  contract-free checks refuse : {refused}/{} ({:.3}%) {kinds:?}",
        recs.len(),
        pct(refused, recs.len())
    );

    let mut by_host: BTreeMap<String, Vec<&BenignRecord>> = BTreeMap::new();
    for rec in &recs {
        let host = rec
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map_or_else(String::new, |(_, v)| v.to_ascii_lowercase());
        by_host.entry(host).or_default().push(rec);
    }
    let claims = BTreeMap::new();
    let ip: IpAddr = "198.51.100.7".parse()?;
    let now = 1_700_000_000u64;
    let (mut checked, mut refused) = (0usize, 0usize);
    let mut by_dev: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (host, recs) in &by_host {
        let inv = Inventory::default();
        for rec in recs.iter().step_by(2) {
            let (p, q) = split_uri(&rec.uri);
            inv.record_detailed(
                5000,
                &rec.method,
                p,
                q,
                None,
                &[],
                Some(ip),
                false,
                200,
                now,
            );
        }
        let spec = Spec::compile(&inv.openapi(host))?;
        for rec in recs.iter().skip(1).step_by(2) {
            let (p, q) = split_uri(&rec.uri);
            let req = ContractRequest {
                method: &rec.method,
                path: p,
                query: q,
                headers: &rec.headers,
                principal_id: None,
                principal_scopes: &[],
                principal_auth: None,
                claims: &claims,
                require_verified_principal: false,
                verified_client_cert: false,
            };
            checked += 1;
            if let Err(dev) = spec.check_request(&req) {
                refused += 1;
                *by_dev.entry(dev.kind.as_str()).or_insert(0) += 1;
            }
        }
    }
    println!(
        "  learned contract refuses    : {refused}/{checked} ({:.2}%) over {} sites {by_dev:?}",
        pct(refused, checked),
        by_host.len()
    );
    Ok(())
}

/// IDOR/BOLA CVE endpoints as documented endpoints under `BolaTracker`:
/// each endpoint registered cleanly (`CustomEndpointSpec`), a traversal of
/// 12 object IDs must be caught and a single access must not be.
fn bola_traversal(recs: &[ApiCveRecord]) -> anyhow::Result<(usize, usize, usize)> {
    let ip: IpAddr = "203.0.113.10".parse()?;
    let now = 1_700_000_000u64;
    let mut seen = BTreeSet::new();
    let (mut tested, mut detected, mut benign_fp) = (0usize, 0usize, 0usize);
    for rec in recs
        .iter()
        .filter(|r| r.attack_class == "idor_bola" && seen.insert(r.group_id.clone()))
    {
        let (req_path, req_query) = split_uri(&rec.uri);
        let mut path_tpl_segs: Vec<String> = Vec::new();
        let mut has_path_id = false;
        let mut custom_params = Vec::new();
        for seg in req_path.trim_end_matches('/').split('/').skip(1) {
            if !has_path_id && !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                path_tpl_segs.push("{id}".to_string());
                has_path_id = true;
                custom_params.push(CustomParamSpec {
                    name: "id".to_string(),
                    r#in: "path".to_string(),
                    required: true,
                    r#type: Some("integer".to_string()),
                    ..Default::default()
                });
            } else {
                path_tpl_segs.push(seg.to_string());
            }
        }
        let mut query_id_param: Option<String> = None;
        if !has_path_id {
            for pair in req_query.split('&').filter(|p| !p.is_empty()) {
                if let Some((k, v)) = pair.split_once('=')
                    && !k.is_empty()
                    && !v.is_empty()
                {
                    query_id_param = Some(k.to_string());
                    custom_params.push(CustomParamSpec {
                        name: k.to_string(),
                        r#in: "query".to_string(),
                        required: false,
                        object_id: Some(true),
                        ..Default::default()
                    });
                    break;
                }
            }
        }
        if !has_path_id && query_id_param.is_none() {
            continue;
        }
        tested += 1;
        let path_tpl = format!("/{}", path_tpl_segs.join("/"));
        let mut cfg = ApiConfig {
            mode: Mode::Block,
            bola: Some(BolaConfig {
                mode: Mode::Block,
                sequential_hits: 6,
                distinct_ids: 15,
                adaptive_baseline: false,
                ..Default::default()
            }),
            ..Default::default()
        };
        cfg.endpoints.push(CustomEndpointSpec {
            method: rec.method.clone(),
            path: path_tpl.clone(),
            parameters: custom_params,
            ..Default::default()
        });
        let sa = SiteApi::new(cfg)?;
        let sp = sa.current_spec().unwrap();
        let bola = sa.bola.as_ref().unwrap();
        let at = |id: u64| {
            let p = if has_path_id {
                path_tpl.replace("{id}", &id.to_string())
            } else {
                req_path.to_string()
            };
            let q = query_id_param
                .as_ref()
                .map_or_else(String::new, |qp| format!("{qp}={id}"));
            (p, q)
        };
        let benign_actor = ActorIdentity::resolve(Some("legit-user"), None, &[], ip, None);
        let (p, q) = at(1);
        if let Some(op) = sp.find_operation(&rec.method, &p)
            && let Some(acc) = extract_object_access(&rec.method, &p, &q, &[], Some(&op), None, &[])
            && bola.observe(&benign_actor, &acc, 200, None, now).is_some()
        {
            benign_fp += 1;
        }
        let evil_actor = ActorIdentity::resolve(Some("attacker"), None, &[], ip, None);
        let caught = (1u64..=12).any(|id| {
            let (p, q) = at(id);
            sp.find_operation(&rec.method, &p).is_some_and(|op| {
                extract_object_access(&rec.method, &p, &q, &[], Some(&op), None, &[])
                    .is_some_and(|acc| bola.observe(&evil_actor, &acc, 200, None, now).is_some())
            })
        });
        detected += usize::from(caught);
    }
    Ok((tested, detected, benign_fp))
}

fn main() -> anyhow::Result<()> {
    let mut cves: Option<String> = None;
    let mut waf: Option<String> = None;
    let mut benign_files: Vec<String> = Vec::new();
    let mut benign_limit = 0usize;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--cves" => cves = args.next(),
            "--waf" => waf = args.next(),
            "--before" => BEFORE.store(true, std::sync::atomic::Ordering::Relaxed),
            "--benign" => benign_files.extend(args.next()),
            "--benign-limit" => {
                benign_limit = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| anyhow::anyhow!("--benign-limit needs a number"))?;
            }
            _ => anyhow::bail!(
                "usage: api_cve_eval --cves <cves.jsonl.zst> [--waf <waf_verdicts.jsonl>] [--before] [--benign <benign.jsonl.zst>]... [--benign-limit N]"
            ),
        }
    }
    let path = cves.ok_or_else(|| anyhow::anyhow!("--cves <cves.jsonl.zst> is required"))?;
    let recs: Vec<ApiCveRecord> = read_records(&path, 0)?;
    let waf: Option<BTreeMap<String, bool>> = match &waf {
        Some(file) => {
            #[derive(Deserialize)]
            struct Line {
                id: String,
                refused: bool,
            }
            let mut m = BTreeMap::new();
            for line in std::fs::read_to_string(file)?.lines() {
                if !line.trim().is_empty() {
                    let l: Line = wafi_common::json::from_str(line)?;
                    m.insert(l.id, l.refused);
                }
            }
            Some(m)
        }
        None => None,
    };

    let classes: Vec<&'static str> = recs.iter().map(classify).collect();
    let block = ApiConfig {
        mode: Mode::Block,
        ..Default::default()
    };
    let claims = BTreeMap::new();

    // No contract: the contract-free checks alone.
    let mut none = Tally::default();
    for (rec, &class) in recs.iter().zip(&classes) {
        let (_, query) = split_uri(&rec.uri);
        if let Some(kind) = refusing(
            &block,
            &contract_free(&rec.method, query, &rec.headers, &rec.body()),
        ) {
            none.refuse(rec, class, kind.as_str());
        }
    }

    // The product's contract, per CVE.
    let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, rec) in recs.iter().enumerate() {
        groups.entry(&rec.group_id).or_default().push(i);
    }
    let mut product = Tally::default();
    let mut not_evaluable = 0usize;
    let mut auth_required = 0usize;
    // Requests of the authentication classes the contract leaves public,
    // by why.
    let mut left_public: BTreeMap<&'static str, (usize, BTreeSet<String>)> = BTreeMap::new();
    for idxs in groups.values() {
        let class = classes[idxs[0]];
        let group: Vec<&ApiCveRecord> = idxs.iter().map(|&i| &recs[i]).collect();
        let (doc, graphql_paths) = product_contract(class, &group);
        let spec = Spec::compile(&doc)?;
        let guard = if graphql_paths.is_empty() {
            None
        } else {
            Some(GraphQlGuard::compile(GraphQlSiteConfig {
                paths: graphql_paths,
                mode: Mode::Block,
                ..Default::default()
            })?)
        };
        for rec in group {
            let (raw_path, query) = split_uri(&rec.uri);
            if !raw_path.starts_with('/') {
                // Not an origin-form request target: the HTTP parser's.
                not_evaluable += 1;
                continue;
            }
            let path = normalize_path(raw_path);
            let body = rec.body();
            let mut devs = generic_head(query, &rec.headers);
            let reading = spec
                .selector(&rec.method, &path)
                .map(|s| s.read(query, &rec.headers, &body));
            let outcome = spec.evaluate_request_read(
                &ContractRequest {
                    method: &rec.method,
                    path: &path,
                    query,
                    headers: &rec.headers,
                    principal_id: None,
                    principal_scopes: &[],
                    principal_auth: None,
                    claims: &claims,
                    require_verified_principal: true,
                    verified_client_cert: false,
                },
                reading.as_ref(),
            );
            if outcome
                .matched
                .as_ref()
                .is_some_and(|m| m.operation.auth != wafi_core::api::AuthContract::Public)
            {
                auth_required += 1;
            }
            devs.extend(outcome.deviations);
            if refusing(&block, &devs).is_none() {
                let content_type = rec.header("content-type");
                if let Some(m) = &outcome.matched
                    && (m.operation.body.is_some()
                        || !m.operation.body_content_types.is_empty()
                        || !m.operation.takes_body())
                {
                    devs.extend(m.operation.evaluate_body_contract(
                        content_type,
                        &body,
                        &m.path_values,
                        &m.query_values,
                    ));
                }
                let credentials = generic::carries_credentials(
                    rec.headers.iter().map(|(k, _)| k.as_str()),
                    query,
                );
                devs.extend(generic_body(&rec.method, credentials, content_type, &body));
            }
            let refused = refusing(&block, &devs);
            if refused.is_none() && AUTH_CLASSES.contains(&class) {
                let why = if is_dispatcher(rec, &path, query, &body) {
                    "shared dispatcher"
                } else if is_public_entry(&path) {
                    "public entry point"
                } else {
                    "other"
                };
                let e = left_public.entry(why).or_default();
                e.0 += 1;
                e.1.insert(rec.group_id.clone());
            }
            if let Some(kind) = refused {
                if std::env::var_os("API_CVE_EVAL_DEBUG").is_some() {
                    for d in devs.iter().filter(|d| d.kind == kind) {
                        eprintln!(
                            "{} {class} {} {}: {}",
                            rec.id, rec.method, rec.uri, d.reason
                        );
                    }
                }
                product.refuse(rec, class, kind.as_str());
            } else if let Some(g) = &guard
                && g.matches_path(&path)
                && let Err(refusal) =
                    g.inspect(&rec.method, query, rec.header("content-type"), &body)
            {
                let _ = refusal;
                product.refuse(rec, class, "graphql_guard");
            }
        }
    }

    // The table.
    let mut totals: BTreeMap<&'static str, (usize, BTreeSet<&str>)> = BTreeMap::new();
    for (rec, &class) in recs.iter().zip(&classes) {
        let e = totals.entry(class).or_default();
        e.0 += 1;
        e.1.insert(&rec.group_id);
    }
    let waf_refused =
        |rec: &ApiCveRecord| waf.as_ref().is_some_and(|m| m.get(&rec.id) == Some(&true));
    println!("=== API security CVEs by class of flaw ({path}) ===");
    println!(
        "{:24} {:>9} {:>6} | {:>7} {:>7} {:>7} {:>9} {:>9}   (share of requests; WAF needs --waf)",
        "class", "requests", "CVEs", "WAF", "no ctr", "product", "WAF+none", "WAF+prod"
    );
    let mut order: Vec<(&&'static str, &(usize, BTreeSet<&str>))> = totals.iter().collect();
    order.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
    let mut sum = [0usize; 6];
    let row =
        |name: &str, n: usize, cves: usize, w: usize, a: usize, b: usize, wa: usize, wb: usize| {
            println!(
                "{name:24} {n:>9} {cves:>6} | {:>6.1}% {:>6.1}% {:>6.1}% {:>8.1}% {:>8.1}%",
                pct(w, n),
                pct(a, n),
                pct(b, n),
                pct(wa, n),
                pct(wb, n)
            );
        };
    for (class, (n, cves)) in order {
        let in_class = recs.iter().zip(&classes).filter(|(_, c)| *c == class);
        let (mut w, mut a, mut b, mut wa, mut wb) = (0, 0, 0, 0, 0);
        for (rec, _) in in_class {
            let (rw, ra, rb) = (
                waf_refused(rec),
                none.refused.contains(&rec.id),
                product.refused.contains(&rec.id),
            );
            w += usize::from(rw);
            a += usize::from(ra);
            b += usize::from(rb);
            wa += usize::from(rw || ra);
            wb += usize::from(rw || rb);
        }
        row(class, *n, cves.len(), w, a, b, wa, wb);
        for (s, v) in sum.iter_mut().zip([*n, w, a, b, wa, wb]) {
            *s += v;
        }
    }
    let all_cves: BTreeSet<&str> = recs.iter().map(|r| r.group_id.as_str()).collect();
    row(
        "all",
        sum[0],
        all_cves.len(),
        sum[1],
        sum[2],
        sum[3],
        sum[4],
        sum[5],
    );
    let cve_caught = |pred: &dyn Fn(&ApiCveRecord) -> bool| {
        recs.iter()
            .filter(|r| pred(r))
            .map(|r| r.group_id.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };
    println!(
        "CVEs with a request refused: WAF {} | no contract {} | product contract {} | WAF+product {} (of {})",
        cve_caught(&|r| waf_refused(r)),
        cve_caught(&|r| none.refused.contains(&r.id)),
        cve_caught(&|r| product.refused.contains(&r.id)),
        cve_caught(&|r| waf_refused(r) || product.refused.contains(&r.id)),
        all_cves.len()
    );
    let kev: Vec<&ApiCveRecord> = recs.iter().filter(|r| r.is_kev).collect();
    println!(
        "In CISA's KEV catalogue: {} requests, product contract refuses {}",
        kev.len(),
        kev.iter()
            .filter(|r| product.refused.contains(&r.id))
            .count()
    );
    println!("No contract, by kind     : {:?}", none.by_kind);
    println!("Product contract, by kind: {:?}", product.by_kind);
    println!(
        "Product contract: {auth_required} requests reach an operation requiring authentication; {not_evaluable} not evaluable (request target not a path)"
    );
    for (why, (n, cves)) in &left_public {
        println!(
            "  passed, of the authentication classes: {n} requests ({} CVEs) to a {why}",
            cves.len()
        );
    }

    let (tested, detected, fp) = bola_traversal(&recs)?;
    println!(
        "IDOR/BOLA traversal: {detected}/{tested} ({:.2}%) detected on documented CVE endpoints | single-ID false positives: {fp}/{tested}",
        pct(detected, tested)
    );
    for file in &benign_files {
        benign(file, benign_limit)?;
    }
    assert_eq!(fp, 0);
    assert_eq!(detected, tested);
    Ok(())
}
