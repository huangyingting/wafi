//! Profiles and their attachments (#175): how a request is protected, by
//! the site and route the router resolved for it ([`ScopeKey`]).
//!
//! The policy names **profiles** (`[profiles.<name>]`), sets of
//! capabilities: the WAF (`waf`), API protection (`api`), LLM protection
//! (`llm`), deep inspection (`inspect_responses`, `response_limit_bytes`,
//! `response_types`, `scan_uploads`, `websocket`) and the script inventory
//! (`client_scripts`). Built-in ones serve each
//! handler kind ([`BUILTIN`]). **Attachments** apply them: `[defaults]` to
//! every request, `[sites.<name>]` to a site (by its `name` in
//! gateway.toml), `[sites.<name>.routes."<path>"]` to one of its routes
//! (by its `path`), each naming a `profile` and overriding its keys.
//!
//! A scope's settings are layers merged in order, a later one winning: the
//! built-in profile of the scope's kind, then each attachment from the
//! least to the most specific (`[defaults]`, the site, the route), each as
//! its profile (after the profiles that one is based on) then its own keys.
//! Scalars and lists replace what came before, except the lists that
//! append ([`APPENDED`]: disabled rules, exclusions, LLM patterns, API
//! endpoints). The `[floor]` holds for every scope: a policy that would go
//! below it anywhere is refused, as is one naming a site, route or profile
//! that does not exist.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, bail, ensure};
use serde::Deserialize;

use crate::config::{Config, SiteKind};
use crate::mode::Mode;
use crate::scope::ScopeKey;

/// The profiles every policy has, by name: `web` for proxy sites and routes,
/// `static` for files, `llm` for the LLM API; `grpc` and `graphql` for the
/// endpoints of those protocols, named where they are wanted. A profile of
/// the policy may start from one (`profile = "static"`) but not take its
/// name.
pub const BUILTIN: &[(&str, &str)] = &[
    // Everything on: the CRS's classes and the semantic rules, blocking
    // where the scope's `waf.mode` does.
    ("web", ""),
    // Files: no bodies, no application behind them. The CRS's protocol
    // rules and its path traversal and file name rules (LFI); the semantic
    // rules read the URI, headers, query and cookies.
    (
        "static",
        "waf = { crs = { classes = [\"protocol\", \"lfi\"] } }\n",
    ),
    // The LLM API: prompts are free text, so the injection rules and the
    // semantic rules leave the completion, embedding and Responses inputs to
    // the LLM guard (the WAF's LLM relaxation, from the kind); the guard looks
    // for injection, personal data and credentials in prompts. Completions
    // are not scanned by default: scanning a stream holds its tokens back for
    // a window (an attachment turns `output` on).
    (
        "llm",
        "[llm]\n\
         input = { pii = \"detect\", secrets = \"detect\", injection = \"detect\" }\n",
    ),
    // Protocol endpoints whose values a guard of the site's `api` extracts
    // (`api.grpc`, `api.graphql`): the CRS's protocol rules; the semantic
    // rules read the values the guard extracts.
    ("grpc", "waf = { crs = { classes = [\"protocol\"] } }\n"),
    ("graphql", "waf = { crs = { classes = [\"protocol\"] } }\n"),
];

/// The built-in profile of a handler kind.
pub fn builtin_for(kind: &str) -> &'static str {
    match kind {
        SiteKind::STATIC => "static",
        "llm" => "llm",
        _ => "web",
    }
}

/// The lists that append across layers (the others replace).
pub const APPENDED: &[&str] = &[
    "waf.disable_rules",
    "waf.exclusions",
    "waf.rule_actions",
    "llm.patterns",
    "api.endpoints",
];

/// A profile, or the keys an attachment sets.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    /// The profile applied before this layer's own keys (a profile's: the
    /// one it is based on).
    pub profile: Option<String>,
    pub waf: Option<toml::Table>,
    /// API protection (the site's contract, discovery, BOLA, sensitive
    /// data, GraphQL and gRPC): per site, its state being the site's.
    pub api: Option<toml::Table>,
    /// LLM protection, for the scopes the LLM API serves.
    pub llm: Option<toml::Table>,
    pub inspect_responses: Option<bool>,
    pub response_leaks: Option<Mode>,
    pub response_leak_bytes: Option<usize>,
    pub response_limit_bytes: Option<usize>,
    pub response_types: Option<Vec<String>>,
    pub scan_uploads: Option<bool>,
    pub websocket: Option<toml::Table>,
    /// The script inventory (`client_scripts`, #79), for web scopes.
    pub client_scripts: Option<toml::Table>,
}

/// `[sites.<name>]`: the site's attachment and its routes'.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteAttachment {
    pub profile: Option<String>,
    pub waf: Option<toml::Table>,
    pub api: Option<toml::Table>,
    pub llm: Option<toml::Table>,
    pub inspect_responses: Option<bool>,
    pub response_leaks: Option<Mode>,
    pub response_leak_bytes: Option<usize>,
    pub response_limit_bytes: Option<usize>,
    pub response_types: Option<Vec<String>>,
    pub scan_uploads: Option<bool>,
    pub websocket: Option<toml::Table>,
    pub client_scripts: Option<toml::Table>,
    /// Login endpoints (`super::logins`), per site.
    #[serde(default)]
    pub logins: Vec<super::logins::LoginConfig>,
    /// By the route's `path` in gateway.toml.
    #[serde(default)]
    pub routes: BTreeMap<String, Layer>,
}

impl SiteAttachment {
    pub fn layer(&self) -> Layer {
        Layer {
            profile: self.profile.clone(),
            waf: self.waf.clone(),
            api: self.api.clone(),
            llm: self.llm.clone(),
            inspect_responses: self.inspect_responses,
            response_leaks: self.response_leaks,
            response_leak_bytes: self.response_leak_bytes,
            response_limit_bytes: self.response_limit_bytes,
            response_types: self.response_types.clone(),
            scan_uploads: self.scan_uploads,
            websocket: self.websocket.clone(),
            client_scripts: self.client_scripts.clone(),
        }
    }
}

/// The keys of deep inspection.
const INSPECTION: &[&str] = &[
    "inspect_responses",
    "response_leaks",
    "response_leak_bytes",
    "response_limit_bytes",
    "response_types",
    "scan_uploads",
    "websocket",
];

impl Layer {
    /// Its capabilities as TOML, to merge.
    fn table(&self) -> toml::Table {
        let mut t = toml::Table::new();
        let mut put = |key: &str, value: Option<toml::Value>| {
            if let Some(value) = value {
                t.insert(key.into(), value);
            }
        };
        put("waf", self.waf.clone().map(toml::Value::Table));
        put("api", self.api.clone().map(toml::Value::Table));
        put("llm", self.llm.clone().map(toml::Value::Table));
        put(
            "inspect_responses",
            self.inspect_responses.map(toml::Value::Boolean),
        );
        put(
            "response_leaks",
            self.response_leaks
                .map(|m| toml::Value::String(m.as_str().into())),
        );
        put(
            "response_leak_bytes",
            self.response_leak_bytes
                .map(|n| toml::Value::Integer(n as i64)),
        );
        put(
            "response_limit_bytes",
            self.response_limit_bytes
                .map(|n| toml::Value::Integer(n as i64)),
        );
        put(
            "response_types",
            self.response_types.as_ref().map(|types| {
                toml::Value::Array(types.iter().cloned().map(toml::Value::String).collect())
            }),
        );
        put("scan_uploads", self.scan_uploads.map(toml::Value::Boolean));
        put("websocket", self.websocket.clone().map(toml::Value::Table));
        put(
            "client_scripts",
            self.client_scripts.clone().map(toml::Value::Table),
        );
        t
    }

    fn sets_inspection(&self) -> bool {
        self.inspect_responses.is_some()
            || self.response_leaks.is_some()
            || self.response_leak_bytes.is_some()
            || self.response_limit_bytes.is_some()
            || self.response_types.is_some()
            || self.scan_uploads.is_some()
            || self.websocket.is_some()
            || self.client_scripts.is_some()
    }

    /// Its keys, typed: what each would be refused for, refused here, where
    /// it is written.
    fn check(&self, at: &str) -> anyhow::Result<()> {
        if let Some(waf) = &self.waf {
            let waf: WafLayer = toml::Value::Table(waf.clone())
                .try_into()
                .with_context(|| format!("{at}.waf"))?;
            waf.check().with_context(|| format!("{at}.waf"))?;
        }
        if let Some(api) = &self.api {
            toml::Value::Table(api.clone())
                .try_into::<crate::api::ApiConfig>()
                .with_context(|| format!("{at}.api"))?;
        }
        if let Some(ws) = &self.websocket {
            toml::Value::Table(ws.clone())
                .try_into::<super::policy::WebSocketInspection>()
                .with_context(|| format!("{at}.websocket"))?;
        }
        if let Some(scripts) = &self.client_scripts {
            toml::Value::Table(scripts.clone())
                .try_into::<super::client_scripts::ClientScripts>()
                .with_context(|| format!("{at}.client_scripts"))?;
        }
        Ok(())
    }
}

/// The WAF settings of a layer, all optional.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WafLayer {
    /// `off` (not evaluated), `detect` (recorded, never refused; the
    /// default) or `block`.
    pub mode: Option<Mode>,
    /// The OWASP CRS (when gateway.toml loads it).
    pub crs: Option<CrsLayer>,
    /// The semantic rules (when gateway.toml loads them).
    pub semantic: Option<SemanticLayer>,
    /// CRS paranoia level 1-4.
    pub paranoia: Option<u8>,
    /// Inbound anomaly score that blocks (CRS default 5).
    pub anomaly_threshold: Option<u32>,
    /// Rule IDs or ranges ("942100" or "942100-942999") to turn off.
    #[serde(default)]
    pub disable_rules: Vec<String>,
    /// Stop rules from inspecting specific variables.
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
    /// What a match of some rules does instead of what they say.
    #[serde(default)]
    pub rule_actions: Vec<RuleActionSpec>,
    /// Replaces the allowed methods (e.g. ["GET", "POST", "PUT"]).
    pub allowed_methods: Option<Vec<String>>,
    /// Replaces the allowed request content types.
    pub allowed_content_types: Option<Vec<String>>,
    /// The file types uploads may have.
    pub uploads: Option<UploadsLayer>,
    /// The request body here is a file's bytes: a body whose declared type
    /// the WAF does not parse (or none declared) is not read.
    pub raw_body: Option<bool>,
}

/// `waf.uploads`: absent, any file type is accepted.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UploadsLayer {
    /// `off`, `detect` (recorded, never refused) or `block` (the default).
    pub mode: Option<Mode>,
    /// The extensions accepted, without the dot, in any case; `[]` accepts
    /// no file.
    pub extensions: Option<Vec<String>>,
}

impl WafLayer {
    fn check(&self) -> anyhow::Result<()> {
        if let Some(p) = self.paranoia {
            ensure!((1..=4).contains(&p), "paranoia must be 1-4");
        }
        if let Some(t) = self.anomaly_threshold {
            ensure!(t >= 1, "anomaly_threshold must be positive");
        }
        for spec in &self.rule_actions {
            ensure!(
                !spec.rules.is_empty() || !spec.tags.is_empty(),
                "a rule_actions entry needs rules or tags"
            );
            for rule in &spec.rules {
                let Some((lo, hi)) = id_range(rule) else {
                    bail!("rule_actions: {rule:?} is not a rule ID or ID range");
                };
                ensure!(
                    spec.action == ActionKind::Block
                        || !BOOKKEEPING.iter().any(|&(a, b)| lo <= b && a <= hi),
                    "rule_actions: {rule} holds the CRS's setup or blocking rules; \
                     log and challenge are for detection rules"
                );
            }
        }
        for ext in self
            .uploads
            .iter()
            .flat_map(|u| u.extensions.iter().flatten())
        {
            ensure!(
                (1..=16).contains(&ext.len())
                    && ext
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                "uploads.extensions: {ext:?} is not an extension (1-16 letters, digits, - or _, \
                 without the dot: the last one is judged, so tar.gz is \"gz\")"
            );
        }
        Ok(())
    }
}

/// The CRS's initialization, blocking and reporting rules: no `log` or
/// `challenge` rule action takes them.
const BOOKKEEPING: &[(u32, u32)] = &[
    (900_000, 910_999),
    (949_000, 949_999),
    (959_000, 959_999),
    (980_000, 999_999),
];

/// One `waf.rule_actions` entry: rules by ID or range, detection rules by
/// tag. A rule named by ID takes the ID's action over a tag's; else the
/// strictest of several (`block`, `challenge`, `log`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuleActionSpec {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub action: ActionKind,
}

/// What a `waf.rule_actions` rule does when it matches.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum ActionKind {
    /// Recorded; adds nothing to the anomaly score and refuses nothing.
    Log,
    /// As `log`, and the client must pass the browser challenge.
    Challenge,
    /// Refuses at once, whatever the anomaly score.
    Block,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Challenge => "challenge",
            Self::Block => "block",
        }
    }
}

/// `waf.crs`. (The way the CRS and the semantic rules decide together will
/// be a key here.)
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CrsLayer {
    /// `off`, `detect` (its anomaly score is recorded, never refused) or
    /// `block` (the default).
    pub mode: Option<Mode>,
    /// The classes of request rules run; all when absent.
    pub classes: Option<Vec<CrsClass>>,
}

/// `waf.semantic`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SemanticLayer {
    /// `off`, `detect` (findings recorded, never refused) or `block` (the
    /// default).
    pub mode: Option<Mode>,
    /// The least confidence tier a finding refuses at in `block`
    /// (#114): `medium` (the default) or `high`, lower findings recorded.
    pub block_at: Option<BlockAt>,
}

/// `waf.semantic.block_at`, ordered by how much it lets through.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum BlockAt {
    /// Every finding the rules report (Medium and High) refuses.
    #[default]
    Medium,
    /// Only High findings refuse; Medium ones are recorded. An inspection
    /// that hit a budget still refuses.
    High,
}

impl BlockAt {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// A CRS exclusion. Paths are routes' (#175): an exclusion for some paths
/// is set on the route that serves them.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    /// Rule IDs (single IDs, not ranges).
    #[serde(default)]
    pub rules: Vec<String>,
    /// CRS tags, e.g. `attack-xss`, `attack-sqli`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// A ModSecurity target such as `ARGS:password` or `REQUEST_COOKIES:session`.
    pub target: String,
    /// Only for requests with one of these methods; any when empty.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Only for clients at these addresses or CIDRs; any when empty.
    #[serde(default)]
    pub ips: Vec<String>,
}

/// The CRS's request rules by class: its rule files.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum CrsClass {
    /// Methods (911), protocol enforcement (920) and protocol attacks (921).
    Protocol,
    /// Scanner detection (913).
    Scanner,
    /// Multipart attacks (922).
    Multipart,
    /// Local file inclusion, path traversal (930).
    Lfi,
    /// Remote file inclusion (931).
    Rfi,
    /// Remote command execution (932).
    Rce,
    /// PHP injection (933).
    Php,
    /// Generic injection: Node.js, SSRF, SSTI, ... (934).
    Generic,
    /// Cross-site scripting (941).
    Xss,
    /// SQL injection (942).
    Sqli,
    /// Session fixation (943).
    Fixation,
    /// Java (944).
    Java,
}

impl CrsClass {
    pub const ALL: [CrsClass; 12] = [
        CrsClass::Protocol,
        CrsClass::Scanner,
        CrsClass::Multipart,
        CrsClass::Lfi,
        CrsClass::Rfi,
        CrsClass::Rce,
        CrsClass::Php,
        CrsClass::Generic,
        CrsClass::Xss,
        CrsClass::Sqli,
        CrsClass::Fixation,
        CrsClass::Java,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CrsClass::Protocol => "protocol",
            CrsClass::Scanner => "scanner",
            CrsClass::Multipart => "multipart",
            CrsClass::Lfi => "lfi",
            CrsClass::Rfi => "rfi",
            CrsClass::Rce => "rce",
            CrsClass::Php => "php",
            CrsClass::Generic => "generic",
            CrsClass::Xss => "xss",
            CrsClass::Sqli => "sqli",
            CrsClass::Fixation => "fixation",
            CrsClass::Java => "java",
        }
    }

    /// Its rules' IDs.
    pub fn ranges(self) -> &'static [(u32, u32)] {
        match self {
            CrsClass::Protocol => &[(911_000, 911_999), (920_000, 921_999)],
            CrsClass::Scanner => &[(913_000, 913_999)],
            CrsClass::Multipart => &[(922_000, 922_999)],
            CrsClass::Lfi => &[(930_000, 930_999)],
            CrsClass::Rfi => &[(931_000, 931_999)],
            CrsClass::Rce => &[(932_000, 932_999)],
            CrsClass::Php => &[(933_000, 933_999)],
            CrsClass::Generic => &[(934_000, 934_999)],
            CrsClass::Xss => &[(941_000, 941_999)],
            CrsClass::Sqli => &[(942_000, 942_999)],
            CrsClass::Fixation => &[(943_000, 943_999)],
            CrsClass::Java => &[(944_000, 944_999)],
        }
    }

    /// The tag its rules carry.
    pub fn tag(self) -> &'static str {
        match self {
            CrsClass::Protocol => "attack-protocol",
            CrsClass::Scanner => "attack-reputation-scanner",
            CrsClass::Multipart => "attack-multipart-header",
            CrsClass::Lfi => "attack-lfi",
            CrsClass::Rfi => "attack-rfi",
            CrsClass::Rce => "attack-rce",
            CrsClass::Php => "attack-injection-php",
            CrsClass::Generic => "attack-injection-generic",
            CrsClass::Xss => "attack-xss",
            CrsClass::Sqli => "attack-sqli",
            CrsClass::Fixation => "attack-fixation",
            CrsClass::Java => "attack-injection-java",
        }
    }
}

/// `[floor]`: what every scope keeps, whatever its attachments say. Narrow
/// by default (the body-error rules; operators turn CRS rules off and
/// sites' WAF off routinely); a policy raises it.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Floor {
    /// The least `waf.mode` of any scope, and of its `waf.crs.mode` where
    /// the CRS is loaded (default `off`: none).
    #[serde(default = "off")]
    pub mode: Mode,
    /// CRS classes every scope where the WAF runs keeps, where the CRS is
    /// loaded (default none).
    #[serde(default)]
    pub crs_classes: Vec<CrsClass>,
    /// Rules (IDs or ranges) no scope where the WAF runs turns off or
    /// excludes targets from (default the body-error rules,
    /// 200002-200016).
    #[serde(default = "floor_rules")]
    pub rules: Vec<String>,
    /// The largest request body any site accepts (gateway.toml's
    /// `max_body_bytes`, its sites' included).
    pub max_body_bytes: Option<usize>,
    /// Whether an attachment may set `waf.raw_body`. By default it may only
    /// while the floor keeps no CRS classes and no rules beyond the default
    /// ones, which a raw body is not read by.
    pub raw_body: Option<bool>,
    /// The highest `waf.semantic.block_at` of any scope whose semantic rules
    /// block. By default `high` is allowed only while `mode` is below
    /// `block`, as it lets Medium findings through.
    pub block_at: Option<BlockAt>,
    /// Whether the kinds an API contract declares (`x-wafi-kind`, media
    /// types) may lower what the semantic rules find in those fields. By
    /// default they may only while the floor does not require `block` and
    /// keeps none of the semantic rules.
    pub api_kinds: Option<bool>,
    /// The least `response_leaks` of any proxy or static scope (default
    /// `off`: none). While it is on, no scope scans less than the default
    /// window.
    #[serde(default = "off")]
    pub response_leaks: Mode,
}

impl Floor {
    pub(crate) fn relaxes_api_kinds(&self) -> bool {
        self.api_kinds.unwrap_or_else(|| {
            self.mode != Mode::Block
                && !self.rules.iter().any(|spec| {
                    id_range(spec).is_some_and(|(lo, hi)| lo <= 210_099 && hi >= 210_000)
                })
        })
    }
}

impl Default for Floor {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            crs_classes: Vec::new(),
            rules: floor_rules(),
            max_body_bytes: None,
            raw_body: None,
            block_at: None,
            api_kinds: None,
            response_leaks: Mode::Off,
        }
    }
}

fn off() -> Mode {
    Mode::Off
}
/// The semantic rules (semantic.conf): inspection, verdicts and CVE shapes.
const SEMANTIC_RULE_IDS: (u32, u32) = (210_001, 210_033);

/// Whether `tag` reaches semantic rules the floor keeps: their own tags, and
/// the attack classes their findings take.
fn reaches_kept_semantic(tag: &str, protected: &[(u32, u32)]) -> bool {
    (matches!(tag, "wafi-semantic" | "wafi-cve") || wafi_modsec::engine::is_finding_class(tag))
        && protected
            .iter()
            .any(|&(lo, hi)| SEMANTIC_RULE_IDS.0 <= hi && lo <= SEMANTIC_RULE_IDS.1)
}

fn floor_rules() -> Vec<String> {
    vec!["200002-200016".into()]
}

/// `[limits]`: what profiles and counting may cost.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Distinct effective WAF profiles, each an engine preset with its own
    /// prepared rules.
    #[serde(default = "default_presets")]
    pub waf_presets: usize,
    /// Distinct effective LLM protections, each with its own detectors (and
    /// classifier queue).
    #[serde(default = "default_llm_guards")]
    pub llm_guards: usize,
    /// Keys each table of rate limits and event counters keeps; when full,
    /// those used least go first. At least 1000.
    #[serde(default = "default_counter_keys")]
    pub counter_keys: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            waf_presets: default_presets(),
            llm_guards: default_llm_guards(),
            counter_keys: default_counter_keys(),
        }
    }
}

fn default_presets() -> usize {
    64
}
fn default_llm_guards() -> usize {
    8
}
fn default_counter_keys() -> u64 {
    crate::ratelimit::MAX_KEYS
}

/// The effective WAF settings of a scope.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WafProfile {
    pub mode: Mode,
    pub crs: Mode,
    /// `None`: every class.
    pub crs_classes: Option<BTreeSet<CrsClass>>,
    pub semantic: Mode,
    pub block_at: BlockAt,
    pub paranoia: Option<u8>,
    pub anomaly_threshold: Option<u32>,
    pub disable_rules: Vec<String>,
    pub exclusions: Vec<Exclusion>,
    pub rule_actions: Vec<(Vec<String>, Vec<String>, ActionKind)>,
    /// The floor's rules, which `log` and `challenge` leave as they are
    /// (set while `rule_actions` is not empty).
    pub keep_actions: Vec<(u32, u32)>,
    pub allowed_methods: Option<Vec<String>>,
    pub allowed_content_types: Option<Vec<String>>,
    /// `None`: any file type is accepted.
    pub uploads: Option<Uploads>,
    pub raw_body: bool,
}

/// The effective `waf.uploads` of a scope, when it refuses or records.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Uploads {
    /// `detect` or `block`.
    pub mode: Mode,
    /// Lower case, sorted, each once.
    pub extensions: Vec<String>,
}

impl Default for WafProfile {
    /// Nothing set: what a scope without attachments has.
    fn default() -> Self {
        Self::from_layer(WafLayer::default())
    }
}

impl WafProfile {
    fn from_layer(layer: WafLayer) -> Self {
        let crs = layer.crs.unwrap_or_default();
        let semantic = layer.semantic.unwrap_or_default();
        Self {
            mode: layer.mode.unwrap_or(Mode::Detect),
            crs: crs.mode.unwrap_or(Mode::Block),
            crs_classes: crs.classes.map(|c| c.into_iter().collect()),
            semantic: semantic.mode.unwrap_or(Mode::Block),
            block_at: semantic.block_at.unwrap_or_default(),
            paranoia: layer.paranoia,
            anomaly_threshold: layer.anomaly_threshold,
            disable_rules: layer.disable_rules,
            exclusions: layer.exclusions,
            rule_actions: layer
                .rule_actions
                .into_iter()
                .map(|a| (a.rules, a.tags, a.action))
                .collect(),
            keep_actions: Vec::new(),
            allowed_methods: layer.allowed_methods,
            allowed_content_types: layer.allowed_content_types,
            uploads: layer.uploads.and_then(|u| {
                let mode = u.mode.unwrap_or(Mode::Block);
                let extensions: BTreeSet<String> = u
                    .extensions
                    .unwrap_or_default()
                    .iter()
                    .map(|e| e.to_ascii_lowercase())
                    .collect();
                (mode != Mode::Off).then(|| Uploads {
                    mode,
                    extensions: extensions.into_iter().collect(),
                })
            }),
            raw_body: layer.raw_body.unwrap_or(false),
        }
    }

    /// Whether the CRS class runs.
    pub fn runs(&self, class: CrsClass) -> bool {
        self.crs != Mode::Off && self.crs_classes.as_ref().is_none_or(|c| c.contains(&class))
    }
}

/// What the WAF's preset of a scope is made of: its settings and what
/// follows from its handler.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WafScope {
    pub profile: WafProfile,
    /// Served by the LLM API: the prefix its paths are below in the
    /// request (a route with `strip_prefix`: its path; else empty).
    pub llm: Option<String>,
    /// The site forwards gRPC.
    pub grpc: bool,
}

/// One scope, resolved.
#[derive(Clone, Debug)]
pub struct Resolved {
    /// `None`: requests no site takes.
    pub scope: Option<ScopeKey>,
    /// The kind of its handler.
    pub kind: String,
    /// The profile the most specific attachment names, else the built-in
    /// one of the kind.
    pub profile: String,
    /// The merged settings.
    pub table: toml::Table,
    /// Each setting (`waf.mode`, ...): the layers that set it, in order.
    pub sources: BTreeMap<String, Vec<String>>,
    pub waf: WafScope,
    /// API protection (site scopes; a route's is its site's).
    pub api: Option<crate::api::ApiConfig>,
    /// Deep inspection (web scopes).
    pub inspection: Option<super::policy::SiteInspection>,
    /// The script inventory (web scopes).
    pub client_scripts: Option<super::client_scripts::ClientScripts>,
}

impl Resolved {
    /// Where a setting comes from, for messages and `--explain`.
    pub fn source(&self, key: &str) -> String {
        match self.sources.get(key) {
            Some(layers) => layers.join(" + "),
            None => "default".into(),
        }
    }

    pub fn describe(&self) -> String {
        match &self.scope {
            Some(ScopeKey {
                site,
                route: Some(route),
                ..
            }) => format!("site {site}, route {route}"),
            Some(ScopeKey {
                site, route: None, ..
            }) => format!("site {site}"),
            None => "requests no site takes".into(),
        }
    }
}

/// The scopes of a configuration: each site's own and each of its routes',
/// with their handler's kind, whether the site forwards gRPC, and the
/// route's prefix the LLM API takes off.
pub fn scopes(config: &Config) -> Vec<(ScopeKey, String, String, bool, Option<String>)> {
    let product = crate::ext::product();
    let implicit;
    let sites: &[crate::config::Site] = if config.sites.is_empty() && product.implicit_site {
        implicit = [crate::config::Site {
            name: "default".into(),
            kind: SiteKind::new(product.default_kind),
            ..Default::default()
        }];
        &implicit
    } else {
        &config.sites
    };
    let mut out = Vec::new();
    for site in sites {
        let name = site.name.clone();
        let kind = site.kind.resolved().to_string();
        out.push((
            ScopeKey::site(name.as_str()),
            kind.clone(),
            kind.clone(),
            site.grpc,
            None,
        ));
        for route in &site.routes {
            let strip = route
                .strip_prefix
                .then(|| route.path.trim_end_matches('/').to_string());
            out.push((
                ScopeKey::route(name.as_str(), route.path.as_str()),
                route.kind_in(&kind).to_string(),
                kind.clone(),
                site.grpc,
                strip,
            ));
        }
    }
    out
}

fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The layers of `profile`: those it is based on first.
fn profile_chain<'a>(
    name: &str,
    profiles: &'a BTreeMap<String, Layer>,
    builtins: &'a BTreeMap<&'static str, Layer>,
    out: &mut Vec<(String, &'a Layer)>,
) -> anyhow::Result<()> {
    let mut chain: Vec<(String, &Layer)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut next = Some(name.to_string());
    while let Some(name) = next {
        ensure!(!seen.contains(&name), "profile {name} is based on itself");
        seen.push(name.clone());
        let (label, layer) = match profiles.get(&name) {
            Some(layer) => (format!("profile {name}"), layer),
            None => match builtins.get(name.as_str()) {
                Some(layer) => (format!("built-in profile {name}"), layer),
                None => bail!("no profile {name}"),
            },
        };
        next = layer.profile.clone();
        chain.push((label, layer));
    }
    out.extend(chain.into_iter().rev());
    Ok(())
}

/// Merge `layer` into `into`: tables key by key, the [`APPENDED`] lists
/// appended, anything else replaced. Records in `sources` which layer set
/// each setting.
fn merge(
    into: &mut toml::Table,
    layer: &toml::Table,
    path: &str,
    source: &str,
    sources: &mut BTreeMap<String, Vec<String>>,
) {
    for (key, value) in layer {
        let at = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        match value {
            toml::Value::Table(table) => {
                let slot = into
                    .entry(key.clone())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                if !slot.is_table() {
                    *slot = toml::Value::Table(toml::Table::new());
                }
                if let toml::Value::Table(slot) = slot {
                    merge(slot, table, &at, source, sources);
                }
            }
            toml::Value::Array(items) if APPENDED.contains(&at.as_str()) => {
                match into.get_mut(key) {
                    Some(toml::Value::Array(existing)) => existing.extend(items.iter().cloned()),
                    _ => {
                        into.insert(key.clone(), value.clone());
                    }
                }
                sources.entry(at).or_default().push(source.to_string());
            }
            _ => {
                into.insert(key.clone(), value.clone());
                let children = format!("{at}.");
                sources.retain(|k, _| !k.starts_with(&children));
                sources.insert(at, vec![source.to_string()]);
            }
        }
    }
}

/// The policy's profiles and attachments, as the policy file has them.
pub struct Attachments<'a> {
    pub profiles: &'a BTreeMap<String, Layer>,
    pub defaults: &'a Layer,
    pub sites: &'a BTreeMap<String, SiteAttachment>,
    pub floor: &'a Floor,
    pub limits: &'a Limits,
}

/// Every scope of `config` resolved (requests no site takes first),
/// checked against the configuration and the floor.
pub fn resolve(att: &Attachments<'_>, config: &Config) -> anyhow::Result<Vec<Resolved>> {
    let builtins: BTreeMap<&'static str, Layer> = BUILTIN
        .iter()
        .map(|(name, text)| {
            let layer: Layer = toml::from_str(text).expect("built-in profiles parse");
            (*name, layer)
        })
        .collect();
    for (name, layer) in att.profiles {
        ensure!(
            valid_profile_name(name),
            "profiles.{name:?}: profile names use letters, digits, - _ ."
        );
        ensure!(
            !builtins.contains_key(name.as_str()),
            "profiles.{name}: {name} is a built-in profile (start from it with profile = \"{name}\")"
        );
        layer.check(&format!("profiles.{name}"))?;
        let mut chain = Vec::new();
        profile_chain(name, att.profiles, &builtins, &mut chain)
            .with_context(|| format!("profiles.{name}"))?;
    }
    att.defaults.check("defaults")?;
    let scopes = scopes(config);
    // The policy names only sites and routes the configuration has.
    for (site, attachment) in att.sites {
        let at = format!("sites.{site}");
        ensure!(
            scopes
                .iter()
                .any(|(s, ..)| s.route.is_none() && *s.site == **site),
            "{at}: gateway.toml has no site named {site:?}"
        );
        attachment.layer().check(&at)?;
        for (path, route) in &attachment.routes {
            let at = format!("{at}.routes.{path:?}");
            ensure!(
                scopes
                    .iter()
                    .any(|(s, ..)| *s.site == **site && s.route.as_deref() == Some(path.as_str())),
                "{at}: site {site} has no route with path {path:?} in gateway.toml"
            );
            route.check(&at)?;
        }
    }
    // Scopes are written into the WAF's tuning as words.
    for (scope, ..) in &scopes {
        ensure!(
            std::iter::once(&*scope.site)
                .chain(scope.route.as_deref())
                .all(|w| !w.is_empty() && !w.chars().any(|c| c.is_whitespace() || c.is_control())),
            "{}: site names and route paths cannot hold whitespace",
            describe(Some(scope))
        );
    }

    let mut out = Vec::with_capacity(scopes.len() + 1);
    out.push(resolve_one(att, &builtins, None, ("", ""), false, None)?);
    for (scope, kind, site_kind, grpc, strip) in &scopes {
        out.push(resolve_one(
            att,
            &builtins,
            Some(scope),
            (kind, site_kind),
            *grpc,
            strip.clone(),
        )?);
    }
    check_floor(att.floor, config, &out)?;
    let protected = protected_rules(att.floor, config)?;
    for resolved in &mut out {
        if !resolved.waf.profile.rule_actions.is_empty() {
            resolved.waf.profile.keep_actions = protected.clone();
        }
    }
    let presets: std::collections::HashSet<_> = out
        .iter()
        .filter(|r| r.waf.profile.mode != Mode::Off)
        .map(|r| &r.waf)
        .collect();
    ensure!(
        presets.len() <= att.limits.waf_presets.max(1) || config.waf.is_none(),
        "the policy makes {} distinct WAF profiles, more than [limits] waf_presets = {}",
        presets.len(),
        att.limits.waf_presets
    );
    Ok(out)
}

/// Where a layer is attached.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Builtin,
    Defaults,
    Site,
    Route,
}

fn resolve_one(
    att: &Attachments<'_>,
    builtins: &BTreeMap<&'static str, Layer>,
    scope: Option<&ScopeKey>,
    (kind, site_kind): (&str, &str),
    grpc: bool,
    strip: Option<String>,
) -> anyhow::Result<Resolved> {
    // A site's profile is for what serves the site: a route served by
    // another kind of handler (an LLM route of a proxy site) starts from
    // its own kind's built-in profile instead, unless it names one.
    let other_kind = !site_kind.is_empty() && kind != site_kind;
    let kind = if kind.is_empty() {
        SiteKind::PROXY.to_string()
    } else {
        kind.to_string()
    };
    // A tap site mirrors web traffic: it takes the same profiles and deep
    // inspection.
    let web = kind == SiteKind::PROXY || kind == SiteKind::STATIC || kind == SiteKind::TAP;
    let site = scope.and_then(|s| att.sites.get(&*s.site));
    let route = scope
        .and_then(|s| s.route.as_deref())
        .and_then(|r| site.and_then(|site| site.routes.get(r)));
    let site_layer = site.map(SiteAttachment::layer);
    let builtin = builtin_for(&kind);

    // The layers, least specific first.
    let mut layers: Vec<(String, Origin, &Layer)> = vec![(
        format!("built-in profile {builtin} (kind {kind})"),
        Origin::Builtin,
        &builtins[builtin],
    )];
    let mut profile = builtin.to_string();
    let attachments = [
        (
            "[defaults]".to_string(),
            Origin::Defaults,
            Some(att.defaults),
        ),
        (
            scope.map_or(String::new(), |s| format!("[sites.{}]", s.site)),
            Origin::Site,
            site_layer.as_ref(),
        ),
        (
            scope
                .and_then(|s| {
                    Some(format!(
                        "[sites.{}.routes.{:?}]",
                        s.site,
                        s.route.as_deref()?
                    ))
                })
                .unwrap_or_default(),
            Origin::Route,
            route,
        ),
    ];
    for (label, origin, layer) in &attachments {
        let Some(layer) = layer else { continue };
        if let Some(name) = layer
            .profile
            .as_ref()
            .filter(|_| !(other_kind && *origin == Origin::Site))
        {
            let mut chain = Vec::new();
            profile_chain(name, att.profiles, builtins, &mut chain)
                .with_context(|| format!("{label}: profile"))?;
            for (chain_label, chain_layer) in chain {
                layers.push((
                    format!("{chain_label} (named by {label})"),
                    *origin,
                    chain_layer,
                ));
            }
            profile = name.clone();
        }
        layers.push((label.clone(), *origin, layer));
    }

    let mut table = toml::Table::new();
    let mut sources = BTreeMap::new();
    for (label, origin, layer) in &layers {
        // API protection keeps state per site (inventory, BOLA trackers,
        // runtime contract edits): one per site, set where the site is.
        ensure!(
            layer.api.is_none() || *origin == Origin::Site,
            "{}: {label} sets api, which is per site: set it on [sites.<name>] or a profile it names",
            describe(scope)
        );
        merge(&mut table, &layer.table(), "", label, &mut sources);
    }
    // Deep inspection is for what the core serves; a module's scope set
    // with it by its own attachment is a mistake worth saying.
    if !web {
        let (label, own) = match scope.is_some_and(|s| s.route.is_some()) {
            true => ("route", route),
            false => ("site", site_layer.as_ref()),
        };
        ensure!(
            !own.is_some_and(Layer::sets_inspection),
            "{}: deep inspection ({}) applies to proxy and static {label}s, not {kind}",
            describe(scope),
            INSPECTION.join(", ")
        );
    }

    let waf_layer: WafLayer = match table.get("waf") {
        Some(waf) => waf
            .clone()
            .try_into()
            .with_context(|| format!("{}: waf", describe(scope)))?,
        None => WafLayer::default(),
    };
    waf_layer
        .check()
        .with_context(|| format!("{}: waf", describe(scope)))?;
    ensure!(
        waf_layer
            .uploads
            .as_ref()
            .is_none_or(|u| u.mode == Some(Mode::Off) || u.extensions.is_some()),
        "{}: waf.uploads needs extensions (the file types accepted; [] accepts none)",
        describe(scope)
    );
    let waf = WafScope {
        profile: WafProfile::from_layer(waf_layer),
        llm: (!web).then(|| strip.clone().unwrap_or_default()),
        grpc: grpc && web,
    };
    let api = match (table.get("api"), scope) {
        (Some(api), Some(s)) if s.route.is_none() => Some(
            api.clone()
                .try_into::<crate::api::ApiConfig>()
                .with_context(|| format!("{}: api", describe(scope)))?,
        ),
        _ => None,
    };
    let inspection = if web {
        let mut t = toml::Table::new();
        for key in INSPECTION {
            if let Some(v) = table.get(*key) {
                t.insert(key.to_string(), v.clone());
            }
        }
        Some(
            toml::Value::Table(t)
                .try_into::<super::policy::SiteInspection>()
                .with_context(|| describe(scope))?,
        )
    } else {
        None
    };
    let client_scripts = match table.get("client_scripts") {
        Some(t) if web => Some(
            t.clone()
                .try_into::<super::client_scripts::ClientScripts>()
                .with_context(|| format!("{}: client_scripts", describe(scope)))?,
        ),
        _ => None,
    };
    Ok(Resolved {
        scope: scope.cloned(),
        kind,
        profile,
        table,
        sources,
        waf,
        api,
        inspection,
        client_scripts,
    })
}

fn describe(scope: Option<&ScopeKey>) -> String {
    match scope {
        Some(ScopeKey {
            site,
            route: Some(route),
            ..
        }) => format!("site {site}, route {route}"),
        Some(ScopeKey { site, .. }) => format!("site {site}"),
        None => "[defaults]".into(),
    }
}

/// A rule ID or range as numbers.
fn id_range(spec: &str) -> Option<(u32, u32)> {
    match spec.split_once('-') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => spec.parse().ok().map(|n| (n, n)),
    }
}

/// The rules the floor keeps: its `rules`, and its CRS classes' where the
/// CRS is loaded.
fn protected_rules(floor: &Floor, config: &Config) -> anyhow::Result<Vec<(u32, u32)>> {
    let mut protected: Vec<(u32, u32)> = Vec::new();
    for spec in &floor.rules {
        protected.push(
            id_range(spec)
                .with_context(|| format!("floor.rules: {spec:?} is not a rule ID or ID range"))?,
        );
    }
    let crs = config.waf.as_ref().is_some_and(|w| w.crs.is_some());
    if crs {
        for class in &floor.crs_classes {
            protected.extend(class.ranges());
        }
    }
    Ok(protected)
}

/// The floor holds for every scope, or the policy is refused.
fn check_floor(floor: &Floor, config: &Config, scopes: &[Resolved]) -> anyhow::Result<()> {
    let protected = protected_rules(floor, config)?;
    let crs = config.waf.as_ref().is_some_and(|w| w.crs.is_some());
    if let Some(max) = floor.max_body_bytes {
        ensure!(
            config.max_body_bytes <= max,
            "max_body_bytes = {} in gateway.toml is above the floor's {max}",
            config.max_body_bytes
        );
        for site in &config.sites {
            if let Some(limit) = site.max_body_bytes {
                ensure!(
                    limit <= max,
                    "site {}: max_body_bytes = {limit} is above the floor's {max}",
                    site.name
                );
            }
            for route in &site.routes {
                if let Some(limit) = route.max_body_bytes {
                    ensure!(
                        limit <= max,
                        "site {}, route {}: max_body_bytes = {limit} is above the floor's {max}",
                        site.name,
                        route.path
                    );
                }
            }
        }
    }
    // The leak scan needs no WAF.
    if floor.response_leaks.is_on() {
        for r in scopes {
            let Some(i) = &r.inspection else { continue };
            let mode = i.response_leaks.unwrap_or(Mode::Off);
            ensure!(
                mode >= floor.response_leaks,
                "{}: response_leaks = {} ({}) is below the floor's {}",
                r.describe(),
                mode.as_str(),
                r.source("response_leaks"),
                floor.response_leaks.as_str()
            );
            ensure!(
                i.response_leak_bytes >= super::policy::LEAK_WINDOW,
                "{}: response_leak_bytes = {} ({}) is below {}, which the floor's response_leaks keeps",
                r.describe(),
                i.response_leak_bytes,
                r.source("response_leak_bytes"),
                super::policy::LEAK_WINDOW
            );
        }
    }
    if config.waf.is_none() {
        return Ok(());
    }
    for r in scopes {
        let p = &r.waf.profile;
        let at = r.describe();
        ensure!(
            p.mode >= floor.mode,
            "{at}: waf.mode = {} ({}) is below the floor's {}",
            p.mode.as_str(),
            r.source("waf.mode"),
            floor.mode.as_str()
        );
        if p.mode == Mode::Off {
            continue;
        }
        ensure!(
            !p.raw_body
                || floor.raw_body.unwrap_or_else(|| {
                    floor.crs_classes.is_empty() && floor.rules == floor_rules()
                }),
            "{at}: waf.raw_body ({}) leaves bodies unread by rules the floor keeps \
             (allow it with [floor] raw_body = true)",
            r.source("waf.raw_body")
        );
        if config.waf.as_ref().is_some_and(|w| w.semantic) && p.semantic == Mode::Block {
            let most = floor.block_at.unwrap_or(if floor.mode == Mode::Block {
                BlockAt::Medium
            } else {
                BlockAt::High
            });
            ensure!(
                p.block_at <= most,
                "{at}: waf.semantic.block_at = {} ({}) is below the floor \
                 (allow it with [floor] block_at = \"high\")",
                p.block_at.as_str(),
                r.source("waf.semantic.block_at")
            );
        }
        if crs {
            ensure!(
                p.crs >= floor.mode,
                "{at}: waf.crs.mode = {} ({}) is below the floor's {}",
                p.crs.as_str(),
                r.source("waf.crs.mode"),
                floor.mode.as_str()
            );
            for class in &floor.crs_classes {
                ensure!(
                    p.runs(*class),
                    "{at}: the floor's CRS class {} is not run ({})",
                    class.as_str(),
                    r.source("waf.crs.classes")
                );
            }
        }
        for spec in &p.disable_rules {
            let Some((a, b)) = id_range(spec) else {
                continue;
            };
            ensure!(
                !protected.iter().any(|&(lo, hi)| a <= hi && lo <= b),
                "{at}: waf.disable_rules {spec:?} ({}) turns off rules the floor keeps",
                r.source("waf.disable_rules")
            );
        }
        for (rules, tags, action) in &p.rule_actions {
            if *action == ActionKind::Block {
                continue;
            }
            for rule in rules {
                let Some((a, b)) = id_range(rule) else {
                    continue;
                };
                ensure!(
                    !protected.iter().any(|&(lo, hi)| a <= hi && lo <= b),
                    "{at}: waf.rule_actions {} for rule {rule} ({}) weakens a rule the floor keeps",
                    action.as_str(),
                    r.source("waf.rule_actions")
                );
            }
            for tag in tags {
                let kept_crs = crs && floor.crs_classes.iter().any(|c| c.tag() == tag);
                ensure!(
                    !kept_crs && !reaches_kept_semantic(tag, &protected),
                    "{at}: waf.rule_actions {} for tag {tag} ({}) weakens rules the floor keeps",
                    action.as_str(),
                    r.source("waf.rule_actions")
                );
            }
        }
        for Exclusion {
            rules,
            tags,
            target,
            ..
        } in &p.exclusions
        {
            for rule in rules {
                let Some((n, _)) = id_range(rule) else {
                    continue;
                };
                ensure!(
                    !protected.iter().any(|&(lo, hi)| (lo..=hi).contains(&n)),
                    "{at}: the exclusion of {target} from rule {rule} ({}) is below the floor",
                    r.source("waf.exclusions")
                );
            }
            for tag in tags {
                let kept_crs = crs && floor.crs_classes.iter().any(|c| c.tag() == tag);
                ensure!(
                    !kept_crs && !reaches_kept_semantic(tag, &protected),
                    "{at}: the exclusion of {target} from tag {tag} ({}) is below the floor",
                    r.source("waf.exclusions")
                );
            }
        }
    }
    Ok(())
}

/// The lookup of a per-scope setting: the scope's, its site's for a route
/// that has none, else the default's.
pub fn lookup<'a, V>(
    map: &'a std::collections::HashMap<ScopeKey, V>,
    default: &'a V,
    scope: Option<&ScopeKey>,
) -> &'a V {
    let Some(scope) = scope else {
        return default;
    };
    if let Some(v) = map.get(scope) {
        return v;
    }
    if scope.route.is_some()
        && let Some(v) = map.get(&ScopeKey::site(scope.site.clone()))
    {
        return v;
    }
    default
}

/// `--explain`: the effective protection of one scope, each setting with
/// where it comes from.
pub fn explain(resolved: &Resolved, config: &Config, floor: &Floor) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "scope: {} (kind {}, profile {})",
        resolved.describe(),
        resolved.kind,
        resolved.profile
    );
    // The body limit is gateway.toml's: the route's, else the site's.
    if let Some(scope) = &resolved.scope
        && let Some(site) = config.sites.iter().find(|s| s.name == *scope.site)
    {
        let route = site
            .routes
            .iter()
            .find(|r| Some(r.path.as_str()) == scope.route.as_deref());
        let (limit, from) = match (route.and_then(|r| r.max_body_bytes), site.max_body_bytes) {
            (Some(limit), _) => (limit, "the route's"),
            (None, Some(limit)) => (limit, "the site's"),
            (None, None) => (config.max_body_bytes, "gateway.toml's"),
        };
        let _ = writeln!(out, "  max_body_bytes = {limit}    # {from}");
    }
    let p = &resolved.waf.profile;
    let line = |out: &mut String, key: &str, value: String| {
        let _ = writeln!(out, "  {key} = {value}    # {}", resolved.source(key));
    };
    match &config.waf {
        None => {
            let _ = writeln!(out, "  waf: not loaded (gateway.toml has no [waf])");
        }
        Some(w) => {
            line(&mut out, "waf.mode", p.mode.as_str().into());
            if w.crs.is_some() {
                line(&mut out, "waf.crs.mode", p.crs.min(p.mode).as_str().into());
                line(
                    &mut out,
                    "waf.crs.classes",
                    match &p.crs_classes {
                        None => "all".into(),
                        Some(c) => format!(
                            "[{}]",
                            c.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")
                        ),
                    },
                );
            } else {
                let _ = writeln!(out, "  waf.crs: not loaded");
            }
            if w.semantic {
                line(
                    &mut out,
                    "waf.semantic.mode",
                    p.semantic.min(p.mode).as_str().into(),
                );
                if p.block_at != BlockAt::default() {
                    line(
                        &mut out,
                        "waf.semantic.block_at",
                        p.block_at.as_str().into(),
                    );
                }
            } else {
                let _ = writeln!(out, "  waf.semantic: not loaded");
            }
            for (key, value) in [
                ("waf.paranoia", p.paranoia.map(|v| v.to_string())),
                (
                    "waf.anomaly_threshold",
                    p.anomaly_threshold.map(|v| v.to_string()),
                ),
                (
                    "waf.allowed_methods",
                    p.allowed_methods.as_ref().map(|v| format!("{v:?}")),
                ),
                (
                    "waf.allowed_content_types",
                    p.allowed_content_types.as_ref().map(|v| format!("{v:?}")),
                ),
            ] {
                if let Some(value) = value {
                    line(&mut out, key, value);
                }
            }
            if p.raw_body {
                line(&mut out, "waf.raw_body", "true".into());
            }
            if let Some(u) = &p.uploads {
                line(
                    &mut out,
                    "waf.uploads.mode",
                    u.mode.min(p.mode).as_str().into(),
                );
                line(
                    &mut out,
                    "waf.uploads.extensions",
                    format!("{:?}", u.extensions),
                );
            }
            if !p.disable_rules.is_empty() {
                line(
                    &mut out,
                    "waf.disable_rules",
                    format!("{:?}", p.disable_rules),
                );
            }
            for e in &p.exclusions {
                let mut when = String::new();
                if !e.methods.is_empty() {
                    let _ = write!(when, " methods {:?}", e.methods);
                }
                if !e.ips.is_empty() {
                    let _ = write!(when, " ips {:?}", e.ips);
                }
                let _ = writeln!(
                    out,
                    "  waf.exclusions: {} from rules {:?} tags {:?}{when}    # {}",
                    e.target,
                    e.rules,
                    e.tags,
                    resolved.source("waf.exclusions")
                );
            }
            for (rules, tags, action) in &p.rule_actions {
                let _ = writeln!(
                    out,
                    "  waf.rule_actions: {} rules {rules:?} tags {tags:?}    # {}",
                    action.as_str(),
                    resolved.source("waf.rule_actions")
                );
            }
            if let Some(prefix) = &resolved.waf.llm {
                let _ = writeln!(
                    out,
                    "  waf: the LLM API's methods and content types; prompts left to the LLM guard (below {})    # kind {}",
                    if prefix.is_empty() { "/" } else { prefix },
                    resolved.kind
                );
            }
            if resolved.waf.grpc {
                let _ = writeln!(
                    out,
                    "  waf: gRPC's content types allowed    # the site's grpc = true"
                );
            }
        }
    }
    if let Some(api) = &resolved.api {
        line(&mut out, "api.mode", api.mode.as_str().into());
    } else if resolved.scope.as_ref().is_some_and(|s| s.route.is_some()) {
        let _ = writeln!(out, "  api: the site's");
    }
    if let Some(llm) = resolved
        .table
        .get("llm")
        .filter(|_| resolved.waf.llm.is_some())
    {
        let mut flat = Vec::new();
        flatten("llm", llm, &mut flat);
        for (key, value) in flat {
            let _ = writeln!(out, "  {key} = {value}    # {}", source_of(resolved, &key));
        }
    }
    if let Some(c) = &resolved.client_scripts
        && c.mode.is_some_and(Mode::is_on)
    {
        line(&mut out, "client_scripts.mode", "detect".into());
        if let Some(secs) = c.fetch_interval_secs {
            line(
                &mut out,
                "client_scripts.fetch_interval_secs",
                secs.to_string(),
            );
        }
        for (key, names) in [
            ("client_scripts.threat_lists", &c.threat_lists),
            ("client_scripts.threat_hosts", &c.threat_hosts),
        ] {
            if !names.is_empty() {
                line(&mut out, key, format!("{names:?}"));
            }
        }
    }
    if let Some(i) = &resolved.inspection {
        for (key, on) in [
            ("inspect_responses", i.inspect_responses),
            ("scan_uploads", i.scan_uploads),
            ("websocket", i.websocket.is_some()),
        ] {
            if on {
                line(&mut out, key, "true".into());
            }
        }
        if let Some(mode) = i.response_leaks.filter(|m| m.is_on()) {
            line(&mut out, "response_leaks", mode.as_str().into());
            if i.response_leak_bytes != super::policy::LEAK_WINDOW {
                line(
                    &mut out,
                    "response_leak_bytes",
                    i.response_leak_bytes.to_string(),
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "floor: waf.mode >= {}, CRS classes [{}], rules {:?}{}{}",
        floor.mode.as_str(),
        floor
            .crs_classes
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        floor.rules,
        floor
            .max_body_bytes
            .map(|m| format!(", bodies up to {m} bytes"))
            .unwrap_or_default(),
        if floor.response_leaks.is_on() {
            format!(", response_leaks >= {}", floor.response_leaks.as_str())
        } else {
            String::new()
        }
    );
    out
}

/// The source of a leaf setting, or of the nearest table that has one.
fn source_of(resolved: &Resolved, key: &str) -> String {
    let mut key = key;
    loop {
        if resolved.sources.contains_key(key) {
            return resolved.source(key);
        }
        match key.rfind('.') {
            Some(i) => key = &key[..i],
            None => return "default".into(),
        }
    }
}

fn flatten(prefix: &str, value: &toml::Value, out: &mut Vec<(String, String)>) {
    match value {
        toml::Value::Table(t) => {
            for (k, v) in t {
                flatten(&format!("{prefix}.{k}"), v, out);
            }
        }
        other => out.push((prefix.to_string(), other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layers_merge_scalars_replace_and_named_lists_append() {
        let mut table = toml::Table::new();
        let mut sources = BTreeMap::new();
        let a: toml::Table = toml::from_str(
            "[waf]\nmode = \"detect\"\ndisable_rules = [\"1\"]\nallowed_methods = [\"GET\"]\n",
        )
        .unwrap();
        let b: toml::Table = toml::from_str(
            "[waf]\nmode = \"block\"\ndisable_rules = [\"2\"]\nallowed_methods = [\"POST\"]\n",
        )
        .unwrap();
        merge(&mut table, &a, "", "a", &mut sources);
        merge(&mut table, &b, "", "b", &mut sources);
        let waf = table["waf"].as_table().unwrap();
        assert_eq!(waf["mode"].as_str(), Some("block"));
        assert_eq!(
            waf["disable_rules"].as_array().unwrap().len(),
            2,
            "appended"
        );
        assert_eq!(
            waf["allowed_methods"].as_array().unwrap()[0].as_str(),
            Some("POST"),
            "replaced"
        );
        assert_eq!(sources["waf.mode"], ["b"]);
        assert_eq!(sources["waf.disable_rules"], ["a", "b"]);
    }

    #[test]
    fn builtins_parse_and_kinds_take_theirs() {
        for (name, text) in BUILTIN {
            let layer: Layer = toml::from_str(text).unwrap();
            layer.check(name).unwrap();
        }
        assert_eq!(builtin_for("proxy"), "web");
        assert_eq!(builtin_for("static"), "static");
        assert_eq!(builtin_for("llm"), "llm");
        assert_eq!(builtin_for("other"), "web");
    }

    fn config() -> Config {
        Config::parse(
            r#"
            admin_token_file = "/unused"
            [waf]
            crs = "/usr/share/wafi/coreruleset"
            [[sites]]
            name = "app"
            hosts = ["app.example.com"]
            kind = "proxy"
            upstreams = ["http://u"]
              [[sites.routes]]
              path = "/admin/"
              upstreams = ["http://u"]
              [[sites.routes]]
              path = "/ai/"
              kind = "llm"
              strip_prefix = true
            [[sites]]
            name = "files"
            hosts = ["files.example.com"]
            kind = "static"
            root = "/srv"
            "#,
        )
        .unwrap()
    }

    fn compile(text: &str) -> anyhow::Result<super::super::policy::Policy> {
        compile_with(&config(), text)
    }

    fn compile_with(config: &Config, text: &str) -> anyhow::Result<super::super::policy::Policy> {
        let file = super::super::policy::Policy::parse(text)?;
        super::super::policy::Policy::compile(file, &super::super::feeds::Feeds::new(None), config)
    }

    fn resolved(text: &str) -> Vec<Resolved> {
        let file = super::super::policy::Policy::parse(text).unwrap();
        resolve(
            &Attachments {
                profiles: &file.profiles,
                defaults: &file.defaults,
                sites: &file.sites,
                floor: &file.floor,
                limits: &file.limits,
            },
            &config(),
        )
        .unwrap()
    }

    fn of<'a>(all: &'a [Resolved], site: &str, route: Option<&str>) -> &'a Resolved {
        all.iter()
            .find(|r| {
                r.scope
                    .as_ref()
                    .is_some_and(|s| *s.site == *site && s.route.as_deref() == route)
            })
            .unwrap()
    }

    /// The most specific attachment wins: route over site over
    /// `[defaults]`, an attachment's own keys over its profile, a profile
    /// over the one it is based on; lists that append do, across all of
    /// them; each setting knows where it comes from.
    #[test]
    fn the_most_specific_attachment_wins() {
        let text = r#"
            [profiles.base]
            waf = { paranoia = 2, disable_rules = ["942100"] }
            [profiles.admin-strict]
            profile = "base"
            waf = { mode = "block", paranoia = 3, allowed_methods = ["GET"] }

            [defaults]
            waf = { mode = "detect", anomaly_threshold = 7, disable_rules = ["920350"] }

            [sites.app]
            profile = "base"
            waf = { anomaly_threshold = 9, allowed_methods = ["GET", "POST"] }

            [sites.app.routes."/admin/"]
            profile = "admin-strict"
            waf = { disable_rules = ["941100"] }
            "#;
        let all = resolved(text);
        let site = of(&all, "app", None);
        let admin = of(&all, "app", Some("/admin/"));
        assert_eq!(site.profile, "base");
        assert_eq!(admin.profile, "admin-strict");
        let (s, a) = (&site.waf.profile, &admin.waf.profile);
        // Scalars: the most specific layer's.
        assert_eq!((s.mode, a.mode), (Mode::Detect, Mode::Block));
        assert_eq!((s.paranoia, a.paranoia), (Some(2), Some(3)));
        assert_eq!(
            (s.anomaly_threshold, a.anomaly_threshold),
            (Some(9), Some(9))
        );
        // Lists replace...
        assert_eq!(
            s.allowed_methods.as_deref(),
            Some(&["GET".to_string(), "POST".into()][..])
        );
        assert_eq!(a.allowed_methods.as_deref(), Some(&["GET".to_string()][..]));
        // ...except those that append.
        assert_eq!(s.disable_rules, ["920350", "942100"]);
        assert_eq!(a.disable_rules, ["920350", "942100", "942100", "941100"]);
        // Where each comes from.
        assert_eq!(
            admin.source("waf.mode"),
            "profile admin-strict (named by [sites.app.routes.\"/admin/\"])"
        );
        assert_eq!(site.source("waf.anomaly_threshold"), "[sites.app]");
        assert!(
            admin
                .source("waf.disable_rules")
                .starts_with("[defaults] + profile base")
        );
        assert_eq!(site.source("waf.semantic.mode"), "default");
        // Requests no site takes: [defaults] alone.
        let none = all.iter().find(|r| r.scope.is_none()).unwrap();
        assert_eq!(none.waf.profile.anomaly_threshold, Some(7));
        assert_eq!(none.profile, "web");
        // A scope's kind takes its built-in profile: files run the CRS's
        // protocol and LFI classes, the LLM route the LLM API's settings.
        let files = of(&all, "files", None);
        assert_eq!(files.profile, "static");
        assert!(files.waf.profile.runs(CrsClass::Lfi) && !files.waf.profile.runs(CrsClass::Xss));
        let ai = of(&all, "app", Some("/ai/"));
        assert_eq!(
            (ai.profile.as_str(), ai.waf.llm.as_deref()),
            ("llm", Some("/ai"))
        );
        assert_eq!(of(&all, "app", None).waf.llm, None);
        assert!(ai.inspection.is_none() && site.inspection.is_some());

        // The policy compiled: the modes and profiles by scope, a route's
        // site's for a route it does not know.
        let policy = compile(text).unwrap();
        let app = ScopeKey::site("app");
        let admin_key = ScopeKey::route("app", "/admin/");
        assert_eq!(policy.waf_mode(Some(&app)), Mode::Detect);
        assert_eq!(policy.waf_mode(Some(&admin_key)), Mode::Block);
        assert_eq!(
            policy.waf_mode(Some(&ScopeKey::route("app", "/x/"))),
            Mode::Detect
        );
        assert_eq!(policy.waf_mode(None), Mode::Detect);
        assert_eq!(&**policy.profile_of(Some(&admin_key)), "admin-strict");
    }

    /// The floor holds everywhere: no attachment turns the WAF off (by
    /// default), runs the CRS below it, drops its classes or turns off or
    /// excludes its rules; a site may not accept bodies above its limit.
    #[test]
    fn the_floor_is_refused_below() {
        let raised = "[floor]\nmode = \"detect\"\ncrs_classes = [\"protocol\"]\n";
        for (text, needle) in [
            ("[sites.app]\nwaf = { mode = \"off\" }", "below the floor"),
            (
                "[sites.app.routes.\"/admin/\"]\nwaf = { crs = { mode = \"off\" } }",
                "below the floor",
            ),
            (
                "[defaults]\nwaf = { crs = { classes = [\"sqli\"] } }",
                "class protocol",
            ),
            (
                "[sites.app]\nwaf = { disable_rules = [\"920000-920999\"] }",
                "floor keeps",
            ),
            (
                "[sites.app]\nwaf = { exclusions = [{ tags = [\"attack-protocol\"], target = \"ARGS\" }] }",
                "below the floor",
            ),
            (
                "[sites.app]\nwaf = { rule_actions = [{ rules = [\"920350\"], action = \"log\" }] }",
                "floor keeps",
            ),
            (
                "[sites.app]\nwaf = { rule_actions = [{ tags = [\"attack-protocol\"], action = \"challenge\" }] }",
                "floor keeps",
            ),
            (
                "[sites.app]\nwaf = { rule_actions = [{ rules = [\"949110\"], action = \"log\" }] }",
                "detection rules",
            ),
            (
                "[sites.app]\nwaf = { rule_actions = [{ action = \"block\" }] }",
                "rules or tags",
            ),
        ] {
            let text = format!("{raised}{text}");
            let err = format!(
                "{:#}",
                compile(&text).err().unwrap_or_else(|| panic!("{text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
        // Semantic rules the floor keeps: no tag of theirs or of their
        // findings takes them out, logs or challenges them.
        let kept = "[floor]\nrules = [\"210001-210027\"]\n[sites.app]\nwaf = ";
        for (text, needle) in [
            (
                "{ rule_actions = [{ tags = [\"attack-xss\"], action = \"log\" }] }",
                "floor keeps",
            ),
            (
                "{ rule_actions = [{ tags = [\"attack-sqli\"], action = \"challenge\" }] }",
                "floor keeps",
            ),
            (
                "{ rule_actions = [{ tags = [\"wafi-semantic\"], action = \"log\" }] }",
                "floor keeps",
            ),
            (
                "{ exclusions = [{ tags = [\"wafi-semantic\"], target = \"ARGS\" }] }",
                "below the floor",
            ),
        ] {
            let text = format!("{kept}{text}");
            let err = format!(
                "{:#}",
                compile(&text).err().unwrap_or_else(|| panic!("{text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
        compile(&format!(
            "{kept}{{ rule_actions = [{{ tags = [\"attack-xss\"], action = \"block\" }}] }}"
        ))
        .unwrap();
        // The default floor: the body-error rules alone.
        for (text, needle) in [
            (
                "[sites.app]\nwaf = { disable_rules = [\"200002\"] }",
                "floor keeps",
            ),
            (
                "[sites.app]\nwaf = { exclusions = [{ rules = [\"200003\"], target = \"ARGS\" }] }",
                "below the floor",
            ),
            ("[floor]\nmode = \"block\"", "below the floor"),
            ("[floor]\nmax_body_bytes = 1024", "above the floor"),
            ("[floor]\nrules = [\"x\"]", "not a rule ID"),
        ] {
            let err = format!(
                "{:#}",
                compile(text).err().unwrap_or_else(|| panic!("{text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
        // What operators routinely do is not below the default floor.
        compile(
            "[sites.app]\nwaf = { mode = \"off\" }\n[sites.files]\nwaf = { crs = { mode = \"off\" } }\n\
             [defaults]\nwaf = { disable_rules = [\"920350\", \"920450\"] }",
        )
        .unwrap();
        compile("[floor]\nmode = \"block\"\n[defaults]\nwaf = { mode = \"block\" }").unwrap();
        // Without the CRS loaded, its classes are not the floor's to keep.
        let no_crs = Config {
            waf: Some(crate::waf::WafConfig::bare(Vec::new())),
            ..config()
        };
        compile_with(
            &no_crs,
            "[floor]\ncrs_classes = [\"protocol\"]\n[defaults]\nwaf = { crs = { mode = \"off\" } }",
        )
        .unwrap();
    }

    /// `waf.rule_actions` append across layers, and carry the floor's
    /// rules to the engine, which leaves them their actions.
    #[test]
    fn rule_actions_append_and_keep_the_floor() {
        let all = resolved(
            "[floor]\nrules = [\"942100\"]\n\
             [defaults]\nwaf = { rule_actions = [{ rules = [\"920350\"], action = \"block\" }] }\n\
             [sites.app]\nwaf = { rule_actions = [{ tags = [\"attack-xss\"], action = \"log\" }] }",
        );
        let p = &of(&all, "app", None).waf.profile;
        assert_eq!(p.rule_actions.len(), 2);
        assert!(p.keep_actions.contains(&(942_100, 942_100)));
    }

    /// `[floor] response_leaks` holds for every proxy and static scope, and
    /// keeps the default scan window.
    #[test]
    fn the_floor_keeps_the_leak_scan() {
        let floor =
            "[floor]\nresponse_leaks = \"detect\"\n[defaults]\nresponse_leaks = \"block\"\n";
        compile(floor).unwrap();
        compile(&format!("{floor}[sites.app]\nresponse_leak_bytes = 131072")).unwrap();
        for (text, needle) in [
            (
                "[sites.app]\nresponse_leaks = \"off\"",
                "below the floor's detect",
            ),
            (
                "[sites.app]\nresponse_leak_bytes = 4096",
                "floor's response_leaks keeps",
            ),
        ] {
            let text = format!("{floor}{text}");
            let err = format!(
                "{:#}",
                compile(&text).err().unwrap_or_else(|| panic!("{text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
        // Every scope is held to it, [defaults] included.
        assert!(compile("[floor]\nresponse_leaks = \"detect\"").is_err());
        // Without it the window may be any size in its range.
        compile("[sites.app]\nresponse_leaks = \"detect\"\nresponse_leak_bytes = 4096").unwrap();
        for bytes in [0, 4095, 1024 * 1024 + 1] {
            let text = format!("[sites.app]\nresponse_leak_bytes = {bytes}");
            let err = format!(
                "{:#}",
                compile(&text).err().unwrap_or_else(|| panic!("{text}"))
            );
            assert!(err.contains("response_leak_bytes"), "{text}: {err}");
        }
    }

    /// A site's profile is for its own kind: a route served by another kind
    /// of handler starts from that kind's built-in profile, unless it names
    /// one; the site's own keys still apply to it.
    #[test]
    fn a_route_of_another_kind_takes_its_own_built_in_profile() {
        let all = resolved(
            "[profiles.strict]\nwaf = { paranoia = 3 }\n\
             [sites.app]\nprofile = \"strict\"\nwaf = { anomaly_threshold = 9 }\n",
        );
        let admin = of(&all, "app", Some("/admin/"));
        let ai = of(&all, "app", Some("/ai/"));
        assert_eq!(
            (admin.profile.as_str(), admin.waf.profile.paranoia),
            ("strict", Some(3))
        );
        assert_eq!(
            (ai.profile.as_str(), ai.waf.profile.paranoia),
            ("llm", None)
        );
        assert_eq!(ai.waf.profile.anomaly_threshold, Some(9));
        let all = resolved(
            "[profiles.strict]\nwaf = { paranoia = 3 }\n\
             [sites.app]\nprofile = \"strict\"\n[sites.app.routes.\"/ai/\"]\nprofile = \"strict\"\n",
        );
        assert_eq!(of(&all, "app", Some("/ai/")).waf.profile.paranoia, Some(3));
    }

    /// The policy names only sites, routes and profiles that exist; a
    /// profile is not based on itself, nor takes a built-in one's name.
    /// (A gateway.toml reload that drops a site or route the running
    /// policy names is refused the same way: the new process compiles the
    /// policy against it and fails, and the running one keeps serving.)
    #[test]
    fn unknown_names_are_refused() {
        for (text, needle) in [
            (
                "[sites.nope]\nwaf = { mode = \"block\" }",
                "no site named \"nope\"",
            ),
            (
                "[sites.\"app.example.com\"]\nwaf = { mode = \"block\" }",
                "no site named",
            ),
            (
                "[sites.app.routes.\"/nope/\"]\nwaf = { mode = \"block\" }",
                "no route with path",
            ),
            (
                "[sites.app.routes.\"/admin\"]\nwaf = { mode = \"block\" }",
                "no route with path",
            ),
            ("[sites.app]\nprofile = \"nope\"", "no profile nope"),
            (
                "[profiles.a]\nprofile = \"b\"\n[profiles.b]\nprofile = \"a\"",
                "based on itself",
            ),
            (
                "[profiles.web]\nwaf = { mode = \"block\" }",
                "built-in profile",
            ),
            (
                "[profiles.\"a b\"]\nwaf = { mode = \"block\" }",
                "profile names",
            ),
            (
                "[profiles.a]\nwaf = { mode = \"strict\" }",
                "unknown variant",
            ),
            (
                "[profiles.a]\nwaf = { crs = { classes = [\"nosuch\"] } }",
                "unknown variant",
            ),
            ("[profiles.a]\nwaf = { paranoia = 5 }", "paranoia"),
            ("[profiles.a]\nbogus = 1", "unknown field"),
            ("[sites.files]\nlimits = 1", "unknown field"),
            (
                "[sites.app.routes.\"/ai/\"]\ninspect_responses = true",
                "applies to proxy and static",
            ),
            (
                "[limits]\nwaf_presets = 1\n[sites.app]\nwaf = { paranoia = 2 }",
                "waf_presets",
            ),
        ] {
            let err = format!(
                "{:#}",
                compile(text).err().unwrap_or_else(|| panic!("{text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    /// Deep inspection per site and per route: a route inspected
    /// otherwise than its site has its own, and shares its site's API
    /// protection.
    #[test]
    fn inspection_is_per_scope() {
        let policy = compile(
            "[sites.app]\ninspect_responses = true\n\
             [sites.app.routes.\"/admin/\"]\ninspect_responses = false\n",
        )
        .unwrap();
        let app = ScopeKey::site("app");
        let admin = ScopeKey::route("app", "/admin/");
        assert!(policy.inspection(&app).unwrap().inspect_responses);
        assert!(!policy.inspection(&admin).unwrap().inspect_responses);
        assert!(policy.inspects_any());
        let none = compile("").unwrap();
        assert!(!none.inspects_any());
        let route_only =
            compile("[sites.app.routes.\"/admin/\"]\nscan_uploads = false\nwebsocket = {}\n")
                .unwrap();
        assert!(route_only.inspection(&admin).unwrap().websocket.is_some());
        assert!(route_only.inspection(&app).is_none());
    }

    /// `--explain`: the scope, its profile, each setting and its source.
    #[test]
    fn explain_names_each_source() {
        let all = resolved(
            "[profiles.admin-strict]\nwaf = { mode = \"block\", paranoia = 3 }\n\
             [sites.app.routes.\"/admin/\"]\nprofile = \"admin-strict\"\n",
        );
        let text = explain(
            of(&all, "app", Some("/admin/")),
            &config(),
            &Floor::default(),
        );
        for line in [
            "scope: site app, route /admin/ (kind proxy, profile admin-strict)",
            "waf.mode = block    # profile admin-strict (named by [sites.app.routes.\"/admin/\"])",
            "waf.paranoia = 3",
            "waf.crs.classes = all    # default",
            "floor: waf.mode >= off, CRS classes [], rules [\"200002-200016\"]",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        let text = explain(of(&all, "app", Some("/ai/")), &config(), &Floor::default());
        assert!(text.contains("LLM API"), "{text}");
        assert!(
            text.contains("llm.input.pii = \"detect\"    # built-in profile llm"),
            "{text}"
        );
    }
}
