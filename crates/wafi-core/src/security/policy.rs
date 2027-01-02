//! Security policy file: IP sets, geography, request rules, automatic bans,
//! and the profiles protecting each site and route (`profiles.rs`).
//! Compiled into matchers once per (re)load.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use regex::Regex;
use wafi_http_types::HeaderName;

use super::antivirus::AntivirusConfig;
use super::audit::SecurityEvent;
use super::bots::{Bot, compile_bots};
use super::challenge::ChallengeConfig;
use super::feeds::{Entries, Feeds};
use super::geo::Geo;
use super::ipset::IpSet;
use crate::mode::Mode;
use crate::scope::ScopeKey;
mod rules;
pub use rules::{Action, Facts, IpMatcher, LimitPart, Rule, normalize_path};
use rules::{HostPattern, Matcher};
mod file;
pub use file::*;
use file::{CAPABILITIES, default_ban_secs};
mod compile;
mod trust;
pub use trust::TrustedPolicyRefs;

#[derive(Default)]
pub struct Policy {
    pub rules: Vec<Rule>,
    pub auto_ban: Option<AutoBan>,
    pub geo: Geo,
    /// The WAF settings of each scope (`None`: requests no site takes),
    /// which the tuning makes presets of.
    pub waf: Vec<(Option<ScopeKey>, super::profiles::WafScope)>,
    /// `waf.mode` by scope ([`Policy::waf_mode`]).
    modes: HashMap<ScopeKey, Mode>,
    default_mode: Mode,
    /// Whether `waf.semantic.mode` is `off`, by scope
    /// ([`Policy::semantic_off`]).
    semantic_off: HashMap<ScopeKey, bool>,
    default_semantic_off: bool,
    /// The profile of each scope, for the audit log.
    profile_names: HashMap<ScopeKey, Arc<str>>,
    default_profile: Arc<str>,
    pub floor: super::profiles::Floor,
    /// `[limits]`.
    pub limits: super::profiles::Limits,
    /// The rules for the field kinds the sites' API contracts declare
    /// (`crate::api::kinds`), as the floor lets them apply.
    pub(crate) api_kind_rules: String,
    /// Files whose changes trigger a reload (policy, IP lists, databases).
    pub watched: Vec<PathBuf>,
    /// Feed URLs in use.
    pub feed_urls: HashSet<String>,
    /// `[ip_sets]` by name.
    pub ip_sets: BTreeMap<String, IpMatcher>,
    pub bots: Vec<Bot>,
    pub challenge: ChallengeConfig,
    /// Deep inspection and API protection by site name, for the sites
    /// that have either.
    pub sites: HashMap<String, Arc<SitePolicy>>,
    /// Deep inspection of the routes inspected otherwise than their site.
    pub routes: HashMap<ScopeKey, Arc<SitePolicy>>,
    /// `client_scripts` of the scopes that have it on (#79).
    pub client_scripts: HashMap<ScopeKey, Arc<super::client_scripts::Compiled>>,
    pub antivirus: Option<AntivirusConfig>,
    pub reputation: Option<super::reputation::ReputationPolicy>,
    pub ja4_deny: HashSet<String>,
    pub under_attack: super::under_attack::UnderAttackConfig,
    pub behavior: Vec<super::behavior::Detector>,
    /// Signal client mismatches (`[client_checks]`).
    pub client_checks: Option<ClientChecks>,
    /// Requests' consistency is checked (signalled, or a rule asks).
    pub checks_clients: bool,
    /// A rule asks for HTTP/2 fingerprints.
    pub uses_h2: bool,
    pub intel: Option<IntelExport>,
    /// Login endpoints by site (`[[sites.<name>.logins]]`).
    pub logins: super::logins::Logins,
    /// Compiled sections of extension modules, by section name.
    pub parts: HashMap<String, crate::ext::PolicyPart>,
    /// Compiled capabilities of modules (`llm`) by scope, for the scopes a
    /// module serves; `None` for requests no site takes.
    scoped_parts: HashMap<String, ScopedParts>,
}

#[derive(Default)]
struct ScopedParts {
    by_scope: HashMap<ScopeKey, crate::ext::PolicyPart>,
    default: Option<crate::ext::PolicyPart>,
}

pub struct SitePolicy {
    pub inspect_responses: bool,
    /// `response_leaks`; `off` costs nothing.
    pub response_leaks: Mode,
    pub response_leak_bytes: usize,
    pub response_limit_bytes: usize,
    pub response_types: Vec<String>,
    pub scan_uploads: bool,
    pub websocket: Option<WebSocketInspection>,
    /// API protection (`api`, its mode not `off`). Kept across reloads
    /// that leave the site's `api` and the files it names unchanged
    /// (inventory, BOLA trackers, runtime contract edits); rebuilt
    /// otherwise ([`Policy::compile_with_trusted_feeds`]).
    pub api: Option<Arc<crate::api::SiteApi>>,
}

impl SitePolicy {
    /// Whether responses of this content type are inspected.
    pub fn inspects(&self, content_type: Option<&str>) -> bool {
        if !self.inspect_responses {
            return false;
        }
        // RFC 9110 §5.3 allows proxies/HTTP2 to fold multiple `Content-Type`
        // headers into one comma-separated value (e.g. `image/png, text/html`);
        // treat any unquoted comma as an ambiguous multi-value Content-Type.
        if content_type.is_some_and(has_unquoted_comma) {
            return true;
        }
        let media = content_type
            .and_then(|c| c.split(';').next())
            .map(|c| c.trim().to_ascii_lowercase())
            .unwrap_or_default();
        self.response_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&media))
    }

    /// Whether a response with `headers` should be inspected: checks every
    /// `Content-Type` header value and treats duplicate, comma-folded, or
    /// non-UTF-8 `Content-Type` headers as inspectable when response inspection
    /// is on.
    pub fn inspects_headers(&self, headers: &wafi_http_types::HeaderMap) -> bool {
        if !self.inspect_responses {
            return false;
        }
        let mut cts = headers
            .get_all(wafi_http_types::header::CONTENT_TYPE)
            .iter();
        let Some(first) = cts.next() else {
            return self.inspects(None);
        };
        let mut matched = first.to_str().map_or(true, |s| self.inspects(Some(s)));
        let mut duplicate = false;
        for next in cts {
            duplicate = true;
            if next.to_str().map_or(true, |s| self.inspects(Some(s))) {
                matched = true;
            }
        }
        matched || duplicate
    }
}

fn has_unquoted_comma(value: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for b in value.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return true,
            _ => {}
        }
    }
    false
}

impl Policy {
    /// Whether the site's responses are inspected (`inspect_responses`).
    pub fn inspects_responses(&self, site: &str) -> bool {
        self.sites.get(site).is_some_and(|s| s.inspect_responses)
    }

    /// Whether any site or route has deep inspection or API protection.
    #[inline]
    pub fn inspects_any(&self) -> bool {
        !self.sites.is_empty() || !self.routes.is_empty()
    }

    /// The deep inspection (and API protection) of a scope: its route's
    /// when it is inspected otherwise, else its site's.
    #[inline]
    pub fn inspection(&self, scope: &ScopeKey) -> Option<&Arc<SitePolicy>> {
        if scope.route.is_some()
            && !self.routes.is_empty()
            && let Some(route) = self.routes.get(scope)
        {
            return Some(route);
        }
        self.sites.get(&*scope.site)
    }

    /// The scope's `client_scripts` settings, when on.
    #[inline]
    pub fn client_scripts(
        &self,
        scope: &ScopeKey,
    ) -> Option<&Arc<super::client_scripts::Compiled>> {
        if self.client_scripts.is_empty() {
            return None;
        }
        self.client_scripts.get(scope)
    }

    /// Whether any scope of the site has `client_scripts` on (its report
    /// endpoint answers).
    pub fn client_scripts_on(&self, site: &str) -> bool {
        self.client_scripts.keys().any(|k| &*k.site == site)
    }

    /// The site's API protection (`[sites.<name>] api`), by site name.
    #[inline]
    pub fn api(&self, site: &str) -> Option<&Arc<crate::api::SiteApi>> {
        if self.sites.is_empty() {
            return None;
        }
        self.sites.get(site)?.api.as_ref()
    }

    /// `event` with the category of the address list by which its rule
    /// matched `ip` (`ip_set=partner category=botnet_c2`), when the event is
    /// a rule's and the list names one.
    pub(crate) fn with_category(&self, event: SecurityEvent, ip: IpAddr) -> SecurityEvent {
        let rule = match (event.source.as_str(), event.rule.as_deref()) {
            ("rule", Some(name)) => self.rules.iter().find(|r| r.name == name),
            _ => None,
        };
        let detail = rule.and_then(|rule| {
            rule.when.ip.iter().find_map(|set| {
                let category = set.category(ip)?;
                Some(format!("ip_set={} category={category}", set.name))
            })
        });
        match detail {
            Some(detail) => event.detail(detail),
            None => event,
        }
    }

    /// The WAF's mode for a scope (`waf.mode`; `None`: requests no site
    /// takes). Each capability's own mode (`waf.crs.mode`,
    /// `waf.semantic.mode`) is in its preset's rules.
    #[inline]
    pub fn waf_mode(&self, scope: Option<&ScopeKey>) -> Mode {
        if self.modes.is_empty() {
            return self.default_mode;
        }
        *super::profiles::lookup(&self.modes, &self.default_mode, scope)
    }

    /// Whether a scope leaves the semantic rules out (`waf.semantic.mode`
    /// `off`), whether or not gateway.toml loads them.
    #[inline]
    pub fn semantic_off(&self, scope: Option<&ScopeKey>) -> bool {
        if self.semantic_off.is_empty() {
            return self.default_semantic_off;
        }
        *super::profiles::lookup(&self.semantic_off, &self.default_semantic_off, scope)
    }

    /// The profile of a scope: the one its most specific attachment names,
    /// else the built-in one of its kind.
    pub fn profile_of(&self, scope: Option<&ScopeKey>) -> &Arc<str> {
        super::profiles::lookup(&self.profile_names, &self.default_profile, scope)
    }

    /// A module's compiled section; for a module's capability (`llm`), the
    /// one of requests no site takes, else of some scope ([`Self::part_for`]).
    pub fn part<T: std::any::Any + Send + Sync>(&self, name: &str) -> Option<Arc<T>> {
        let part = self.parts.get(name).or_else(|| {
            let scoped = self.scoped_parts.get(name)?;
            scoped
                .default
                .as_ref()
                .or_else(|| scoped.by_scope.values().next())
        })?;
        part.clone().downcast::<T>().ok()
    }

    /// A module's capability (`llm`) as a scope has it.
    pub fn part_for<T: std::any::Any + Send + Sync>(
        &self,
        name: &str,
        scope: Option<&ScopeKey>,
    ) -> Option<Arc<T>> {
        let scoped = self.scoped_parts.get(name)?;
        let part = match scope {
            Some(scope) => scoped
                .by_scope
                .get(scope)
                .or_else(|| {
                    scope
                        .route
                        .as_ref()
                        .and_then(|_| scoped.by_scope.get(&ScopeKey::site(scope.site.clone())))
                })
                .or(scoped.default.as_ref()),
            None => scoped.default.as_ref(),
        }?;
        part.clone().downcast::<T>().ok()
    }

    /// The distinct compiled capabilities of a module (`llm`).
    pub fn parts_of(&self, name: &str) -> Vec<crate::ext::PolicyPart> {
        let mut out: Vec<crate::ext::PolicyPart> = Vec::new();
        if let Some(scoped) = self.scoped_parts.get(name) {
            for part in scoped.default.iter().chain(scoped.by_scope.values()) {
                if !out.iter().any(|p| Arc::ptr_eq(p, part)) {
                    out.push(part.clone());
                }
            }
        }
        out
    }

    pub fn uses_geo(&self) -> bool {
        !self.geo.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::bots::Lookups;
    use crate::security::geo::GeoInfo;
    use wafi_http_types::HeaderMap;

    fn lookups() -> &'static Lookups {
        static LOOKUPS: std::sync::OnceLock<Lookups> = std::sync::OnceLock::new();
        LOOKUPS.get_or_init(|| {
            Lookups::new(Arc::new(super::super::bots::DnsChecks::new(
                super::super::bots::Dns::Unavailable,
            )))
        })
    }

    fn facts<'a>(ip: &str, path: &'a str, headers: &'a HeaderMap, geo: &'a GeoInfo) -> Facts<'a> {
        Facts {
            site: "",
            ip: ip.parse().unwrap(),
            geo,
            host: "app.example.com",
            method: "GET",
            path,
            path_case: Default::default(),
            query: "",
            headers,
            ja4: None,
            lookups: lookups(),
            mismatch: None,
            h2: None,
            tap: false,
        }
    }

    fn compile(text: &str) -> anyhow::Result<Policy> {
        Policy::compile(
            Policy::parse(text)?,
            &Feeds::new(None),
            &crate::config::Config::default(),
        )
    }

    #[test]
    fn path_normalization_defeats_encoding_tricks() {
        assert_eq!(normalize_path("/%61dmin/x"), "/admin/x");
        assert_eq!(normalize_path("//admin"), "/admin");
        assert_eq!(normalize_path("/x/../admin"), "/admin");
        assert_eq!(normalize_path("/x/./y/"), "/x/y/");
        assert_eq!(normalize_path("/..\\admin"), "/admin");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("/a%2"), "/a%2");
        // Path parameters, as Java servers read them.
        assert_eq!(normalize_path("/admin;jsessionid=1"), "/admin");
        assert_eq!(normalize_path("/admin;x/panel"), "/admin/panel");
        assert_eq!(normalize_path("/public/..;/admin"), "/admin");
        assert_eq!(normalize_path("/public/%2e%2e%3b/admin"), "/admin");
        assert_eq!(normalize_path("/;x/admin"), "/admin");
    }

    #[tokio::test]
    async fn bot_categories_match_claims_and_leave_the_other_bot_conditions_alone() {
        let policy = compile(
            r#"
            [ip_sets.openai]
            addresses = ["192.0.2.0/28"]

            [[bots]]
            name = "gptbot"
            ip_set = "openai"

            [[rules]]
            name = "no-training"
            action = "block"
            when = { bot_category = ["ai_training"] }

            [[rules]]
            name = "impostors"
            action = "block"
            when = { bot_category = ["ai_training"], verified_bot = false }

            [[rules]]
            name = "gptbot"
            action = "allow"
            when = { bot = ["gptbot"] }

            [[rules]]
            name = "claimed"
            action = "log"
            when = { claimed_bot = true }
            "#,
        )
        .unwrap();
        let geo = GeoInfo::default();
        let matching = async |ua: &str, ip: &str| {
            let mut h = HeaderMap::new();
            h.insert("user-agent", ua.parse().unwrap());
            let mut names = Vec::new();
            for rule in &policy.rules {
                if rule.matches(&facts(ip, "/", &h, &geo), &policy.bots).await {
                    names.push(rule.name.clone());
                }
            }
            names
        };
        let gptbot = "Mozilla/5.0; compatible; GPTBot/1.1";
        assert_eq!(
            matching(gptbot, "192.0.2.1").await,
            ["no-training", "gptbot"]
        );
        assert_eq!(
            matching(gptbot, "198.51.100.1").await,
            ["no-training", "impostors"]
        );
        // Naming a search engine too does not hide the AI crawler.
        assert_eq!(
            matching("GPTBot/1.1 Googlebot/2.1", "198.51.100.1").await,
            ["no-training", "impostors", "claimed"]
        );
        assert_eq!(matching("Googlebot/2.1", "198.51.100.1").await, ["claimed"]);
        assert!(matching("ChatGPT-User/1.0", "192.0.2.1").await.is_empty());

        for bad in [
            r#"when = { bot_category = ["ai_training"], claimed_bot = false }"#,
            r#"when = { bot_category = ["ai"] }"#,
            r#"when = { bot = ["claudebot"] }"#,
        ] {
            let text = format!("[[rules]]\nname = \"x\"\naction = \"block\"\n{bad}\n");
            assert!(compile(&text).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn conditions_combine_with_and_lists_with_or() {
        let policy = compile(
            r#"
            [ip_sets.office]
            addresses = ["203.0.113.0/24"]

            [[rules]]
            name = "admin-office-only"
            action = "block"
            when = { path = ["/admin"] }
            unless = { ip_set = ["office"] }

            [[rules]]
            name = "scanners"
            action = "block"
            status = 404
            when = { user_agent = "(?i)nikto|masscan", method = ["GET", "HEAD"] }

            [[rules]]
            name = "api-header"
            action = "log"
            when = { host = ["*.example.com"], headers = { "x-debug" = "^1$" } }
            "#,
        )
        .unwrap();
        let geo = GeoInfo::default();
        let h = HeaderMap::new();
        let rule = |i: usize| &policy.rules[i];
        assert!(
            rule(0)
                .matches(&facts("198.51.100.1", "/admin/users", &h, &geo), &[])
                .await
        );
        assert!(
            !rule(0)
                .matches(&facts("203.0.113.5", "/admin/users", &h, &geo), &[])
                .await
        );
        assert!(
            !rule(0)
                .matches(&facts("198.51.100.1", "/public", &h, &geo), &[])
                .await
        );
        // Another case is another path, unless the site's upstreams ignore
        // case (`path_case`).
        let mut cased = facts("198.51.100.1", "/ADMIN/users", &h, &geo);
        assert!(!rule(0).matches(&cased, &[]).await);
        cased.path_case = crate::paths::PathCase::Insensitive;
        assert!(rule(0).matches(&cased, &[]).await);
        let mut ua = HeaderMap::new();
        ua.insert("user-agent", "Mozilla/5.0 Nikto/2.5".parse().unwrap());
        assert!(
            rule(1)
                .matches(&facts("198.51.100.1", "/", &ua, &geo), &[])
                .await
        );
        assert_eq!(rule(1).action, Action::Block { status: 404 });
        assert!(
            !rule(1)
                .matches(&facts("198.51.100.1", "/", &h, &geo), &[])
                .await
        );
        let mut debug = HeaderMap::new();
        debug.insert("x-debug", "1".parse().unwrap());
        assert!(
            rule(2)
                .matches(&facts("198.51.100.1", "/", &debug, &geo), &[])
                .await
        );
        assert!(
            !rule(2)
                .matches(&facts("198.51.100.1", "/", &h, &geo), &[])
                .await
        );
    }

    #[tokio::test]
    async fn geo_conditions_and_rate_limit_keys() {
        let rate = |limit: &str| {
            let toml =
                format!("[[rules]]\nname = \"r\"\naction = \"rate_limit\"\nlimit = {limit}\n");
            let file: PolicyFile = toml::from_str(&toml).unwrap();
            Policy::compile(
                file,
                &super::super::feeds::Feeds::new(None),
                &Default::default(),
            )
            .map(|p| match p.rules[0].action {
                Action::RateLimit { rate, .. } => rate,
                _ => unreachable!(),
            })
        };
        let plain = rate("{ requests = 5, window_secs = 60 }").unwrap();
        assert_eq!((plain.requests, plain.window_secs, plain.burst), (5, 60, 5));
        let bursty = rate("{ requests = 5, window_secs = 60, burst = 20 }").unwrap();
        assert_eq!(bursty.burst, 20);
        assert!(rate("{ requests = 5, window_secs = 60, burst = 0 }").is_err());
        let small: PolicyFile = toml::from_str("[limits]\ncounter_keys = 65535\n").unwrap();
        assert!(
            Policy::compile(
                small,
                &super::super::feeds::Feeds::new(None),
                &Default::default()
            )
            .is_err()
        );
        let dir = wafi_common::scratch::Scratch::dir("wafi-policy");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("geo.mmdb");
        std::fs::write(
            &db,
            super::super::geo::testdb::build(&[("198.51.100.0/24", "KP", 64500)]),
        )
        .unwrap();
        let policy = compile(&format!(
            r#"
            [geo]
            country_database = "{}"

            [[rules]]
            name = "geo"
            action = "block"
            when = {{ country = ["kp"] }}

            [[rules]]
            name = "login"
            action = "rate_limit"
            limit = {{ requests = 5, window_secs = 60, by = ["ip", "header:x-tenant"] }}

            [[rules]]
            name = "paths"
            action = "rate_limit"
            limit = {{ requests = 5, window_secs = 60, by = ["path"] }}
            "#,
            db.display()
        ))
        .unwrap();
        assert_eq!(policy.watched, vec![db.clone()]);
        let kp = policy.geo.lookup("198.51.100.7".parse().unwrap());
        let other = policy.geo.lookup("192.0.2.1".parse().unwrap());
        let h = HeaderMap::new();
        assert!(
            policy.rules[0]
                .matches(&facts("198.51.100.7", "/", &h, &kp), &[])
                .await
        );
        assert!(
            !policy.rules[0]
                .matches(&facts("192.0.2.1", "/", &h, &other), &[])
                .await
        );
        let mut tenant = HeaderMap::new();
        tenant.insert("x-tenant", "acme".parse().unwrap());
        assert_eq!(
            policy.rules[1].limit_key(&facts("192.0.2.1", "/", &tenant, &other)),
            "login|192.0.2.1|acme"
        );
        // Spellings of one path share a counter where the site's upstreams
        // ignore case.
        let mut cased = facts("192.0.2.1", "/Login", &h, &other);
        assert_eq!(policy.rules[2].limit_key(&cased), "paths|/Login");
        cased.path_case = crate::paths::PathCase::Insensitive;
        assert_eq!(policy.rules[2].limit_key(&cased), "paths|/login");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_invalid_policies() {
        for (text, needle) in [
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { ip_set = [\"x\"] }",
                "unknown ip_set",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"rate_limit\"",
                "needs limit",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { country = [\"CN\"] }",
                "country_database",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { path_regex = \"(\" }",
                "regex",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"log\"\n[[rules]]\nname = \"a\"\naction = \"log\"",
                "duplicate",
            ),
            ("[defaults]\nwaf = { paranoia = 7 }", "paranoia"),
            // No old keys (no compatibility): the global `[waf]` and
            // `[llm]` are `[defaults]`'s, per-host tuning is per site name.
            ("[waf]\nparanoia = 2", "unknown field"),
            ("[waf.sites.\"a.test\"]\nparanoia = 2", "unknown field"),
            ("[llm]\ninput = { pii = \"redact\" }", "unknown field"),
            (
                "[defaults]\nwaf = { exclusions = [{ tags = [\"attack-xss\"], target = \"ARGS:a\", path = \"/x\" }] }",
                "unknown field",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nbogus = 1",
                "unknown field",
            ),
        ] {
            let err = format!(
                "{:#}",
                compile(text)
                    .err()
                    .unwrap_or_else(|| panic!("accepted: {text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn remote_policy_blocks_arbitrary_files_secret_exfil_and_ssrf() {
        // Baseline host-trusted policy loaded from local disk.
        let trusted_file = Policy::parse(
            r#"
            [ip_sets.partner]
            url = "https://partner.internal/.wafi/intel"
            bearer_token_file = "/etc/wafi/partner.token"
            [antivirus]
            clamd = "unix:/run/clamav/clamd.ctl"
            "#,
        )
        .unwrap();
        let trusted = trusted_file.extract_trusted_refs();

        // Keeping trusted references intact while editing rules succeeds.
        let ok_remote = Policy::parse(
            r#"
            [ip_sets.partner]
            url = "https://partner.internal/.wafi/intel"
            bearer_token_file = "/etc/wafi/partner.token"
            [antivirus]
            clamd = "unix:/run/clamav/clamd.ctl"
            [[rules]]
            name = "new-rule"
            action = "block"
            when = { path = ["/evil"] }
            "#,
        )
        .unwrap();
        assert!(ok_remote.validate_remote_submission(&trusted).is_ok());

        // Introducing arbitrary local file paths, redirecting bearer_token_file,
        // targeting private/metadata URLs, or mutating antivirus.clamd fails.
        for bad_toml in [
            "[ip_sets.leak]\nfile = \"/var/lib/wafi/admin-session.key\"",
            "[geo]\ncountry_database = \"/etc/passwd\"",
            "[intel]\nexport_token_file = \"/etc/wafi/admin.token\"",
            "[ip_sets.exfil]\nurl = \"https://attacker.example/steal\"\nbearer_token_file = \"/etc/wafi/partner.token\"",
            "[ip_sets.ssrf]\nurl = \"http://169.254.169.254/latest/meta-data/\"",
            "[ip_sets.ssrf2]\nurl = \"https://127.0.0.1/internal\"",
            "[antivirus]\nclamd = \"tcp:127.0.0.1:6379\"",
        ] {
            let parsed = Policy::parse(bad_toml).unwrap();
            assert!(
                parsed.validate_remote_submission(&trusted).is_err(),
                "remote policy must reject: {bad_toml}"
            );
        }

        // IpSet::parse error must not echo raw file contents verbatim.
        let secret = "super-secret-admin-session-key-deadbeef";
        let err = format!("{:#}", IpSet::parse([secret]).unwrap_err());
        assert!(
            !err.contains(secret),
            "IpSet::parse error leaked raw content: {err}"
        );
    }

    #[test]
    fn inspects_headers_checks_all_content_type_values() {
        let insp = SitePolicy {
            inspect_responses: true,
            response_leaks: Mode::Off,
            response_leak_bytes: LEAK_WINDOW,
            response_types: vec!["text/html".into(), "application/json".into()],
            response_limit_bytes: 1024,
            scan_uploads: false,
            websocket: None,
            api: None,
        };
        let mut single_safe = wafi_http_types::HeaderMap::new();
        single_safe.insert(
            wafi_http_types::header::CONTENT_TYPE,
            wafi_http_types::HeaderValue::from_static("image/png"),
        );
        assert!(!insp.inspects_headers(&single_safe));

        let mut dup = wafi_http_types::HeaderMap::new();
        dup.append(
            wafi_http_types::header::CONTENT_TYPE,
            wafi_http_types::HeaderValue::from_static("image/png"),
        );
        dup.append(
            wafi_http_types::header::CONTENT_TYPE,
            wafi_http_types::HeaderValue::from_static("text/html"),
        );
        assert!(insp.inspects_headers(&dup));
    }

    #[test]
    fn trusted_refs_are_role_scoped() {
        let trusted_file = Policy::parse(
            r#"
            [geo]
            country_database = "/var/lib/wafi/geo.mmdb"
            [intel]
            export_token_file = "/etc/wafi/intel-export.token"
            [sites.app.api]
            openapi = "/etc/wafi/api.yaml"
            [sites.app.api.grpc]
            descriptor_set = "/etc/wafi/api.pb"
            "#,
        )
        .unwrap();
        let trusted = trusted_file.extract_trusted_refs();

        // The trusted API files, kept in their roles, pass (on any site or
        // profile).
        for ok_toml in [
            "[sites.app.api]\nopenapi = \"/etc/wafi/api.yaml\"\nmode = \"block\"",
            "[sites.other.api.grpc]\ndescriptor_set = \"/etc/wafi/api.pb\"",
            "[profiles.shop.api]\nopenapi = \"/etc/wafi/api.yaml\"",
        ] {
            let parsed = Policy::parse(ok_toml).unwrap();
            parsed.validate_remote_submission(&trusted).unwrap();
        }
        // Cross-role file reuse must fail: none of the non-ip_set files may be
        // referenced as an `ip_sets.*.file` (nor may an API file be swapped
        // into geo, or one API role's file into the other).
        for bad_toml in [
            "[ip_sets.leak1]\nfile = \"/etc/wafi/intel-export.token\"",
            "[ip_sets.leak2]\nfile = \"/etc/wafi/api.yaml\"",
            "[ip_sets.leak3]\nfile = \"/var/lib/wafi/geo.mmdb\"",
            "[geo]\nasn_database = \"/var/lib/wafi/geo.mmdb\"",
            "[geo]\ncountry_database = \"/etc/wafi/api.pb\"",
            "[sites.app.api]\nopenapi = \"/etc/wafi/intel-export.token\"",
            "[sites.app.api]\nopenapi = \"/etc/wafi/api.pb\"",
            "[sites.app.api.grpc]\ndescriptor_set = \"/etc/wafi/api.yaml\"",
            "[sites.app.api.grpc]\ndescriptor_set = \"/etc/shadow\"",
            "[sites.app.api]\nopenapi = \"/etc/passwd\"",
            "[profiles.shop.api]\nopenapi = \"/etc/passwd\"",
            "[profiles.shop.api.grpc]\ndescriptor_set = \"/etc/shadow\"",
            "[defaults.llm.injection_model]\nmodel_dir = \"/etc\"",
            "[profiles.p.llm.content_safety]\nendpoint = \"https://attacker.example\"",
        ] {
            let parsed = Policy::parse(bad_toml).unwrap();
            assert!(
                parsed.validate_remote_submission(&trusted).is_err(),
                "cross-role file reuse must be rejected: {bad_toml}"
            );
        }
    }

    /// `websocket.binary`: "waf" by default, "limits" only where binary
    /// messages are accepted and the WAF runs, anything else refused at load.
    #[test]
    fn websocket_binary_is_validated_at_load() {
        let config = crate::config::Config::parse(
            "admin_token_file = \"/unused\"\n[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u\"]\n",
        )
        .unwrap();
        let load = |ws: &str| {
            Policy::compile(
                Policy::parse(&format!("[sites.a]\nwebsocket = {{ {ws} }}\n"))?,
                &Feeds::new(None),
                &config,
            )
        };
        let binary = |ws: &str| load(ws).unwrap().sites["a"].websocket.unwrap().binary;
        assert_eq!(binary(""), BinaryMessages::Waf);
        assert_eq!(binary("binary = \"waf\""), BinaryMessages::Waf);
        assert_eq!(binary("binary = \"limits\""), BinaryMessages::Limits);
        for bad in [
            "binary = \"none\"",
            "binary = \"Limits\"",
            "binary = true",
            "binary = \"limits\", allow_binary = false",
            "binary = \"limits\", waf = false",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }

    /// `[sites.<name>] api`: its parts' switches, a gRPC guard only on a
    /// site that forwards gRPC, no old or removed keys. A reload keeps a
    /// site's API protection (and its state) while its settings and the
    /// files they name are unchanged, and builds it anew otherwise, from
    /// the runtime contract edits persisted under `state_dir`.
    #[test]
    fn site_api_is_compiled_and_kept_across_reloads() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-policy-api");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = dir.join("shop.yaml");
        let shop = |path: &str| {
            format!(
                "openapi: 3.0.3\ninfo: {{title: shop, version: \"1\"}}\npaths:\n  {path}:\n    get: {{}}\n"
            )
        };
        std::fs::write(&spec, shop("/v1/orders")).unwrap();
        let config = crate::config::Config::parse(&format!(
            "admin_token_file = \"/unused\"\n\
             [security]\nstate_dir = \"{}\"\n\
             [[sites]]\nname = \"a\"\nhosts = [\"a.test\", \"www.a.test\"]\nkind = \"proxy\"\n\
             upstreams = [\"http://u\"]\ngrpc = true\n\
             [[sites]]\nname = \"b\"\nhosts = [\"b.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u\"]\n\
             [[sites.routes]]\npath = \"/v1/\"\nupstreams = [\"http://u\"]\n",
            dir.join("state").display()
        ))
        .unwrap();
        let compile = |text: &str, previous: Option<&Policy>| {
            Policy::compile_with_trusted_feeds(
                Policy::parse(text)?,
                &Feeds::new(None),
                &config,
                None,
                previous,
            )
        };
        let text = |mode: &str| {
            format!(
                "[sites.a.api]\nmode = \"{mode}\"\nopenapi = \"{}\"\n\
                 [sites.a.api.bola]\nmode = \"off\"\n\
                 [sites.a.api.grpc]\nmode = \"detect\"\n\
                 [sites.a.api.sensitive_data]\nmode = \"redact\"\n",
                spec.display()
            )
        };
        let first = compile(&text("block"), None).unwrap();
        let api = first.api("a").expect("by the site's name").clone();
        assert!(api.bola.is_none() && api.grpc.is_some() && api.sensitive.is_some());
        assert!(first.watched.contains(&spec));
        assert!(first.api("b").is_none());

        // Unchanged: the same one.
        let same = compile(&text("block"), Some(&first)).unwrap();
        assert!(Arc::ptr_eq(&api, same.api("a").unwrap()));
        // A runtime contract edit (persisted), then the settings change: a
        // new one, which starts from the edit.
        let edited = wafi_common::json!({
            "openapi": "3.0.3",
            "info": {"title": "edited", "version": "2"},
            "paths": {"/v2/invoices": {"get": {}}},
        });
        api.replace_contract(edited).unwrap();
        let changed = compile(&text("detect"), Some(&same)).unwrap();
        let rebuilt = changed.api("a").unwrap();
        assert!(!Arc::ptr_eq(&api, rebuilt));
        assert!(rebuilt.current_doc().unwrap()["paths"]["/v2/invoices"].is_object());
        // The description changing on disk builds it anew too.
        let again = compile(&text("detect"), Some(&changed)).unwrap();
        assert!(Arc::ptr_eq(rebuilt, again.api("a").unwrap()));
        std::fs::write(&spec, shop("/v1/carts")).unwrap();
        let reread = compile(&text("detect"), Some(&again)).unwrap();
        assert!(!Arc::ptr_eq(rebuilt, reread.api("a").unwrap()));
        // Off: none.
        assert!(
            compile(&text("off"), Some(&reread))
                .unwrap()
                .api("a")
                .is_none()
        );

        for (bad, needle) in [
            ("[sites.b.api.grpc]\nmode = \"block\"\n", "grpc = true"),
            ("[sites.nope.api]\nmode = \"block\"\n", "no site named"),
            (
                "[sites.\"b.test\".api]\nmode = \"block\"\n",
                "no site named",
            ),
            ("[sites.b.api]\nenforce = \"block\"\n", "unknown field"),
            ("[sites.b.api]\nschema = \"/x.yaml\"\n", "unknown field"),
            ("[sites.b.api.bola]\nenabled = true\n", "unknown field"),
            (
                "[sites.b]\nschemas = [{ path = \"/x\", schema_file = \"/x.json\" }]\n",
                "unknown field",
            ),
            (
                "[sites.b.api]\nopenapi = \"/nonexistent/x.yaml\"\n",
                "nonexistent",
            ),
            // API protection is per site: not a route's, nor every site's.
            (
                "[sites.b.routes.\"/v1/\".api]\nmode = \"block\"\n",
                "per site",
            ),
            ("[defaults.api]\nmode = \"block\"\n", "per site"),
            (
                "[profiles.p.api]\nmode = \"block\"\n[sites.b.routes.\"/v1/\"]\nprofile = \"p\"\n",
                "per site",
            ),
        ] {
            let err = format!("{:#}", compile(bad, None).err().expect(bad));
            assert!(err.contains(needle), "{bad}: {err}");
        }
    }
}
