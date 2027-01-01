//! Client-side scripts (`client_scripts`, #79): HTML responses get a
//! report-only Content-Security-Policy that allows no script and no
//! connection, so browsers report every script they load and every
//! destination they connect to without blocking anything. The reports make a
//! bounded inventory per site.
//!
//! Reports are untrusted: anyone can forge them. The inventory counts the
//! addresses that reported each entry, so that one reported by few of them
//! stands out, and a full inventory drops those first.
//!
//! With `[security.redis]`, each instance writes its own hash
//! (`csp:<site>:<instance>`) and readers merge them. With
//! `fetch_interval_secs`, the scripts are fetched and their content watched
//! ([`monitor`]). The pages' security headers are watched ([`headers`]),
//! destinations are checked against threat lists ([`flagged`]), and every
//! alert is kept for a summary ([`changes`]).

pub mod changes;
pub mod flagged;
pub mod headers;
pub mod monitor;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use wafi_common::json::{self, Value};
use wafi_common::sha256::Sha256;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, header};

use super::Security;
use super::audit::SecurityEvent;
use super::ipset::client_key;
use super::shared::{Message, Shared, attempt};
use crate::mode::Mode;
use crate::paths::PathCase;
use crate::ratelimit::IpRateLimiter;

/// Where browsers send reports.
pub const REPORT_PATH: &str = "/.wafi/csp-report";
/// The largest report body read.
pub const MAX_REPORT_BYTES: usize = 16 * 1024;
/// Report requests one address may send per minute (Firefox sends one per
/// violation).
pub const REPORTS_PER_MINUTE: u32 = 300;
/// Entries seen from fewer addresses than this are flagged.
pub const FEW_REPORTERS: usize = 3;

const POLICY: &str = "script-src 'none' 'report-sample'; connect-src 'none'; \
     report-uri /.wafi/csp-report";
/// On HTTPS: with `report-to`, browsers send through the Reporting API and
/// ignore `report-uri`; on plain HTTP they ignore `Reporting-Endpoints`, so
/// `report-to` there would lose the reports.
const POLICY_HTTPS: &str = "script-src 'none' 'report-sample'; connect-src 'none'; \
     report-uri /.wafi/csp-report; report-to wafi-csp";
const ENDPOINTS: &str = "wafi-csp=\"/.wafi/csp-report\"";

const MAX_REPORTS_PER_BODY: usize = 32;
/// Entries one site keeps.
const MAX_ENTRIES: usize = 2048;
/// Pages and reporting addresses kept per entry.
const MAX_PAGES: usize = 8;
const MAX_REPORTERS: usize = 16;
const MAX_VALUE: usize = 512;
const MAX_SAMPLE: usize = 64;
const MAX_URL: usize = 4096;
/// Entries written to Redis per flush.
const FLUSH_BATCH: usize = 256;
const MAX_THREAT_LISTS: usize = 16;
const MAX_THREAT_HOSTS: usize = 1024;
/// How long an instance's hash outlives its last write.
const REDIS_TTL_SECS: u64 = 30 * 24 * 3600;
/// Instances merged when reading.
const MAX_INSTANCES: usize = 64;

/// `client_scripts` in a profile or attachment.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientScripts {
    /// `off` (the default) or `detect` (report only). Enforcement (`block`)
    /// is not available yet.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// The share of HTML responses that get the policy (0 to 1].
    #[serde(default = "default_sample")]
    pub sample: f64,
    /// Paths of the pages: exact, or a prefix ending in `*`; empty: every
    /// page.
    #[serde(default)]
    pub pages: Vec<String>,
    /// Fetch the https scripts reported and audit new and changed contents
    /// this often (60 to 604800); unset: never.
    #[serde(default)]
    pub fetch_interval_secs: Option<u64>,
    /// `[ip_sets]` names: a script host or destination with an address on
    /// one is audited.
    #[serde(default)]
    pub threat_lists: Vec<String>,
    /// Host names audited likewise: exact, or `*.` and a domain for the
    /// names below it.
    #[serde(default)]
    pub threat_hosts: Vec<String>,
}

fn default_sample() -> f64 {
    1.0
}

impl ClientScripts {
    /// The settings compiled, `None` when off.
    pub fn compile(&self) -> anyhow::Result<Option<Compiled>> {
        match self.mode.unwrap_or(Mode::Off) {
            Mode::Off => return Ok(None),
            Mode::Detect => {}
            Mode::Block => anyhow::bail!(
                "client_scripts.mode = \"block\" (enforcement) is not available: use \"detect\""
            ),
        }
        anyhow::ensure!(
            self.sample > 0.0 && self.sample <= 1.0,
            "client_scripts.sample must be above 0 and at most 1"
        );
        anyhow::ensure!(
            self.pages.len() <= 64,
            "client_scripts.pages: at most 64 patterns"
        );
        let mut pages = Vec::with_capacity(self.pages.len());
        for p in &self.pages {
            let (text, prefix) = match p.strip_suffix('*') {
                Some(rest) => (rest, true),
                None => (p.as_str(), false),
            };
            anyhow::ensure!(
                text.starts_with('/') && p.len() <= 256 && !text.contains('*'),
                "client_scripts.pages: {p:?} is not a path or a path prefix ending in *"
            );
            pages.push((text.to_string(), prefix));
        }
        if let Some(secs) = self.fetch_interval_secs {
            anyhow::ensure!(
                (60..=604_800).contains(&secs),
                "client_scripts.fetch_interval_secs must be between 60 and 604800"
            );
        }
        anyhow::ensure!(
            self.threat_lists.len() <= MAX_THREAT_LISTS,
            "client_scripts.threat_lists: at most {MAX_THREAT_LISTS} lists"
        );
        anyhow::ensure!(
            self.threat_hosts.len() <= MAX_THREAT_HOSTS,
            "client_scripts.threat_hosts: at most {MAX_THREAT_HOSTS} names"
        );
        let mut threat_hosts = Vec::with_capacity(self.threat_hosts.len());
        for h in &self.threat_hosts {
            let (name, below) = match h.strip_prefix("*.") {
                Some(rest) => (rest, true),
                None => (h.as_str(), false),
            };
            anyhow::ensure!(
                !name.is_empty()
                    && name.len() <= 253
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b)),
                "client_scripts.threat_hosts: {h:?} is not a host name or *.domain"
            );
            threat_hosts.push((name.trim_end_matches('.').to_ascii_lowercase(), below));
        }
        Ok(Some(Compiled {
            sample: (self.sample * f64::from(SAMPLE_SCALE)).ceil() as u32,
            pages,
            fetch_secs: self.fetch_interval_secs,
            threat_lists: self.threat_lists.clone(),
            threat_hosts,
        }))
    }
}

const SAMPLE_SCALE: u32 = 1_000_000;

/// A scope's settings, on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compiled {
    sample: u32,
    pages: Vec<(String, bool)>,
    pub(crate) fetch_secs: Option<u64>,
    pub(crate) threat_lists: Vec<String>,
    pub(crate) threat_hosts: Vec<(String, bool)>,
}

impl Compiled {
    /// Whether `path` (normalized) is one of the pages.
    pub fn matches(&self, path: &str, case: PathCase) -> bool {
        self.pages.is_empty()
            || self
                .pages
                .iter()
                .any(|(p, prefix)| match case.strip_prefix(path, p) {
                    Some(rest) => *prefix || rest.is_empty(),
                    None => false,
                })
    }

    /// Whether this response is one of the sampled ones.
    pub fn sampled(&self) -> bool {
        self.sample >= SAMPLE_SCALE || wafi_common::rand::u32(0..SAMPLE_SCALE) < self.sample
    }
}

/// Add the report-only policy to an HTML response, beside any the upstream
/// sent (each policy is applied on its own). `https`: the client's side is
/// HTTPS.
pub fn add_headers(headers: &mut HeaderMap, https: bool) {
    if !is_html(headers) {
        return;
    }
    headers.append(
        HeaderName::from_static("content-security-policy-report-only"),
        HeaderValue::from_static(if https { POLICY_HTTPS } else { POLICY }),
    );
    if https {
        headers.append(
            HeaderName::from_static("reporting-endpoints"),
            HeaderValue::from_static(ENDPOINTS),
        );
    }
}

fn is_html(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONTENT_TYPE).iter().any(|v| {
        v.to_str().ok().is_some_and(|v| {
            let media = v.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("text/html")
                || media.eq_ignore_ascii_case("application/xhtml+xml")
        })
    })
}

/// What a report was about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A script loaded from a URL.
    Script,
    /// An inline script or event handler, by its sample.
    Inline,
    /// `eval` or WebAssembly compilation.
    Eval,
    /// A connection (`fetch`, XHR, WebSocket, beacon).
    Connect,
}

/// One violation, parsed.
#[derive(Clone, Debug, PartialEq)]
pub struct Violation {
    pub kind: Kind,
    /// The URL without query, fragment or credentials; an inline script's
    /// sample; `eval`, `wasm-eval`, `data:` or `blob:`.
    pub value: String,
    /// The page's path.
    pub page: String,
    /// The page's host, without the port.
    pub host: String,
}

/// The report formats accepted, by media type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `application/csp-report` (`report-uri`).
    CspReport,
    /// `application/reports+json` (the Reporting API).
    Reports,
}

impl Format {
    pub fn of(content_type: &str) -> Option<Self> {
        let media = content_type.split(';').next().unwrap_or("").trim();
        if media.eq_ignore_ascii_case("application/csp-report") {
            Some(Self::CspReport)
        } else if media.eq_ignore_ascii_case("application/reports+json") {
            Some(Self::Reports)
        } else {
            None
        }
    }
}

/// The violations of a report body, and how many reports were not usable.
/// `Err`: the body is not a report of that format.
pub fn parse(format: Format, body: &[u8]) -> Result<(Vec<Violation>, usize), &'static str> {
    let value = json::from_slice_unique(body).map_err(|_| "not JSON")?;
    let mut out = Vec::new();
    let mut ignored = 0;
    match format {
        Format::CspReport => {
            let report = value
                .get("csp-report")
                .and_then(Value::as_object)
                .ok_or("no csp-report object")?;
            let text = |key: &str| report.get(key).and_then(Value::as_str);
            match violation(
                text("document-uri"),
                text("effective-directive").or_else(|| text("violated-directive")),
                text("blocked-uri"),
                text("script-sample"),
            ) {
                Some(v) => out.push(v),
                None => ignored += 1,
            }
        }
        Format::Reports => {
            let reports = value.as_array().ok_or("not an array of reports")?;
            ignored = reports.len().saturating_sub(MAX_REPORTS_PER_BODY);
            for report in reports.iter().take(MAX_REPORTS_PER_BODY) {
                let body = report
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|t| *t == "csp-violation")
                    .and_then(|_| report.get("body"))
                    .and_then(Value::as_object);
                let Some(body) = body else {
                    ignored += 1;
                    continue;
                };
                let text = |key: &str| body.get(key).and_then(Value::as_str);
                match violation(
                    text("documentURL"),
                    text("effectiveDirective"),
                    text("blockedURL"),
                    text("sample"),
                ) {
                    Some(v) => out.push(v),
                    None => ignored += 1,
                }
            }
        }
    }
    Ok((out, ignored))
}

fn violation(
    document: Option<&str>,
    directive: Option<&str>,
    blocked: Option<&str>,
    sample: Option<&str>,
) -> Option<Violation> {
    let (host, path) = split_url(document?, &["http://", "https://"])?;
    let directive = directive?.split_ascii_whitespace().next()?;
    let blocked = blocked.unwrap_or("");
    let (kind, value) = match directive {
        "connect-src" => (Kind::Connect, destination(blocked)?),
        "script-src" | "script-src-elem" | "script-src-attr" => match blocked {
            "inline" | "" => (Kind::Inline, truncate(sample.unwrap_or(""), MAX_SAMPLE)),
            "eval" | "wasm-eval" => (Kind::Eval, blocked.to_string()),
            "data" | "blob" => (Kind::Script, format!("{blocked}:")),
            // Some browsers send the whole URL.
            _ if blocked.starts_with("data:") => (Kind::Script, "data:".into()),
            _ if blocked.starts_with("blob:") => (Kind::Script, "blob:".into()),
            _ => (Kind::Script, destination(blocked)?),
        },
        _ => return None,
    };
    Some(Violation {
        kind,
        value,
        page: truncate(path, MAX_VALUE),
        host: host.to_ascii_lowercase(),
    })
}

/// `url`'s host (without credentials and port) and path (without query and
/// fragment), for the schemes given.
fn split_url<'a>(url: &'a str, schemes: &[&str]) -> Option<(&'a str, &'a str)> {
    if url.len() > MAX_URL || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return None;
    }
    let rest = schemes.iter().find_map(|s| {
        url.get(..s.len())
            .filter(|head| head.eq_ignore_ascii_case(s))
            .map(|_| &url[s.len()..])
    })?;
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    };
    (!host.is_empty()).then_some((host, path))
}

/// A script's or connection's URL: scheme, host, port and path only.
fn destination(url: &str) -> Option<String> {
    const SCHEMES: &[&str] = &["http://", "https://", "ws://", "wss://"];
    split_url(url, SCHEMES)?;
    let url = url.split(['?', '#']).next().unwrap_or("");
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or("");
    let out = format!(
        "{}://{}{path}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    );
    Some(truncate(&out, MAX_VALUE))
}

fn truncate(s: &str, max: usize) -> String {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
struct Entry {
    first_seen: u64,
    last_seen: u64,
    count: u64,
    pages: Vec<String>,
    /// Hashes of reporting addresses (IPv6 by /64), at most [`MAX_REPORTERS`].
    reporters: Vec<u64>,
}

impl Entry {
    fn add(&mut self, page: &str, reporter: u64, now: u64) {
        if self.count == 0 {
            self.first_seen = now;
        }
        self.last_seen = self.last_seen.max(now);
        self.count = self.count.saturating_add(1);
        if self.pages.len() < MAX_PAGES && !self.pages.iter().any(|p| p == page) {
            self.pages.push(page.to_string());
        }
        if self.reporters.len() < MAX_REPORTERS && !self.reporters.contains(&reporter) {
            self.reporters.push(reporter);
        }
    }

    /// Fold in another instance's entry for the same key.
    fn merge(&mut self, other: &Entry) {
        self.first_seen = match self.first_seen {
            0 => other.first_seen,
            first => first.min(other.first_seen),
        };
        self.last_seen = self.last_seen.max(other.last_seen);
        self.count = self.count.saturating_add(other.count);
        for p in &other.pages {
            if self.pages.len() < MAX_PAGES && !self.pages.contains(p) {
                self.pages.push(p.clone());
            }
        }
        for r in &other.reporters {
            if self.reporters.len() < MAX_REPORTERS && !self.reporters.contains(r) {
                self.reporters.push(*r);
            }
        }
    }
}

type Key = (Kind, String);

/// What one site's flush writes.
struct Change {
    site: String,
    set: Vec<(Key, String)>,
    removed: Vec<Key>,
}

/// The key as a Redis hash field.
fn field(key: &Key) -> String {
    json::to_string(key).unwrap_or_default()
}

#[derive(Default)]
struct Site {
    entries: HashMap<Key, Entry>,
    /// Changed since the last flush, and evicted since then.
    dirty: HashSet<Key>,
    removed: HashSet<Key>,
    dropped: u64,
}

impl Site {
    fn record(&mut self, v: &Violation, reporter: u64, now: u64) {
        let key = (v.kind, v.value.clone());
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_ENTRIES {
            // Make room by dropping the least corroborated, oldest entry;
            // never one that enough addresses reported.
            let victim = self
                .entries
                .iter()
                .filter(|(_, e)| e.reporters.len() < FEW_REPORTERS)
                .min_by_key(|(_, e)| (e.reporters.len(), e.last_seen))
                .map(|(k, _)| k.clone());
            self.dropped += 1;
            let Some(victim) = victim else { return };
            self.entries.remove(&victim);
            self.dirty.remove(&victim);
            self.removed.insert(victim);
        }
        self.entries
            .entry(key.clone())
            .or_default()
            .add(&v.page, reporter, now);
        self.removed.remove(&key);
        self.dirty.insert(key);
    }
}

/// One entry of the inventory, as the admin API lists it.
#[derive(Clone, Debug, Serialize)]
pub struct Item {
    pub kind: Kind,
    pub value: String,
    pub pages: Vec<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub reports: u64,
    /// Distinct reporting addresses, counted to 16.
    pub reporters: usize,
    /// Fewer than [`FEW_REPORTERS`] addresses reported it.
    pub few_reporters: bool,
    /// The content of a watched script.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<monitor::Record>,
    /// Why the host is on a threat list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flagged: Option<flagged::Flag>,
}

/// The inventory of every site.
pub struct Inventory {
    sites: Mutex<BTreeMap<String, Site>>,
    limiter: IpRateLimiter,
    instance: String,
    /// Held while writing to Redis, so that a clear is not written over.
    writing: tokio::sync::Mutex<()>,
    pub monitor: monitor::Monitor,
    pub headers: headers::HeaderWatch,
    pub flags: flagged::Flags,
    pub changes: changes::ChangeLog,
}

impl Default for Inventory {
    fn default() -> Self {
        Self {
            sites: Mutex::default(),
            limiter: IpRateLimiter::new(REPORTS_PER_MINUTE),
            instance: format!("{:016x}", wafi_common::rand::u64(..)),
            writing: tokio::sync::Mutex::default(),
            monitor: monitor::Monitor::default(),
            headers: headers::HeaderWatch::default(),
            flags: flagged::Flags::default(),
            changes: changes::ChangeLog::default(),
        }
    }
}

impl Inventory {
    /// With the history and the baselines kept in `state_dir`, when given.
    pub fn open(state_dir: Option<&Path>) -> Self {
        Self {
            monitor: monitor::Monitor::open(state_dir),
            headers: headers::HeaderWatch::open(state_dir),
            flags: flagged::Flags::open(state_dir),
            changes: changes::ChangeLog::open(state_dir),
            ..Self::default()
        }
    }

    /// Take one report request from `ip`'s budget.
    pub fn admit(&self, ip: IpAddr) -> Result<(), u64> {
        self.limiter.check(ip)
    }

    pub fn record(&self, site: &str, violations: &[Violation], ip: IpAddr) {
        if violations.is_empty() {
            return;
        }
        let digest = Sha256::digest(client_key(ip).to_string());
        let reporter = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
        let now = super::state::now();
        let mut sites = self.sites.lock().unwrap();
        let site = sites.entry(site.to_string()).or_default();
        for v in violations {
            site.record(v, reporter, now);
        }
    }

    /// Forget `site`'s entries held here (another instance cleared them).
    pub fn forget(&self, site: &str) {
        self.sites.lock().unwrap().remove(site);
        self.monitor.forget(site);
        self.headers.forget(site);
        self.flags.forget(site);
    }

    /// Forget `site`'s entries on every instance: here, the others told to,
    /// and what every one wrote to Redis deleted. `false`: Redis could not be
    /// reached, so only the entries here are gone.
    pub async fn clear(&self, site: &str, shared: Option<&Shared>) -> bool {
        let Some(shared) = shared else {
            self.forget(site);
            return true;
        };
        let _writing = self.writing.lock().await;
        self.forget(site);
        attempt(shared, "client_scripts", self.clear_shared(site, shared))
            .await
            .is_some()
    }

    async fn clear_shared(&self, site: &str, shared: &Shared) -> anyhow::Result<()> {
        // First, so that the others write nothing back.
        shared
            .announce(&Message::ClientScriptsCleared {
                site: site.to_string(),
            })
            .await?;
        let conn = shared.conn().await?;
        let index = shared.key_for(&format!("csp:{site}"));
        let members = conn.cmd(&[b"SMEMBERS", index.as_bytes()]).await?;
        for instance in texts(members) {
            conn.del(&shared.key_for(&format!("csp:{site}:{instance}")))
                .await?;
        }
        conn.del(&index).await?;
        flagged::clear_shared(site, shared).await?;
        self.monitor.clear_shared(site, shared).await
    }

    /// The site's inventory, merged with the other instances' when shared.
    pub async fn list(&self, site: &str, shared: Option<&Shared>) -> (Vec<Item>, u64) {
        let (mut entries, dropped) = {
            let sites = self.sites.lock().unwrap();
            sites
                .get(site)
                .map_or_else(Default::default, |s| (s.entries.clone(), s.dropped))
        };
        if let Some(shared) = shared
            && let Some(remote) = attempt(shared, "client_scripts", self.remote(site, shared)).await
        {
            for (key, entry) in remote {
                entries.entry(key).or_default().merge(&entry);
            }
        }
        let mut items: Vec<Item> = entries
            .into_iter()
            .map(|((kind, value), e)| Item {
                kind,
                value,
                pages: e.pages,
                first_seen: e.first_seen,
                last_seen: e.last_seen,
                reports: e.count,
                reporters: e.reporters.len(),
                few_reporters: e.reporters.len() < FEW_REPORTERS,
                content: None,
                flagged: None,
            })
            .collect();
        items.sort_by(|a, b| {
            (a.kind, std::cmp::Reverse(a.reporters), &a.value).cmp(&(
                b.kind,
                std::cmp::Reverse(b.reporters),
                &b.value,
            ))
        });
        items.truncate(2 * MAX_ENTRIES);
        (items, dropped)
    }

    /// The other instances' entries for `site`.
    async fn remote(&self, site: &str, shared: &Shared) -> anyhow::Result<Vec<(Key, Entry)>> {
        let conn = shared.conn().await?;
        let index = shared.key_for(&format!("csp:{site}"));
        let members = conn.cmd(&[b"SMEMBERS", index.as_bytes()]).await?;
        let mut out = Vec::new();
        for instance in texts(members)
            .iter()
            .filter(|i| **i != self.instance)
            .take(MAX_INSTANCES)
        {
            let hash = shared.key_for(&format!("csp:{site}:{instance}"));
            let fields = conn.hgetall(&hash).await?;
            if fields.is_empty() {
                conn.cmd(&[b"SREM", index.as_bytes(), instance.as_bytes()])
                    .await?;
            }
            for (field, entry) in fields.into_iter().take(MAX_ENTRIES) {
                if let (Ok(key), Ok(entry)) = (
                    json::from_str::<Key>(&field),
                    json::from_str::<Entry>(&entry),
                ) {
                    out.push((key, entry));
                }
            }
        }
        Ok(out)
    }

    /// Write this instance's changes to Redis; what fails is written again
    /// at the next flush.
    pub async fn flush(&self, shared: &Shared) {
        let _writing = self.writing.lock().await;
        let changes: Vec<Change> = {
            let mut sites = self.sites.lock().unwrap();
            let mut left = FLUSH_BATCH;
            sites
                .iter_mut()
                .filter_map(|(name, site)| {
                    let keys: Vec<Key> = site.dirty.iter().take(left).cloned().collect();
                    left -= keys.len();
                    let set: Vec<(Key, String)> = keys
                        .into_iter()
                        .filter_map(|k| {
                            site.dirty.remove(&k);
                            let entry = json::to_string(site.entries.get(&k)?).ok()?;
                            Some((k, entry))
                        })
                        .collect();
                    let removed: Vec<Key> = site.removed.drain().collect();
                    (!set.is_empty() || !removed.is_empty()).then(|| Change {
                        site: name.clone(),
                        set,
                        removed,
                    })
                })
                .collect()
        };
        for change in changes {
            if attempt(shared, "client_scripts", self.write(shared, &change))
                .await
                .is_none()
                && let Some(site) = self.sites.lock().unwrap().get_mut(&change.site)
            {
                site.dirty.extend(change.set.into_iter().map(|(k, _)| k));
                site.removed.extend(change.removed);
            }
        }
    }

    async fn write(&self, shared: &Shared, change: &Change) -> anyhow::Result<()> {
        let conn = shared.conn().await?;
        let index = shared.key_for(&format!("csp:{}", change.site));
        let hash = shared.key_for(&format!("csp:{}:{}", change.site, self.instance));
        conn.cmd(&[b"SADD", index.as_bytes(), self.instance.as_bytes()])
            .await?;
        if !change.removed.is_empty() {
            let fields: Vec<String> = change.removed.iter().map(field).collect();
            conn.hdel(&hash, &fields).await?;
        }
        for (key, entry) in &change.set {
            conn.hset(&hash, &field(key), entry).await?;
        }
        let ttl = REDIS_TTL_SECS.to_string();
        for key in [&hash, &index] {
            conn.cmd(&[b"EXPIRE", key.as_bytes(), ttl.as_bytes()])
                .await?;
        }
        Ok(())
    }

    /// Forget addresses whose report budget is full again.
    pub fn sweep(&self) {
        self.limiter.sweep();
    }

    /// Report budgets dropped from a full table since last asked.
    pub fn take_evictions(&self) -> u64 {
        self.limiter.take_evictions()
    }
}

/// Audit one alert and keep it for the summary.
async fn report(security: &Security, event: SecurityEvent) {
    let site = event.site.clone().unwrap_or_default();
    let change = changes::Change::of(&event);
    security.audit.record(event);
    security.client_scripts.changes.add(&site, change.clone());
    if let Some(shared) = security.state.shared.as_deref() {
        attempt(
            shared,
            "client_scripts",
            changes::share(shared, &site, &change),
        )
        .await;
    }
}

/// The periodic pass: the header changes seen since the last one, the threat
/// lists, then the watched scripts (the slowest). Started every minute by [`Security`]; `now`
/// decides what is due.
pub async fn run(security: &Security, now: u64) {
    let inventory = &security.client_scripts;
    for changed in inventory.headers.take() {
        // Every instance sees the change; one audits it.
        if let Some(shared) = security.state.shared.as_deref()
            && attempt(shared, "client_scripts", async {
                let conn = shared.conn().await?;
                let key = shared.key_for(&format!("csh:{}:{}", changed.site, changed.id));
                conn.cmd(&[b"SET", key.as_bytes(), b"1", b"NX", b"EX", b"86400"])
                    .await
            })
            .await
                == Some(crate::redis::Value::Nil)
        {
            continue;
        }
        let event = SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "detect".into(),
            source: "client_scripts".into(),
            rule: Some("security_headers_changed".into()),
            site: Some(changed.site),
            path: changed.page,
            detail: Some(changed.detail),
            ..Default::default()
        };
        report(security, event).await;
    }
    flagged::run(security, now).await;
    monitor::run(security, now).await;
    inventory.headers.save();
    inventory.flags.save();
    inventory.changes.save();
}

/// The strings of an array reply.
fn texts(value: crate::redis::Value) -> Vec<String> {
    match value {
        crate::redis::Value::Array(items) => items
            .into_iter()
            .filter_map(|v| v.text().ok().flatten())
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(pages: &[&str]) -> Compiled {
        ClientScripts {
            mode: Some(Mode::Detect),
            sample: 1.0,
            pages: pages.iter().map(|s| s.to_string()).collect(),
            fetch_interval_secs: None,
            threat_lists: Vec::new(),
            threat_hosts: Vec::new(),
        }
        .compile()
        .unwrap()
        .unwrap()
    }

    #[test]
    fn settings() {
        let parse = |t: &str| {
            let c: ClientScripts = toml::from_str(t).unwrap();
            c.compile()
        };
        assert!(parse("").unwrap().is_none());
        assert!(parse("mode = \"off\"\nsample = 7").unwrap().is_none());
        assert!(parse("mode = \"block\"").is_err());
        for bad in [
            "sample = 0",
            "sample = 1.5",
            "pages = [\"checkout\"]",
            "pages = [\"/a*b\"]",
            "fetch_interval_secs = 59",
            "fetch_interval_secs = 604801",
        ] {
            assert!(
                parse(&format!("mode = \"detect\"\n{bad}")).is_err(),
                "{bad}"
            );
        }
        assert!(toml::from_str::<ClientScripts>("enforce = true").is_err());

        let pages = on(&["/checkout/*", "/pay"]);
        for (path, want) in [
            ("/checkout/", true),
            ("/checkout/card", true),
            ("/checkout", false),
            ("/pay", true),
            ("/pay/x", false),
            ("/payment", false),
            ("/", false),
        ] {
            assert_eq!(pages.matches(path, PathCase::Sensitive), want, "{path}");
        }
        assert!(pages.matches("/PAY", PathCase::Insensitive));
        assert!(on(&[]).matches("/anything", PathCase::Sensitive));
        assert!(on(&[]).sampled());
        let rare = ClientScripts {
            mode: Some(Mode::Detect),
            sample: 0.001,
            pages: Vec::new(),
            fetch_interval_secs: None,
            threat_lists: Vec::new(),
            threat_hosts: Vec::new(),
        }
        .compile()
        .unwrap()
        .unwrap();
        assert!((0..10_000).filter(|_| rare.sampled()).count() < 200);
    }

    #[test]
    fn headers_only_on_html_and_beside_the_upstreams_own() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        add_headers(&mut h, true);
        assert_eq!(h.len(), 1);

        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Text/HTML; charset=utf-8"),
        );
        h.insert(
            "content-security-policy-report-only",
            HeaderValue::from_static("default-src 'self'"),
        );
        let mut plain = h.clone();
        add_headers(&mut h, true);
        let policies: Vec<_> = h
            .get_all("content-security-policy-report-only")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(policies, ["default-src 'self'", POLICY_HTTPS]);
        assert_eq!(h["reporting-endpoints"], ENDPOINTS);
        add_headers(&mut plain, false);
        assert!(!plain.contains_key("reporting-endpoints"));
        assert!(
            plain
                .get_all("content-security-policy-report-only")
                .iter()
                .any(|v| v == POLICY)
        );
    }

    #[test]
    fn parses_both_formats_without_queries_or_credentials() {
        let (v, ignored) = parse(
            Format::CspReport,
            br#"{"csp-report":{"document-uri":"https://Shop.test:443/checkout?cart=1#x",
                "violated-directive":"script-src 'none'",
                "blocked-uri":"HTTPS://user:pw@CDN.test/lib.js?v=2"}}"#,
        )
        .unwrap();
        assert_eq!(ignored, 0);
        assert_eq!(
            v,
            [Violation {
                kind: Kind::Script,
                value: "https://cdn.test/lib.js".into(),
                page: "/checkout".into(),
                host: "shop.test".into(),
            }]
        );

        let report = |directive: &str, blocked: &str, sample: &str| {
            format!(
                r#"{{"type":"csp-violation","body":{{"documentURL":"https://shop.test/p",
                "effectiveDirective":"{directive}","blockedURL":"{blocked}","sample":"{sample}"}}}}"#
            )
        };
        let body = format!(
            "[{}]",
            [
                report("script-src-elem", "inline", "window.x = 1;"),
                report("script-src", "eval", ""),
                report("connect-src", "wss://ws.test/live?token=s3cret", ""),
                report("script-src-elem", "data", ""),
                report("img-src", "https://x.test/a.png", ""),
                report("script-src", "chrome-extension://abc/x.js", ""),
                r#"{"type":"deprecation","body":{}}"#.into(),
            ]
            .join(",")
        );
        let (v, ignored) = parse(Format::Reports, body.as_bytes()).unwrap();
        assert_eq!(ignored, 3);
        let got: Vec<(Kind, &str)> = v.iter().map(|v| (v.kind, v.value.as_str())).collect();
        assert_eq!(
            got,
            [
                (Kind::Inline, "window.x = 1;"),
                (Kind::Eval, "eval"),
                (Kind::Connect, "wss://ws.test/live"),
                (Kind::Script, "data:"),
            ]
        );
    }

    #[test]
    fn refuses_what_is_not_a_report() {
        for (format, body) in [
            (Format::CspReport, "[]"),
            (Format::CspReport, "{}"),
            (Format::Reports, "{}"),
            (Format::Reports, "not json"),
            (Format::CspReport, r#"{"csp-report":{},"csp-report":{}}"#),
        ] {
            assert!(parse(format, body.as_bytes()).is_err(), "{body}");
        }
        let deep = "[".repeat(MAX_REPORT_BYTES);
        assert!(parse(Format::Reports, deep.as_bytes()).is_err());
        for bad in [
            r#"{"csp-report":{"document-uri":"javascript:alert(1)","violated-directive":"script-src","blocked-uri":"inline"}}"#,
            r#"{"csp-report":{"document-uri":"https://a.test/ x","violated-directive":"script-src"}}"#,
            r#"{"csp-report":{"document-uri":"https://a.test/","violated-directive":"script-src","blocked-uri":"<script>"}}"#,
            r#"{"csp-report":{"document-uri":1,"violated-directive":"script-src"}}"#,
        ] {
            let (v, ignored) = parse(Format::CspReport, bad.as_bytes()).unwrap();
            assert!(v.is_empty() && ignored == 1, "{bad}");
        }
        // A batch beyond the limit is cut.
        let many = format!("[{}]", vec!["{}"; 100].join(","));
        assert_eq!(parse(Format::Reports, many.as_bytes()).unwrap().1, 100);
    }

    fn script(value: &str) -> Violation {
        Violation {
            kind: Kind::Script,
            value: value.into(),
            page: "/p".into(),
            host: "shop.test".into(),
        }
    }

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(n.into())
    }

    #[tokio::test]
    async fn inventory_counts_reporters_and_stays_bounded() {
        let inv = Inventory::default();
        let widely = script("https://cdn.test/app.js");
        for n in 0..20 {
            inv.record("shop", std::slice::from_ref(&widely), ip(n));
        }
        // One address floods junk: the corroborated entry stays.
        for i in 0..MAX_ENTRIES + 100 {
            inv.record(
                "shop",
                &[script(&format!("https://junk.test/{i}"))],
                ip(999),
            );
        }
        let (items, dropped) = inv.list("shop", None).await;
        assert_eq!(items.len(), MAX_ENTRIES);
        assert_eq!(dropped, 101);
        let app = items.iter().find(|i| i.value == widely.value).unwrap();
        assert_eq!(
            (app.reports, app.reporters, app.few_reporters),
            (20, 16, false)
        );
        assert!(
            items
                .iter()
                .filter(|i| i.value != widely.value)
                .all(|i| i.few_reporters)
        );
        assert!(inv.list("other", None).await.0.is_empty());
    }

    #[test]
    fn merging_unions_pages_and_reporters() {
        let mut a = Entry::default();
        a.add("/a", 1, 100);
        a.add("/a", 2, 200);
        let mut b = Entry::default();
        b.add("/b", 2, 50);
        b.add("/b", 3, 300);
        a.merge(&b);
        assert_eq!((a.first_seen, a.last_seen, a.count), (50, 300, 4));
        assert_eq!(a.pages, ["/a", "/b"]);
        assert_eq!(a.reporters, [1, 2, 3]);
        let key: Key = (Kind::Inline, "x\"<".into());
        assert_eq!(json::from_str::<Key>(&field(&key)).unwrap(), key);
    }

    /// Two instances share their inventories through Redis.
    #[tokio::test]
    async fn instances_share_through_redis() {
        let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
            return;
        };
        let config: super::super::shared::RedisConfig = toml::from_str(&format!(
            "url = {url:?}\nkey_prefix = \"wafi-test-csp-{:x}:\"",
            wafi_common::rand::u64(..)
        ))
        .unwrap();
        let shared = |_| {
            let metrics = crate::metrics::Metrics::new();
            Shared::new(config.clone(), metrics.redis_errors, metrics.redis_unshared).unwrap()
        };
        let (sa, sb) = (shared(0), shared(1));
        let (a, b) = (Inventory::default(), Inventory::default());
        a.record("shop", &[script("https://cdn.test/a.js")], ip(1));
        b.record("shop", &[script("https://cdn.test/a.js")], ip(2));
        b.record("shop", &[script("https://cdn.test/b.js")], ip(2));
        a.flush(&sa).await;
        b.flush(&sb).await;
        let (items, _) = a.list("shop", Some(&sa)).await;
        let got: Vec<(&str, u64, usize)> = items
            .iter()
            .map(|i| (i.value.as_str(), i.reports, i.reporters))
            .collect();
        assert_eq!(
            got,
            [
                ("https://cdn.test/a.js", 2, 2),
                ("https://cdn.test/b.js", 1, 1)
            ]
        );

        // Cleared on one: every instance's hash is deleted, and the others
        // are told to forget what they hold.
        let mut events = sb.subscribe().await.unwrap();
        assert!(a.clear("shop", Some(&sa)).await);
        let message = events.next().await.unwrap();
        let Ok(Message::ClientScriptsCleared { site }) = json::from_slice::<Message>(&message)
        else {
            panic!("{}", String::from_utf8_lossy(&message));
        };
        b.forget(&site);
        assert!(a.list("shop", Some(&sa)).await.0.is_empty());
        assert!(b.list("shop", Some(&sb)).await.0.is_empty());
        b.flush(&sb).await;
        assert!(
            Inventory::default()
                .list("shop", Some(&sa))
                .await
                .0
                .is_empty()
        );
    }
}
