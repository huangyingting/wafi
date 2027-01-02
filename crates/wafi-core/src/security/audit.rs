//! Security audit log: one JSON line per security decision (block, rate
//! limit, ban, challenge, WAF detection, logged rule match). Records pass
//! through a bounded channel; when it is full they are dropped and counted,
//! so auditing never slows requests down.
//!
//! Credential headers are not written, nor is the value of a parameter or
//! header whose name says it holds a secret ([`is_secret_name`]). Operators
//! add names and patterns of their own with `[security.redact]`
//! ([`RedactConfig`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use wafi_http_types::{HeaderMap, Uri};

use super::RequestContext;
use super::detectors::{self, Detector};

/// Header values never written to the audit log.
const REDACTED: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "api-key",
    "x-api-key",
    "cookie",
    "set-cookie",
    "x-functions-key",
    "ocp-apim-subscription-key",
];
/// Request headers that hold a URL.
const URL_HEADERS: &[&str] = &[
    "referer",
    "x-original-url",
    "x-rewrite-url",
    "x-original-uri",
    "x-forwarded-uri",
];
const REDACTION: &str = "[redacted]";
const MAX_VALUE: usize = 512;
const MAX_HEADERS: usize = 64;
/// Longest `detail` of a recorded event; more is cut.
const MAX_DETAIL: usize = 4096;
const MAX_REDACT_NAMES: usize = 64;
const MAX_REDACT_PATTERNS: usize = 32;
const MAX_PATTERN_BYTES: usize = 1024;

/// Whether a parameter, header or field of this name holds a secret. Only
/// letters and digits count, so `api_key`, `Api-Key` and `apiKey` are one.
pub(crate) fn is_secret_name(name: &str) -> bool {
    // Every audit record asks about every header: no copy on the heap.
    let mut buf = [0u8; 64];
    let mut long = Vec::new();
    let letters = name
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| b.to_ascii_lowercase());
    let name: &[u8] = if name.len() <= buf.len() {
        let mut n = 0;
        for b in letters {
            buf[n] = b;
            n += 1;
        }
        &buf[..n]
    } else {
        long.extend(letters);
        &long
    };
    SECRET_WHOLE.contains(&name)
        || name.iter().enumerate().any(|(i, &b)| {
            SECRET_FIRST[usize::from(b)] && SECRET_PARTS.iter().any(|p| name[i..].starts_with(p))
        })
}

/// A name holding one of these anywhere names a secret.
const SECRET_PARTS: &[&[u8]] = &[
    b"password",
    b"passwd",
    b"passphrase",
    b"pwd",
    b"secret",
    b"token",
    b"apikey",
    b"accesskey",
    b"privatekey",
    b"authkey",
    b"signature",
    b"credential",
    b"assertion",
    b"jwt",
    b"sessionid",
    b"sessid",
];
/// A name that is one of these names a secret; they are too common inside
/// other words to match anywhere (`monkey`, `design`).
const SECRET_WHOLE: &[&[u8]] = &[
    b"pass",
    b"key",
    b"sig",
    b"auth",
    b"authorization",
    b"cookie",
    b"session",
    b"otp",
];
/// The bytes [`SECRET_PARTS`] begin with.
const SECRET_FIRST: [bool; 256] = {
    let mut first = [false; 256];
    let mut i = 0;
    while i < SECRET_PARTS.len() {
        first[SECRET_PARTS[i][0] as usize] = true;
        i += 1;
    }
    first
};

/// A name as secrets are compared: its letters and digits, in lower case.
fn normalized(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Append `part`, the parameters between two `&`, with a secret's value
/// redacted. `;` and `#` start a parameter for some readers and belong to
/// the value for others, so the value runs to the end of `part`.
fn push_redacted(out: &mut String, part: &str, secret: &dyn Fn(&str) -> bool) {
    let mut at = 0;
    for pair in part.split([';', '#']) {
        if let Some((name, _)) = pair.split_once('=')
            && at + name.len() + 1 < part.len()
        {
            let name_end = at + name.len();
            let name = wafi_common::codec::percent::decode_form_part(name.as_bytes());
            if secret(&String::from_utf8_lossy(&name)) {
                out.push_str(&part[..=name_end]);
                out.push_str(REDACTION);
                return;
            }
        }
        at += pair.len() + 1;
    }
    out.push_str(part);
}

fn redact_query(query: &str, secret: &dyn Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(query.len());
    for (i, part) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        push_redacted(&mut out, part, secret);
    }
    out
}

/// [`redact_path`] for the logs beside the audit log, without a copy of a
/// path that has no parameter.
pub(crate) fn redacted_path(path: &str) -> Cow<'_, str> {
    if path.contains(';') {
        Cow::Owned(redact_path(path, &is_secret_name))
    } else {
        Cow::Borrowed(path)
    }
}

/// [`redacted_path`], and as `[security.redact]` says.
pub(crate) fn redacted_path_with<'a>(path: &'a str, redactor: Option<&Redactor>) -> Cow<'a, str> {
    let path = redacted_path(path);
    match redactor {
        Some(redactor) => redactor.path(path),
        None => path,
    }
}

/// `path` with its secret matrix parameters (`;jsessionid=...`) redacted.
fn redact_path(path: &str, secret: &dyn Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(path.len());
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match segment.split_once(';') {
            Some((head, params)) => {
                out.push_str(head);
                out.push(';');
                push_redacted(&mut out, params, secret);
            }
            None => out.push_str(segment),
        }
    }
    out
}

fn redact_url(url: &str, secret: &dyn Fn(&str) -> bool) -> String {
    match url.find(['?', '#']) {
        Some(i) => format!(
            "{}{}{}",
            redact_path(&url[..i], secret),
            &url[i..=i],
            redact_query(&url[i + 1..], secret)
        ),
        None => redact_path(url, secret),
    }
}

/// `[security.redact]`: what else is kept out of the events, for the audit
/// log, the console's recent events and the exporters, and out of the paths
/// (and patterns' matches in the user agent) of the request log, the "WAF
/// match" line, rule statistics and trace spans.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RedactConfig {
    /// Parameter, path parameter and header names whose values are secrets,
    /// compared by their letters and digits, any case.
    pub names: Vec<String>,
    /// Built-in personal-data and credential detectors, by name or group
    /// (`secrets`, `pii`, `default`, `all`); their matches are redacted.
    pub detectors: Vec<String>,
    /// Regular expressions of the operator's own, redacted where they match.
    pub patterns: Vec<String>,
}

impl RedactConfig {
    /// `None` when nothing is configured.
    pub(crate) fn compile(&self) -> anyhow::Result<Option<Redactor>> {
        if self.names.is_empty() && self.detectors.is_empty() && self.patterns.is_empty() {
            return Ok(None);
        }
        anyhow::ensure!(
            self.names.len() <= MAX_REDACT_NAMES,
            "names: at most {MAX_REDACT_NAMES}"
        );
        anyhow::ensure!(
            self.patterns.len() <= MAX_REDACT_PATTERNS,
            "patterns: at most {MAX_REDACT_PATTERNS}"
        );
        let names = self
            .names
            .iter()
            .map(|n| {
                let name = normalized(n);
                anyhow::ensure!(!name.is_empty(), "name {n:?} has no letter or digit");
                Ok(name)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        // `by_names` reads an empty list as the default set.
        let mut found = if self.detectors.is_empty() {
            Vec::new()
        } else {
            detectors::by_names(&self.detectors).context("detectors")?
        };
        for (i, pattern) in self.patterns.iter().enumerate() {
            anyhow::ensure!(
                pattern.len() <= MAX_PATTERN_BYTES,
                "patterns: at most {MAX_PATTERN_BYTES} bytes each"
            );
            let name = format!("pattern{}", i + 1);
            found.push(detectors::custom(&name, pattern, detectors::Class::Secret)?);
        }
        Ok(Some(Redactor {
            names,
            detectors: found,
        }))
    }
}

/// The compiled `[security.redact]`, applied to an event already redacted by
/// the built-in names. Its patterns are regular expressions of the `regex`
/// crate, linear in the text.
pub(crate) struct Redactor {
    names: Vec<String>,
    detectors: Vec<Detector>,
}

impl Redactor {
    /// Whether the operator listed this name.
    pub(crate) fn named(&self, name: &str) -> bool {
        self.names.contains(&normalized(name))
    }

    /// Whether `text` (an object a message quotes) holds a listed name.
    pub(crate) fn mentions(&self, text: &str) -> bool {
        let text = normalized(text);
        self.names.iter().any(|n| text.contains(n.as_str()))
    }

    /// `path` as the logs beside the audit log show it; a copy only when
    /// something is redacted.
    pub(crate) fn path<'a>(&self, path: Cow<'a, str>) -> Cow<'a, str> {
        let path = if !self.names.is_empty() && path.contains(';') {
            Cow::Owned(redact_path(&path, &|n| self.named(n)))
        } else {
            path
        };
        if self.detectors.is_empty()
            || !(self.matches(&path) || path.split('/').any(|s| self.matches_decoded(s)))
        {
            return path;
        }
        let mut path = path.into_owned();
        self.scrub_path(&mut path);
        Cow::Owned(path)
    }

    fn apply(&self, event: &mut SecurityEvent) {
        let named = |n: &str| self.names.contains(&normalized(n));
        if !self.names.is_empty() {
            event.path = redact_path(&event.path, &named);
            event.query = event.query.take().map(|q| redact_query(&q, &named));
        }
        // A name a client chose may hold what a value would.
        for finding in &mut event.waf_findings {
            self.scrub(&mut finding.variable);
        }
        for (name, value) in &mut event.headers {
            if named(name) {
                *value = REDACTION.into();
                continue;
            }
            if URL_HEADERS.contains(&name.as_str()) {
                if !self.names.is_empty() {
                    *value = redact_url(value, &named);
                }
                self.scrub_url(value);
            } else {
                self.scrub(value);
            }
        }
        if self.detectors.is_empty() {
            return;
        }
        self.scrub_path(&mut event.path);
        if let Some(query) = &mut event.query {
            self.scrub_query(query);
        }
        self.scrub(&mut event.host);
        if let Some(agent) = &mut event.user_agent {
            self.scrub(agent);
        }
        if let Some(detail) = &mut event.detail {
            self.scrub(detail);
        }
    }

    fn matches(&self, text: &str) -> bool {
        !detectors::scan(&self.detectors, text).is_empty()
    }

    /// Whether a path segment matches as it decodes.
    fn matches_decoded(&self, segment: &str) -> bool {
        segment.contains('%') && {
            let bytes = wafi_common::codec::percent::decode(segment.as_bytes());
            self.matches(&String::from_utf8_lossy(&bytes))
        }
    }

    /// Redact what the patterns find in `text`.
    pub(crate) fn scrub(&self, text: &mut String) {
        let found = detectors::scan(&self.detectors, text);
        if !found.is_empty() {
            *text = detectors::redact(text, &found);
        }
    }

    /// [`Self::scrub`], and each segment as it decodes.
    fn scrub_path(&self, path: &mut String) {
        self.scrub(path);
        if path.split('/').any(|s| self.matches_decoded(s)) {
            *path = path
                .split('/')
                .map(|s| {
                    if self.matches_decoded(s) {
                        REDACTION
                    } else {
                        s
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
        }
    }

    /// Each parameter as it decodes: a match redacts its value, or all of it
    /// when the name holds one.
    fn scrub_query(&self, query: &mut String) {
        let text = |s: &str| {
            let bytes = wafi_common::codec::percent::decode_form_part(s.as_bytes());
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let mut out = String::with_capacity(query.len());
        for (i, part) in query.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            let (name, value) = match part.split_once('=') {
                Some((name, value)) => (Some(name), value),
                None => (None, part),
            };
            let decoded = match name {
                Some(name) => format!("{}={}", text(name), text(value)),
                None => text(value),
            };
            if !self.matches(&decoded) {
                out.push_str(part);
                continue;
            }
            if let Some(name) = name
                && !self.matches(&text(name))
            {
                out.push_str(name);
                out.push('=');
            }
            out.push_str(REDACTION);
        }
        *query = out;
    }

    fn scrub_url(&self, url: &mut String) {
        if self.detectors.is_empty() {
            return;
        }
        match url.find(['?', '#']) {
            Some(i) => {
                let mut query = url.split_off(i + 1);
                let mark = url.pop().unwrap_or('?');
                self.scrub_path(url);
                self.scrub_query(&mut query);
                url.push(mark);
                url.push_str(&query);
            }
            None => self.scrub_path(url),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SecurityEvent {
    pub ts: f64,
    pub request_id: String,
    /// block | rate_limit | ban | challenge | detect | log | dry_run | allow;
    /// on tap sites would_block | would_challenge for the refusals
    pub action: String,
    /// rule | waf | ban | auto_ban | origin | ip_rate | admin | ...
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waf_rules: Vec<String>,
    /// What the semantic rules found, without the values.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waf_findings: Vec<crate::waf::Finding>,
    pub status: u16,
    pub client_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// The route of the site the request landed on (its `path`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// The profile protecting the request's site or route (#175).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub host: String,
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    /// The client's HTTP/2 fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    /// Who made an admin change (`name (id)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// A tap site's mirrored request: nothing was refused, so a refusal is
    /// `would_block`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tap: bool,
}

/// A tap site refuses nothing: what inline traffic would be refused for.
fn tapped(action: &str) -> &str {
    match action {
        "block" | "ban" | "rate_limit" => "would_block",
        "challenge" => "would_challenge",
        other => other,
    }
}

fn clipped(s: &str) -> &str {
    &s[..s.floor_char_boundary(MAX_VALUE)]
}

fn clip(s: &str) -> String {
    clipped(s).to_string()
}

fn clip_owned(mut s: String) -> String {
    s.truncate(s.floor_char_boundary(MAX_VALUE));
    s
}

/// Cut `s` to `max` bytes and give back the rest: a kept event holds it.
fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        s.truncate(s.floor_char_boundary(max));
        s.shrink_to_fit();
    }
}

// The event's path, query and URL headers: clipped first, which bounds the
// work (a value kept by the clip has its name before it), and copied once
// where nothing could be redacted (only a parameter can: `;` or `=`).

fn event_path(path: &str) -> String {
    let path = clipped(path);
    if path.contains(';') {
        clip_owned(redact_path(path, &is_secret_name))
    } else {
        path.to_string()
    }
}

fn event_query(query: &str) -> String {
    let query = clipped(query);
    if query.contains('=') {
        clip_owned(redact_query(query, &is_secret_name))
    } else {
        query.to_string()
    }
}

fn event_url(url: &str) -> String {
    let url = clipped(url);
    if url.contains([';', '=']) {
        clip_owned(redact_url(url, &is_secret_name))
    } else {
        url.to_string()
    }
}

impl SecurityEvent {
    pub fn new(
        ctx: &RequestContext,
        method: &str,
        uri: &Uri,
        headers: &HeaderMap,
        action: &str,
        source: &str,
        status: u16,
    ) -> Self {
        let path = uri.path();
        let mut redacted = BTreeMap::new();
        for (name, value) in headers.iter().take(MAX_HEADERS) {
            let n = name.as_str();
            let v = if REDACTED.contains(&n) || is_secret_name(n) {
                REDACTION.to_string()
            } else {
                let v = String::from_utf8_lossy(value.as_bytes());
                if URL_HEADERS.contains(&n) {
                    event_url(&v)
                } else {
                    clip(&v)
                }
            };
            redacted
                .entry(n.to_string())
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&v);
                })
                .or_insert(v);
        }
        Self {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            action: if ctx.tap { tapped(action) } else { action }.into(),
            tap: ctx.tap,
            source: source.into(),
            status,
            client_ip: ctx.ip.to_string(),
            country: ctx.geo.country.clone(),
            asn: ctx.geo.asn,
            site: ctx.site.clone(),
            host: ctx.host.clone(),
            method: method.into(),
            path: event_path(path),
            query: uri.query().map(event_query),
            user_agent: headers
                .get(wafi_http_types::header::USER_AGENT)
                .map(|v| clip(&String::from_utf8_lossy(v.as_bytes()))),
            headers: redacted,
            ja4: ctx.ja4.as_deref().map(str::to_string),
            h2: ctx.h2.as_deref().map(str::to_string),
            ..Default::default()
        }
    }

    /// A request refused (413) for a body over `limit`, the
    /// `max_body_bytes` of the site or route `scope` names.
    pub fn body_limit(
        ctx: &RequestContext,
        method: &str,
        uri: &Uri,
        headers: &HeaderMap,
        scope: &crate::scope::ScopeKey,
        limit: usize,
    ) -> Self {
        let mut event = Self::new(ctx, method, uri, headers, "block", "body_limit", 413)
            .detail(format!("body over max_body_bytes ({limit})"));
        event.site = Some(scope.site.to_string());
        event.route = scope.route.as_deref().map(str::to_string);
        event
    }

    pub fn rule(mut self, rule: impl Into<String>) -> Self {
        self.rule = Some(rule.into());
        self
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

#[derive(Clone)]
pub struct AuditLog {
    tx: Option<mpsc::Sender<Arc<SecurityEvent>>>,
    dropped: wafi_common::metrics::IntCounter,
    /// The latest events, for the console (with or without a log file).
    recent: Arc<std::sync::Mutex<std::collections::VecDeque<Arc<SecurityEvent>>>>,
    /// The last day's counts and sample, for the console.
    analytics: Arc<std::sync::Mutex<super::analytics::Analytics>>,
    redactor: Option<Arc<Redactor>>,
}

/// Events kept in memory for the console.
const RECENT: usize = 1000;

impl AuditLog {
    pub fn disabled(dropped: wafi_common::metrics::IntCounter) -> Self {
        Self {
            tx: None,
            dropped,
            recent: Default::default(),
            analytics: Default::default(),
            redactor: None,
        }
    }

    /// The compiled `[security.redact]`, for the other logs.
    pub(crate) fn redactor(&self) -> Option<Arc<Redactor>> {
        self.redactor.clone()
    }

    /// `text` for the logs beside this one, redacted as event values are.
    pub(crate) fn redacted_text(&self, mut text: String) -> String {
        if let Some(redactor) = &self.redactor {
            redactor.scrub(&mut text);
        }
        text
    }

    /// A path for the logs beside this one ([`redacted_path_with`]).
    pub(crate) fn redacted_path<'a>(&self, path: &'a str) -> Cow<'a, str> {
        redacted_path_with(path, self.redactor.as_deref())
    }

    /// A contract violation's reason for this log, without the values of
    /// secrets, the operator's names among them.
    pub(crate) fn violation_detail(&self, violation: &crate::api::ContractDeviation) -> String {
        match &self.redactor {
            Some(redactor) => violation.audit_reason_with(redactor).into_owned(),
            None => violation.audit_reason().to_string(),
        }
    }

    /// The latest events, newest first, that `keep` keeps.
    pub fn recent(
        &self,
        limit: usize,
        keep: impl Fn(&SecurityEvent) -> bool,
    ) -> Vec<SecurityEvent> {
        self.recent
            .lock()
            .unwrap()
            .iter()
            .rev()
            .filter(|e| keep(e))
            .take(limit)
            .map(|e| (**e).clone())
            .collect()
    }

    /// The sampled events of the last day that `keep` keeps, newest first.
    pub fn sampled(
        &self,
        limit: usize,
        keep: impl Fn(&SecurityEvent) -> bool,
    ) -> Vec<SecurityEvent> {
        self.analytics
            .lock()
            .unwrap()
            .sampled(wafi_common::util::unix_now(), limit, keep)
    }

    /// Counts over the last `hours` ([`super::analytics`]).
    pub fn analytics(&self, hours: u64, site: Option<&str>) -> wafi_common::json::Value {
        self.analytics
            .lock()
            .unwrap()
            .report(wafi_common::util::unix_now(), hours, site)
    }

    /// Write events to `path` (JSON lines) and/or hand them to exporters,
    /// redacted as `redact` says besides the built-in names.
    pub fn spawn(
        path: Option<PathBuf>,
        exporters: super::export::Exporters,
        redact: &RedactConfig,
        dropped: wafi_common::metrics::IntCounter,
    ) -> anyhow::Result<Self> {
        let redactor = redact.compile().context("security.redact")?.map(Arc::new);
        if path.is_none() && exporters.is_empty() {
            return Ok(Self {
                redactor,
                ..Self::disabled(dropped)
            });
        }
        if let Some(dir) = path.as_ref().and_then(|p| p.parent()) {
            std::fs::create_dir_all(dir)?;
        }
        let (tx, mut rx) = mpsc::channel::<Arc<SecurityEvent>>(16_384);
        tokio::spawn(async move {
            let mut file = None;
            let mut buf = Vec::with_capacity(64 * 1024);
            while let Some(first) = rx.recv().await {
                buf.clear();
                for event in std::iter::once(first)
                    .chain(std::iter::from_fn(|| rx.try_recv().ok()).take(511))
                {
                    exporters.send(&event);
                    if path.is_some()
                        && wafi_common::json::to_writer(&mut buf, event.as_ref()).is_ok()
                    {
                        buf.push(b'\n');
                    }
                }
                let Some(path) = &path else { continue };
                // Reopen when needed so external rotation (rename) works.
                if file.is_none() || !path.exists() {
                    file = tokio::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .await
                        .ok();
                }
                if let Some(f) = file.as_mut()
                    && let Err(e) = f.write_all(&buf).await
                {
                    tracing::warn!(error = %e, "security audit log write failed");
                    file = None;
                }
            }
        });
        Ok(Self {
            tx: Some(tx),
            dropped,
            recent: Default::default(),
            analytics: Default::default(),
            redactor,
        })
    }

    /// Whether [`record`](Self::record) changes what it is given.
    pub(crate) fn changes_events(&self) -> bool {
        self.redactor.is_some()
    }

    /// Record `event`: the copy the console and the writer keep.
    pub fn record(&self, mut event: SecurityEvent) -> Arc<SecurityEvent> {
        // What the client can make long and `new` does not clip.
        cut(&mut event.host, MAX_VALUE);
        cut(&mut event.method, MAX_VALUE);
        if let Some(detail) = &mut event.detail {
            cut(detail, MAX_DETAIL);
        }
        if let Some(redactor) = &self.redactor {
            redactor.apply(&mut event);
        }
        let event = Arc::new(event);
        {
            let mut recent = self.recent.lock().unwrap();
            if recent.len() == RECENT {
                recent.pop_front();
            }
            recent.push_back(event.clone());
        }
        // Traffic's events, not operators' own actions or certificates'.
        if !matches!(event.source.as_str(), "admin" | "certificate") {
            self.analytics.lock().unwrap().add(&event);
        }
        if let Some(tx) = &self.tx
            && tx.try_send(event.clone()).is_err()
        {
            self.dropped.inc();
        }
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The check as first written, on a normalised copy of the name.
    fn is_secret_name_by_copy(name: &str) -> bool {
        let name = normalized(name);
        SECRET_WHOLE.contains(&name.as_bytes())
            || SECRET_PARTS
                .iter()
                .any(|p| name.contains(std::str::from_utf8(p).unwrap()))
    }

    #[test]
    fn secret_names_are_found_without_a_copy_as_with_one() {
        let pieces: Vec<&str> = SECRET_PARTS
            .iter()
            .chain(SECRET_WHOLE)
            .map(|p| std::str::from_utf8(p).unwrap())
            .chain([
                "a", "p", "s", "t", "c", "j", "e", "x", "Y", "PASS", "Token", "-", "_", ".", " ",
                "1", "é", "ſ", "K", "passwor", "toke", "secre", "",
            ])
            .collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let (mut secret, mut plain) = (0, 0);
        for i in 0..200_000 {
            // Some names longer than the buffer on the stack.
            let count = if i % 100 == 0 { 20 + next(40) } else { next(5) };
            let mut name = String::new();
            for _ in 0..count {
                let piece = pieces[next(pieces.len())];
                for c in piece.chars() {
                    let roll = next(6);
                    if roll == 1 {
                        name.push(['-', '_', '.', 'é'][next(4)]);
                    }
                    name.push(if roll == 0 { c.to_ascii_uppercase() } else { c });
                }
            }
            let expected = is_secret_name_by_copy(&name);
            assert_eq!(is_secret_name(&name), expected, "{name:?}");
            if expected {
                secret += 1;
            } else {
                plain += 1;
            }
        }
        assert!(secret > 10_000 && plain > 10_000, "{secret} {plain}");
    }

    #[test]
    fn event_redaction_is_as_when_every_value_was_copied() {
        let pieces = [
            "a", "/", ";", "=", "?", "#", "&", "%3D", "%", "+", "pwd", "token", "x", "é", " ",
            "key", "://h", "..",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for i in 0..100_000 {
            // Some longer than a value is kept.
            let count = if i % 500 == 0 {
                200 + next(300)
            } else {
                next(8)
            };
            let text: String = (0..count).map(|_| pieces[next(pieces.len())]).collect();
            let s: &dyn Fn(&str) -> bool = &is_secret_name;
            assert_eq!(
                event_path(&text),
                clip(&redact_path(&clip(&text), s)),
                "{text:?}"
            );
            assert_eq!(
                event_query(&text),
                clip(&redact_query(&clip(&text), s)),
                "{text:?}"
            );
            assert_eq!(
                event_url(&text),
                clip(&redact_url(&clip(&text), s)),
                "{text:?}"
            );
        }
    }

    #[test]
    fn redacts_credentials_and_clips_values() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer secret".parse().unwrap());
        headers.insert("api-key", "secret".parse().unwrap());
        headers.insert("cookie", "session=secret".parse().unwrap());
        headers.insert(
            "x-long",
            wafi_http_types::HeaderValue::from_bytes("é".repeat(400).as_bytes()).unwrap(),
        );
        headers.append("x-multi", "a".parse().unwrap());
        headers.append("x-multi", "b".parse().unwrap());
        let ctx = RequestContext {
            request_id: "req_1".into(),
            ip: "203.0.113.1".parse().unwrap(),
            ..Default::default()
        };
        let uri: Uri = "/login?user=x".parse().unwrap();
        let event = SecurityEvent::new(&ctx, "POST", &uri, &headers, "block", "rule", 403);
        let json = wafi_common::json::to_string(&event).unwrap();
        assert!(!json.contains("secret"), "{json}");
        assert_eq!(event.headers["authorization"], "[redacted]");
        assert_eq!(event.headers["x-multi"], "a, b");
        assert!(event.headers["x-long"].len() <= MAX_VALUE);
        assert_eq!(event.query.as_deref(), Some("user=x"));
    }

    #[test]
    fn a_recorded_event_holds_little_of_what_the_client_sent() {
        let audit = AuditLog::disabled(counter());
        let mut sent = event("/", &HeaderMap::new()).detail("é".repeat(1 << 20));
        sent.host = "h".repeat(1 << 16);
        sent.method = "M".repeat(1 << 16);
        let held = audit.record(sent);
        assert!(held.detail.as_ref().unwrap().capacity() <= MAX_DETAIL);
        assert!(held.host.capacity() <= MAX_VALUE);
        assert!(held.method.capacity() <= MAX_VALUE);
    }

    fn event(uri: &str, headers: &HeaderMap) -> SecurityEvent {
        let ctx = RequestContext::default();
        let uri: Uri = uri.parse().unwrap();
        SecurityEvent::new(&ctx, "GET", &uri, headers, "block", "rule", 403)
    }

    #[test]
    fn redacts_secret_parameters_and_keeps_the_rest() {
        let headers = HeaderMap::new();
        for (query, want) in [
            (
                "q=1'+OR+1=1&password=hunter2&page=2",
                "q=1'+OR+1=1&password=[redacted]&page=2",
            ),
            // Any case and spelling of the name, encoded or nested.
            (
                "Access-Token=a&API_KEY=b&apiKey=c",
                "Access-Token=[redacted]&API_KEY=[redacted]&apiKey=[redacted]",
            ),
            (
                "pass%77ord=a&user%5Bpwd%5D=b",
                "pass%77ord=[redacted]&user%5Bpwd%5D=[redacted]",
            ),
            (
                "token=a&x=1&token=b",
                "token=[redacted]&x=1&token=[redacted]",
            ),
            // `;` before a secret and inside one, `=` inside one.
            (
                "a=1;sig=abc&password=x;y&z=2",
                "a=1;sig=[redacted]&password=[redacted]&z=2",
            ),
            ("key=a=b&monkey=banana", "key=[redacted]&monkey=banana"),
            (
                "token=&secret&keyword=x&sort=asc",
                "token=&secret&keyword=x&sort=asc",
            ),
        ] {
            let got = event(&format!("/s?{query}"), &headers).query;
            assert_eq!(got.as_deref(), Some(want), "{query}");
        }
    }

    #[test]
    fn redacts_secrets_in_paths_and_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "referer",
            "https://a.test/r;jsessionid=S1?next=/x&code=1&token=S2#access_token=S3"
                .parse()
                .unwrap(),
        );
        headers.insert("x-original-url", "/a?client_secret=S4".parse().unwrap());
        headers.insert("x-csrf-token", "S5".parse().unwrap());
        headers.insert("x-amz-security-token", "S6".parse().unwrap());
        headers.insert("sec-websocket-key", "dGhl".parse().unwrap());
        let event = event("/app;jsessionid=S7/b;v=2?x=1", &headers);
        assert_eq!(event.path, "/app;jsessionid=[redacted]/b;v=2");
        assert_eq!(
            event.headers["referer"],
            "https://a.test/r;jsessionid=[redacted]?next=/x&code=1&token=[redacted]"
        );
        assert_eq!(
            event.headers["x-original-url"],
            "/a?client_secret=[redacted]"
        );
        assert_eq!(event.headers["x-csrf-token"], REDACTION);
        assert_eq!(event.headers["sec-websocket-key"], "dGhl");
        let json = wafi_common::json::to_string(&event).unwrap();
        for s in 1..=7 {
            assert!(!json.contains(&format!("S{s}")), "S{s}: {json}");
        }
    }

    #[test]
    fn a_secret_cut_by_the_clip_stays_redacted() {
        let headers = HeaderMap::new();
        for pad in 480..MAX_VALUE + 8 {
            let uri = format!("/s?{}&password=hunter2hunter2", "a".repeat(pad));
            let query = event(&uri, &headers).query.unwrap();
            assert!(query.len() <= MAX_VALUE && !query.contains("hunter"));
        }
        let uri = format!("/s?{}", "token=abcdef&".repeat(2000));
        let query = event(&uri, &headers).query.unwrap();
        assert!(query.len() <= MAX_VALUE && !query.contains("abc"));
    }

    fn redactor(config: &str) -> anyhow::Result<Option<Redactor>> {
        wafi_common::json::from_str::<RedactConfig>(config)?.compile()
    }

    #[test]
    fn configured_names_and_patterns_are_redacted_before_events_are_kept() {
        let redact: RedactConfig = wafi_common::json::from_str(
            r#"{"names": ["Code", "x-ticket"], "detectors": ["credit_card", "jwt", "private_key"],
                "patterns": ["/reset/[0-9a-f]{8,}", "ACME-[0-9]{6}"]}"#,
        )
        .unwrap();
        let log = AuditLog {
            redactor: redact.compile().unwrap().map(Arc::new),
            ..AuditLog::disabled(counter())
        };
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJl";
        let mut headers = HeaderMap::new();
        headers.insert("x-ticket", "T1".parse().unwrap());
        headers.insert("x-note", "card 4111 1111 1111 1111 ok".parse().unwrap());
        headers.insert(
            "referer",
            "https://a.test/cb;code=C1?code=C2&next=ACME%2D123456&x=1"
                .parse()
                .unwrap(),
        );
        headers.insert("user-agent", format!("probe {jwt}").parse().unwrap());
        let uri = "/reset/0123456789abcdef/%41CME-654321/x;code=C3?code=C4&c=4111%201111%201111%201111&q=1+OR+1=1&ACME-222222=1";
        let ctx = RequestContext::default();
        let event = SecurityEvent::new(
            &ctx,
            "GET",
            &uri.parse().unwrap(),
            &headers,
            "block",
            "rule",
            403,
        )
        .detail("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY----- and ACME-333333");
        log.record(event);
        let event = log.recent(1, |_| true).remove(0);
        assert_eq!(
            event.path,
            "[REDACTED:pattern1]/[redacted]/x;code=[redacted]"
        );
        assert_eq!(
            event.query.as_deref(),
            Some("code=[redacted]&c=[redacted]&q=1+OR+1=1&[redacted]")
        );
        assert_eq!(event.headers["x-ticket"], REDACTION);
        assert_eq!(event.headers["x-note"], "card [REDACTED:credit_card] ok");
        assert_eq!(
            event.headers["referer"],
            "https://a.test/cb;code=[redacted]?code=[redacted]&next=[redacted]&x=1"
        );
        assert_eq!(event.headers["user-agent"], "probe [REDACTED:jwt]");
        assert_eq!(event.user_agent.as_deref(), Some("probe [REDACTED:jwt]"));
        assert_eq!(
            event.detail.as_deref(),
            Some("[REDACTED:private_key] and [REDACTED:pattern2]")
        );
    }

    #[test]
    fn the_other_logs_redact_as_configured_too() {
        let redactor = redactor(r#"{"names": ["ssn"], "patterns": ["ACME-[0-9]{6}"]}"#)
            .unwrap()
            .unwrap();
        let shown = |path: &str| redacted_path_with(path, Some(&redactor)).into_owned();
        assert_eq!(
            shown("/a;ssn=123;v=1/%41CME-654321/ACME-222222"),
            "/a;ssn=[redacted]/[redacted]/[REDACTED:pattern1]"
        );
        assert_eq!(shown("/a;jsessionid=S1"), "/a;jsessionid=[redacted]");
        assert!(matches!(
            redacted_path_with("/a/b%20c", Some(&redactor)),
            Cow::Borrowed(_)
        ));
        let record = crate::reqlog::RequestRecord {
            endpoint: "a.test/u;ssn=9".into(),
            user_agent: Some("probe ACME-111111".into()),
            ..Default::default()
        };
        assert_eq!(shown(&record.endpoint), "a.test/u;ssn=[redacted]");
        let mut agent = record.user_agent.unwrap();
        redactor.scrub(&mut agent);
        assert_eq!(agent, "probe [REDACTED:pattern1]");
    }

    #[test]
    fn redaction_is_off_by_default_and_checked_at_load() {
        assert!(redactor("{}").unwrap().is_none());
        for bad in [
            r#"{"names": ["--"]}"#,
            r#"{"detectors": ["nope"]}"#,
            r#"{"patterns": ["("]}"#,
            r#"{"patterns": ["a{1000}{1000}{1000}"]}"#,
            r#"{"other": 1}"#,
        ] {
            assert!(redactor(bad).is_err(), "{bad}");
        }
        let many = format!(r#"{{"patterns": [{}"x"]}}"#, "\"x\",".repeat(32));
        assert!(redactor(&many).is_err());
        let long = format!(
            r#"{{"patterns": ["{}"]}}"#,
            "x".repeat(MAX_PATTERN_BYTES + 1)
        );
        assert!(redactor(&long).is_err());
    }

    fn counter() -> wafi_common::metrics::IntCounter {
        wafi_common::metrics::IntCounter::new("dropped", "dropped").unwrap()
    }
}
