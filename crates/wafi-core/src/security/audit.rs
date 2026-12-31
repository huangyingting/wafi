//! Security audit log: one JSON line per security decision (block, rate
//! limit, ban, challenge, WAF detection, logged rule match). Records pass
//! through a bounded channel; when it is full they are dropped and counted,
//! so auditing never slows requests down.
//!
//! Credential headers are not written, nor is the value of a parameter or
//! header whose name says it holds a secret ([`is_secret_name`]).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use wafi_http_types::{HeaderMap, Uri};

use super::RequestContext;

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

/// Whether a parameter, header or field of this name holds a secret. Only
/// letters and digits count, so `api_key`, `Api-Key` and `apiKey` are one.
pub(crate) fn is_secret_name(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "authkey",
        "signature",
        "credential",
        "assertion",
        "jwt",
        "sessionid",
        "sessid",
    ];
    // Too common inside other words to match anywhere (`monkey`, `design`).
    const WHOLE: &[&str] = &[
        "pass",
        "key",
        "sig",
        "auth",
        "authorization",
        "cookie",
        "session",
        "otp",
    ];
    let name: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    WHOLE.contains(&name.as_str()) || PARTS.iter().any(|p| name.contains(p))
}

/// Append `part`, the parameters between two `&`, with a secret's value
/// redacted. `;` and `#` start a parameter for some readers and belong to
/// the value for others, so the value runs to the end of `part`.
fn push_redacted(out: &mut String, part: &str) {
    let mut at = 0;
    for pair in part.split([';', '#']) {
        if let Some((name, _)) = pair.split_once('=')
            && at + name.len() + 1 < part.len()
        {
            let name_end = at + name.len();
            let name = wafi_common::codec::percent::decode_form_part(name.as_bytes());
            if is_secret_name(&String::from_utf8_lossy(&name)) {
                out.push_str(&part[..=name_end]);
                out.push_str(REDACTION);
                return;
            }
        }
        at += pair.len() + 1;
    }
    out.push_str(part);
}

fn redact_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for (i, part) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        push_redacted(&mut out, part);
    }
    out
}

/// [`redact_path`] for the logs beside the audit log, without a copy of a
/// path that has no parameter.
pub(crate) fn redacted_path(path: &str) -> Cow<'_, str> {
    if path.contains(';') {
        Cow::Owned(redact_path(path))
    } else {
        Cow::Borrowed(path)
    }
}

/// `path` with its secret matrix parameters (`;jsessionid=...`) redacted.
fn redact_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match segment.split_once(';') {
            Some((head, params)) => {
                out.push_str(head);
                out.push(';');
                push_redacted(&mut out, params);
            }
            None => out.push_str(segment),
        }
    }
    out
}

fn redact_url(url: &str) -> String {
    match url.find(['?', '#']) {
        Some(i) => format!(
            "{}{}{}",
            redact_path(&url[..i]),
            &url[i..=i],
            redact_query(&url[i + 1..])
        ),
        None => redact_path(url),
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SecurityEvent {
    pub ts: f64,
    pub request_id: String,
    /// block | rate_limit | ban | challenge | detect | log | dry_run | allow
    pub action: String,
    /// rule | waf | ban | auto_ban | origin | ip_rate | admin | ...
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waf_rules: Vec<String>,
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
}

fn clip(s: &str) -> String {
    let mut end = s.len().min(MAX_VALUE);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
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
        let mut redacted = BTreeMap::new();
        for (name, value) in headers.iter().take(MAX_HEADERS) {
            let n = name.as_str();
            let v = if REDACTED.contains(&n) || is_secret_name(n) {
                REDACTION.to_string()
            } else {
                let v = clip(&String::from_utf8_lossy(value.as_bytes()));
                if URL_HEADERS.contains(&n) {
                    clip(&redact_url(&v))
                } else {
                    v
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
            action: action.into(),
            source: source.into(),
            status,
            client_ip: ctx.ip.to_string(),
            country: ctx.geo.country.clone(),
            asn: ctx.geo.asn,
            site: ctx.site.clone(),
            host: ctx.host.clone(),
            method: method.into(),
            // Clipped first, which bounds the work: a value kept by the
            // clip has its name before it.
            path: clip(&redact_path(&clip(uri.path()))),
            query: uri.query().map(|q| clip(&redact_query(&clip(q)))),
            user_agent: headers
                .get(wafi_http_types::header::USER_AGENT)
                .map(|v| clip(&String::from_utf8_lossy(v.as_bytes()))),
            headers: redacted,
            ja4: ctx.ja4.as_deref().map(str::to_string),
            h2: ctx.h2.as_deref().map(str::to_string),
            ..Default::default()
        }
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
    tx: Option<mpsc::Sender<SecurityEvent>>,
    dropped: wafi_common::metrics::IntCounter,
    /// The latest events, for the console (with or without a log file).
    recent: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<SecurityEvent>>>,
}

/// Events kept in memory for the console.
const RECENT: usize = 1000;

impl AuditLog {
    pub fn disabled(dropped: wafi_common::metrics::IntCounter) -> Self {
        Self {
            tx: None,
            dropped,
            recent: Default::default(),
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
            .cloned()
            .collect()
    }

    /// Write events to `path` (JSON lines) and/or hand them to exporters.
    pub fn spawn(
        path: Option<PathBuf>,
        exporters: super::export::Exporters,
        dropped: wafi_common::metrics::IntCounter,
    ) -> anyhow::Result<Self> {
        if path.is_none() && exporters.is_empty() {
            return Ok(Self::disabled(dropped));
        }
        if let Some(dir) = path.as_ref().and_then(|p| p.parent()) {
            std::fs::create_dir_all(dir)?;
        }
        let (tx, mut rx) = mpsc::channel::<SecurityEvent>(16_384);
        tokio::spawn(async move {
            let mut file = None;
            let mut buf = Vec::with_capacity(64 * 1024);
            while let Some(first) = rx.recv().await {
                buf.clear();
                for event in std::iter::once(first)
                    .chain(std::iter::from_fn(|| rx.try_recv().ok()).take(511))
                {
                    let event = std::sync::Arc::new(event);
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
        })
    }

    pub fn record(&self, event: SecurityEvent) {
        {
            let mut recent = self.recent.lock().unwrap();
            if recent.len() == RECENT {
                recent.pop_front();
            }
            recent.push_back(event.clone());
        }
        if let Some(tx) = &self.tx
            && tx.try_send(event).is_err()
        {
            self.dropped.inc();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
