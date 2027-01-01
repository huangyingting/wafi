//! `security_headers_changed` (`client_scripts`, #80): the security headers
//! of the HTML pages are remembered per page as browsers got them, and a
//! change is audited (PCI DSS 11.6.1). The first sight of a page is its
//! baseline.
//!
//! An upstream may vary its headers on what a client sends, so nothing here
//! grows with that: the pages kept per site are bounded, one change is
//! audited once a day, and a page and a site have a daily budget of alerts.
//! Responses are only compared on the request path; alerts are queued and
//! audited by the periodic pass.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::sha256::Sha256;
use wafi_http_types::HeaderMap;

use super::monitor::{load, store};
use super::{MAX_VALUE, is_html, truncate};

/// The headers watched.
const WATCHED: [&str; 10] = [
    "content-security-policy",
    "content-security-policy-report-only",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "permissions-policy",
    "referrer-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
];
/// Pages remembered per site; the least visited make room.
const MAX_KEPT: usize = 256;
/// A longer value is kept as its start and its digest.
const MAX_HEADER: usize = 512;
/// A value as an alert shows it.
const MAX_SHOWN: usize = 200;
/// Alerts per page and per site in a day.
const PAGE_ALERTS: usize = 4;
const SITE_ALERTS: usize = 64;
/// Alerts waiting for the periodic pass.
const MAX_PENDING: usize = 64;
const DAY: u64 = 86_400;

type Headers = BTreeMap<String, String>;

#[derive(Default, Serialize, Deserialize)]
struct Page {
    headers: Headers,
    last_seen: u64,
    count: u64,
    /// The changes audited in the last day: what changed to what, and when.
    recent: Vec<(String, u64)>,
}

#[derive(Default, Serialize, Deserialize)]
struct Site {
    pages: BTreeMap<String, Page>,
    /// When the last day's alerts were queued.
    alerts: Vec<u64>,
    /// Changes not audited because a budget was spent.
    suppressed: u64,
}

/// A change to audit.
#[derive(Clone, Debug, PartialEq)]
pub struct Changed {
    pub site: String,
    pub page: String,
    /// Names this change, the same on every instance.
    pub id: String,
    pub detail: String,
}

#[derive(Default)]
struct State {
    sites: BTreeMap<String, Site>,
    pending: Vec<Changed>,
    dirty: bool,
}

#[derive(Default)]
pub struct HeaderWatch {
    state: Mutex<State>,
    path: Option<PathBuf>,
}

impl HeaderWatch {
    pub fn open(state_dir: Option<&Path>) -> Self {
        let path = state_dir.map(|d| d.join("client_script_headers.json"));
        let sites = path.as_deref().map(load).unwrap_or_default();
        Self {
            state: Mutex::new(State {
                sites,
                ..State::default()
            }),
            path,
        }
    }

    /// Compare the headers of a `200` response to `GET page` with the ones
    /// the page had; other than HTML is not looked at.
    pub fn observe(&self, site: &str, page: &str, response: &HeaderMap, now: u64) {
        if !is_html(response) {
            return;
        }
        let headers = watched(response);
        let page = truncate(page, MAX_VALUE);
        let mut state = self.state.lock().unwrap();
        let State {
            sites,
            pending,
            dirty,
        } = &mut *state;
        if !sites.contains_key(site) {
            sites.insert(site.to_string(), Site::default());
        }
        let Some(kept) = sites.get_mut(site) else {
            return;
        };
        let Some(known) = kept.pages.get_mut(&page) else {
            if kept.pages.len() >= MAX_KEPT
                && let Some(least) = kept
                    .pages
                    .iter()
                    .min_by_key(|(_, p)| (p.count, p.last_seen))
                    .map(|(k, _)| k.clone())
            {
                kept.pages.remove(&least);
            }
            kept.pages.insert(
                page,
                Page {
                    headers,
                    last_seen: now,
                    count: 1,
                    recent: Vec::new(),
                },
            );
            *dirty = true;
            return;
        };
        known.count = known.count.saturating_add(1);
        known.last_seen = now;
        if known.headers == headers {
            return;
        }
        *dirty = true;
        let old = std::mem::replace(&mut known.headers, headers);
        let new = &known.headers;
        let id = change_id(&page, &old, new);
        known.recent.retain(|(_, at)| now < at.saturating_add(DAY));
        // A page that flips between two sets of headers is audited once each
        // way.
        if known.recent.iter().any(|(seen, _)| *seen == id) {
            return;
        }
        kept.alerts.retain(|at| now < at.saturating_add(DAY));
        if known.recent.len() >= PAGE_ALERTS
            || kept.alerts.len() >= SITE_ALERTS
            || pending.len() >= MAX_PENDING
        {
            kept.suppressed = kept.suppressed.saturating_add(1);
            return;
        }
        let mut detail = describe(&old, new);
        if known.recent.len() + 1 == PAGE_ALERTS {
            detail.push_str(" (more changes of this page are not audited for a day)");
        }
        known.recent.push((id.clone(), now));
        kept.alerts.push(now);
        pending.push(Changed {
            site: site.to_string(),
            page,
            id,
            detail,
        });
    }

    /// The changes queued since the last call.
    pub fn take(&self) -> Vec<Changed> {
        std::mem::take(&mut self.state.lock().unwrap().pending)
    }

    /// Changes of `site` that were not audited, a budget being spent.
    pub fn suppressed(&self, site: &str) -> u64 {
        let state = self.state.lock().unwrap();
        state.sites.get(site).map_or(0, |s| s.suppressed)
    }

    /// Forget `site`'s baselines.
    pub fn forget(&self, site: &str) {
        let mut state = self.state.lock().unwrap();
        state.pending.retain(|c| c.site != site);
        state.dirty |= state.sites.remove(site).is_some();
    }

    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut state = self.state.lock().unwrap();
        if std::mem::take(&mut state.dirty) {
            store(path, &state.sites);
        }
    }
}

/// The watched headers of a response, `'nonce-…'` values taken out.
fn watched(response: &HeaderMap) -> Headers {
    let mut out = Headers::new();
    for name in WATCHED {
        let mut value = String::new();
        for (i, v) in response.get_all(name).iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            value.push_str(&String::from_utf8_lossy(v.as_bytes()));
        }
        if !response.contains_key(name) {
            continue;
        }
        if name.starts_with("content-security-policy") {
            value = without_nonces(&value);
        }
        if value.len() > MAX_HEADER {
            let digest = hex16(&value);
            value = format!("{}...#{digest}", truncate(&value, MAX_HEADER - 20));
        }
        out.insert(name.to_string(), value);
    }
    out
}

/// A nonce differs on every response: `'nonce-abc'` reads as `'nonce-*'`.
fn without_nonces(policy: &str) -> String {
    let lower = policy.to_ascii_lowercase();
    let mut out = String::with_capacity(policy.len());
    let mut done = 0;
    while let Some(at) = lower[done..].find("'nonce-") {
        let start = done + at + "'nonce-".len();
        let Some(end) = lower[start..].find('\'') else {
            break;
        };
        out.push_str(&policy[done..start]);
        out.push('*');
        done = start + end;
    }
    out.push_str(&policy[done..]);
    out
}

fn hex16(text: &str) -> String {
    let digest = Sha256::digest(text);
    let id = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    format!("{id:016x}")
}

fn change_id(page: &str, old: &Headers, new: &Headers) -> String {
    hex16(&json::to_string(&(page, old, new)).unwrap_or_default())
}

/// The headers that differ, before and after.
fn describe(old: &Headers, new: &Headers) -> String {
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    let show = |v: Option<&String>| match v {
        None => "(absent)".to_string(),
        Some(v) if v.len() > MAX_SHOWN => format!("\"{}...\"", truncate(v, MAX_SHOWN)),
        Some(v) => format!("\"{v}\""),
    };
    names
        .into_iter()
        .filter(|n| old.get(*n) != new.get(*n))
        .map(|n| format!("{n}: {} -> {}", show(old.get(n)), show(new.get(n))))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use wafi_http_types::{HeaderName, HeaderValue, header};

    use super::*;

    fn response(headers: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        for (name, value) in headers {
            map.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    const HSTS: (&str, &str) = ("strict-transport-security", "max-age=600");

    #[test]
    fn a_change_is_audited_once_each_way() {
        let watch = HeaderWatch::default();
        let both = response(&[HSTS, ("x-frame-options", "DENY")]);
        watch.observe("shop", "/pay", &both, 100);
        watch.observe("shop", "/pay", &both, 101);
        assert!(watch.take().is_empty(), "the baseline");
        let weaker = response(&[("x-frame-options", "SAMEORIGIN")]);
        watch.observe("shop", "/pay", &weaker, 102);
        let found = watch.take();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].page, "/pay");
        assert_eq!(
            found[0].detail,
            "strict-transport-security: \"max-age=600\" -> (absent); \
             x-frame-options: \"DENY\" -> \"SAMEORIGIN\""
        );
        // Back again is a change too; flapping after that is not audited.
        for i in 0..20 {
            watch.observe("shop", "/pay", &both, 103 + i);
            watch.observe("shop", "/pay", &weaker, 103 + i);
        }
        assert_eq!(watch.take().len(), 1);
        // A day later it is news again.
        watch.observe("shop", "/pay", &both, 200 + DAY);
        assert_eq!(watch.take().len(), 1);
        // Other content is not looked at.
        watch.observe("shop", "/pay", &HeaderMap::new(), 300 + DAY);
        assert!(watch.take().is_empty());
    }

    #[test]
    fn nonces_and_values_that_vary_do_not_flood() {
        let watch = HeaderWatch::default();
        let csp = |nonce: usize| {
            let policy = format!("script-src 'Nonce-{nonce}' 'self'");
            response(&[("content-security-policy", &policy)])
        };
        for i in 0..100 {
            watch.observe("shop", "/", &csp(i), 100);
        }
        assert!(watch.take().is_empty());
        let random = |i: usize| response(&[("x-frame-options", &format!("v{i}"))]);
        for page in 0..MAX_KEPT + 50 {
            for i in 0..10 {
                watch.observe("shop", &format!("/p{page}"), &random(i), 100);
            }
        }
        assert!(watch.take().len() <= MAX_PENDING);
        assert!(watch.suppressed("shop") > 0);
        let state = watch.state.lock().unwrap();
        assert_eq!(state.sites["shop"].pages.len(), MAX_KEPT);
        assert!(state.sites["shop"].alerts.len() <= SITE_ALERTS);
    }

    #[test]
    fn a_long_value_still_changes_past_what_is_kept() {
        let watch = HeaderWatch::default();
        let long = |tail: &str| {
            let policy = format!("default-src {}{tail}", "a".repeat(2000));
            response(&[("content-security-policy", &policy)])
        };
        watch.observe("shop", "/", &long("x"), 1);
        watch.observe("shop", "/", &long("y"), 2);
        let found = watch.take();
        assert_eq!(found.len(), 1);
        assert!(found[0].detail.len() < 600, "{}", found[0].detail);
    }

    #[test]
    fn baselines_survive_a_restart() {
        let dir = wafi_common::scratch::Scratch::dir("client-script-headers");
        let watch = HeaderWatch::open(Some(&dir));
        watch.observe("shop", "/", &response(&[HSTS]), 1);
        watch.save();
        let again = HeaderWatch::open(Some(&dir));
        again.observe("shop", "/", &response(&[]), 2);
        assert_eq!(again.take().len(), 1);
        again.forget("shop");
        again.observe("shop", "/", &response(&[HSTS]), 3);
        assert!(again.take().is_empty(), "a new baseline");
    }
}
