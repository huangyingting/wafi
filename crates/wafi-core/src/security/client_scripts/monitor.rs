//! Watching the scripts the inventory names
//! (`client_scripts.fetch_interval_secs`, #80): each https script enough
//! addresses reported is fetched and its SHA-384 kept. A script seen for the
//! first time is audited as `client_script_new`, content not seen before as
//! `client_script_changed`. A script that differs between two fetches in a
//! row is volatile (built per request): its changes are not audited until it
//! stays the same for a few checks.
//!
//! The URLs come from reports anyone can send, so a fetch goes only to public
//! addresses, over https and without credentials, bounded in size and time,
//! and only for URLs at least [`FEW_REPORTERS`](super::FEW_REPORTERS)
//! addresses reported. A URL is fetched without its query string, which the
//! inventory does not keep.
//!
//! With `[security.redis]`, one instance checks a script each interval and the
//! history is shared (`csm:<site>`); otherwise it is kept in
//! `<state_dir>/client_scripts.json`.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use aws_lc_rs::digest;
use serde::{Deserialize, Serialize};
use wafi_common::codec::base64;
use wafi_common::json;
use wafi_common::sha256::Sha256;
use wafi_http::client::{Client, Redirect, Resolve, Resolving};
use wafi_http_types::header;

use super::{Item, Kind, MAX_VALUE};
use crate::security::Security;
use crate::security::audit::SecurityEvent;
use crate::security::shared::{Shared, attempt};

/// The largest script read.
pub const MAX_SCRIPT_BYTES: usize = 5 * 1024 * 1024;
/// The whole of one fetch, redirects included.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 3;
/// Scripts watched per site.
const MAX_SCRIPTS: usize = 512;
/// Contents remembered per script.
const MAX_VERSIONS: usize = 8;
/// Scripts checked per site and pass, so that a full inventory does not fetch
/// at once.
const CHECKS_PER_PASS: usize = 32;
/// Checks without a change after which a script is no longer volatile.
const STABLE_AFTER: u8 = 3;
const MAX_ERROR: usize = 200;
/// The largest history file read.
const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;
const REDIS_TTL_SECS: u64 = 30 * 24 * 3600;

/// One content of a script.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Version {
    /// As an `integrity` attribute takes it: `sha384-<base64>`.
    pub sha384: String,
    pub bytes: u64,
    pub first_seen: u64,
}

/// What is known of one script's content.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Record {
    /// When it was last fetched or tried.
    pub checked: u64,
    /// The content last fetched; empty until one is.
    pub current: String,
    /// The contents seen, oldest first.
    pub versions: Vec<Version>,
    /// It differed between two fetches in a row.
    pub volatile: bool,
    /// Checks since it last changed.
    pub unchanged: u8,
    /// Why the last fetch failed.
    pub error: Option<String>,
}

/// What a check found worth auditing.
#[derive(Clone, Debug, PartialEq)]
pub struct Alert {
    pub site: String,
    pub url: String,
    /// A page it was reported on.
    pub page: String,
    /// The content fetched, empty when the fetch failed.
    pub sha384: String,
    /// The content before; `None` for a script seen for the first time.
    pub previous: Option<String>,
    pub bytes: u64,
    pub volatile: bool,
    /// No other watched script of the site is on this host.
    pub new_host: bool,
    pub error: Option<String>,
}

impl Alert {
    pub fn rule(&self) -> &'static str {
        match self.previous {
            None => "client_script_new",
            Some(_) => "client_script_changed",
        }
    }

    pub fn event(&self) -> SecurityEvent {
        let mut detail = format!("url={}", self.url);
        if self.new_host {
            detail.push_str(" new_host");
        }
        if let Some(error) = &self.error {
            detail.push_str(" not fetched: ");
            detail.push_str(error);
        } else {
            detail.push_str(&format!(" {} bytes={}", self.sha384, self.bytes));
        }
        if let Some(previous) = &self.previous {
            detail.push_str(" previous=");
            detail.push_str(previous);
        }
        if self.volatile {
            detail.push_str(" volatile");
        }
        SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "detect".into(),
            source: "client_scripts".into(),
            rule: Some(self.rule().into()),
            site: Some(self.site.clone()),
            path: self.page.clone(),
            detail: Some(detail),
            ..Default::default()
        }
    }
}

/// Where a script is fetched from: the URL, its host and its addresses;
/// refused unless all of them are public.
type Target = fn(&str) -> anyhow::Result<(String, String, Vec<SocketAddr>)>;

/// How scripts are fetched. Only tests take anything but the public-address
/// check and the platform's trust.
struct Fetcher {
    target: Target,
    tls: Option<rustls::ClientConfig>,
}

impl Default for Fetcher {
    fn default() -> Self {
        Self {
            target: crate::security::feeds::validate_public_feed_target,
            tls: None,
        }
    }
}

impl Fetcher {
    /// The script's digest and size.
    async fn fetch(&self, url: &str) -> anyhow::Result<(String, u64)> {
        tokio::time::timeout(FETCH_TIMEOUT, self.follow(url))
            .await
            .map_err(|_| anyhow::anyhow!("timed out"))?
    }

    async fn follow(&self, url: &str) -> anyhow::Result<(String, u64)> {
        let mut url = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let target = self.target;
            let asked = url.clone();
            let (canonical, host, addrs) = tokio::task::spawn_blocking(move || target(&asked))
                .await
                .context("name lookup failed")?
                .context("refused")?;
            let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
            anyhow::ensure!(
                !ips.is_empty() && !ips.iter().any(|ip| crate::is_forbidden_backend_ip(*ip)),
                "refused: a forbidden address for {host}"
            );
            let mut builder = Client::builder()
                .redirect(Redirect::none())
                .no_proxy()
                .https_only(true)
                // Connect to the addresses checked, and to nothing else.
                .dns_resolver(Arc::new(Pinned(ips)))
                .timeout(FETCH_TIMEOUT);
            if let Some(tls) = &self.tls {
                builder = builder.use_preconfigured_tls(tls.clone());
            }
            let mut response = builder
                .build()?
                .get(&canonical)
                .header(header::USER_AGENT, "WaFi-script-monitor")
                .send()
                .await?;
            let status = response.status();
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .context("redirect without a location")?;
                url = resolve(&canonical, location)?;
                continue;
            }
            anyhow::ensure!(status.as_u16() == 200, "status {}", status.as_u16());
            let mut hash = digest::Context::new(&digest::SHA384);
            let mut bytes = 0usize;
            while let Some(chunk) = response.chunk().await? {
                bytes += chunk.len();
                anyhow::ensure!(
                    bytes <= MAX_SCRIPT_BYTES,
                    "larger than {MAX_SCRIPT_BYTES} bytes"
                );
                hash.update(&chunk);
            }
            anyhow::ensure!(bytes > 0, "empty");
            return Ok((
                format!("sha384-{}", base64::encode(hash.finish().as_ref())),
                bytes as u64,
            ));
        }
        anyhow::bail!("more than {MAX_REDIRECTS} redirects")
    }
}

/// The addresses a fetch was checked against, for whatever name is asked.
struct Pinned(Vec<IpAddr>);

impl Resolve for Pinned {
    fn resolve(&self, _host: &str) -> Resolving {
        let ips = self.0.clone();
        Box::pin(async move { Ok(ips) })
    }
}

/// A redirect's target, from the URL that gave it.
fn resolve(base: &str, location: &str) -> anyhow::Result<String> {
    anyhow::ensure!(location.len() <= 4096, "redirect too long");
    if location.contains("://") {
        return Ok(location.to_string());
    }
    if location.starts_with("//") {
        return Ok(format!("https:{location}"));
    }
    let after_scheme = base.find("://").map_or(0, |i| i + 3);
    let base = base.split(['?', '#']).next().unwrap_or(base);
    let slash = base[after_scheme..]
        .find('/')
        .map_or(base.len(), |i| after_scheme + i);
    if location.starts_with('/') {
        return Ok(format!("{}{location}", &base[..slash]));
    }
    let dir = base[slash..].rfind('/').map_or(base.len(), |i| slash + i);
    Ok(format!("{}/{location}", &base[..dir]))
}

type Records = BTreeMap<String, BTreeMap<String, Record>>;

/// The watched scripts of every site.
#[derive(Default)]
pub struct Monitor {
    records: Mutex<Records>,
    fetcher: Fetcher,
    path: Option<PathBuf>,
}

impl Monitor {
    /// With the history kept in `state_dir`, when given.
    pub fn open(state_dir: Option<&Path>) -> Self {
        let path = state_dir.map(|d| d.join("client_scripts.json"));
        let records = path.as_deref().map(load).unwrap_or_default();
        Self {
            records: Mutex::new(records),
            fetcher: Fetcher::default(),
            path,
        }
    }

    /// The history of `site`'s scripts, with other instances' when shared.
    pub async fn records(&self, site: &str, shared: Option<&Shared>) -> BTreeMap<String, Record> {
        let mut records = self
            .records
            .lock()
            .unwrap()
            .get(site)
            .cloned()
            .unwrap_or_default();
        if let Some(shared) = shared
            && let Some(remote) = attempt(shared, "client_scripts", async {
                let conn = shared.conn().await?;
                conn.hgetall(&shared.key_for(&format!("csm:{site}"))).await
            })
            .await
        {
            for (url, record) in remote {
                if let Ok(record) = json::from_str::<Record>(&record) {
                    let kept = records.entry(url).or_default();
                    if record.checked >= kept.checked {
                        *kept = record;
                    }
                }
            }
        }
        records
    }

    pub(super) fn forget(&self, site: &str) {
        self.records.lock().unwrap().remove(site);
        self.save();
    }

    /// Delete the shared history of `site`.
    pub(super) async fn clear_shared(&self, site: &str, shared: &Shared) -> anyhow::Result<()> {
        let conn = shared.conn().await?;
        let hash = shared.key_for(&format!("csm:{site}"));
        for url in conn.hgetall(&hash).await?.keys() {
            conn.del(&lock_key(shared, site, url)).await?;
        }
        conn.del(&hash).await
    }

    fn save(&self) {
        if let Some(path) = &self.path {
            store(path, &*self.records.lock().unwrap());
        }
    }

    /// Check `site`'s scripts among `candidates` (URL, page) not checked for
    /// `interval` seconds, at most `budget` of them.
    async fn check(
        &self,
        site: &str,
        interval: u64,
        candidates: &[(String, String)],
        shared: Option<&Shared>,
        now: u64,
        budget: &mut usize,
    ) -> Vec<Alert> {
        let watched: HashSet<&str> = candidates.iter().map(|(u, _)| u.as_str()).collect();
        let mut alerts = Vec::new();
        // The longest unchecked first: a budget smaller than what is due still
        // reaches all of it.
        let mut order: Vec<&(String, String)> = candidates.iter().collect();
        if let Some(known) = self.records.lock().unwrap().get(site) {
            order.sort_by_cached_key(|(url, _)| known.get(url).map_or(0, |r| r.checked));
        }
        for (url, page) in order {
            if *budget == 0 {
                break;
            }
            let local = self
                .records
                .lock()
                .unwrap()
                .get(site)
                .and_then(|s| s.get(url))
                .cloned();
            if local
                .as_ref()
                .is_some_and(|r| now < r.checked.saturating_add(interval))
            {
                continue;
            }
            let mut record = local;
            if let Some(shared) = shared {
                // Another instance has it for this interval. With Redis down,
                // each instance checks on its own.
                if attempt(shared, "client_scripts", claim(shared, site, url, interval)).await
                    == Some(false)
                {
                    continue;
                }
                if let Some(remote) = attempt(shared, "client_scripts", read(shared, site, url))
                    .await
                    .flatten()
                {
                    record = Some(remote);
                }
            }
            if let Some(recent) = record
                .as_ref()
                .filter(|r| now < r.checked.saturating_add(interval))
            {
                self.keep(site, url, recent.clone(), &watched);
                continue;
            }
            if record.is_none() && !self.has_room(site, &watched) {
                continue;
            }
            *budget -= 1;
            let new_host = record.is_none() && self.new_host(site, url);
            let (record, alert) = self.observe(url, record, now).await;
            let dropped = self.keep(site, url, record.clone(), &watched);
            if let Some(shared) = shared {
                attempt(shared, "client_scripts", async {
                    write(shared, site, url, &record).await?;
                    if let Some(dropped) = &dropped {
                        let conn = shared.conn().await?;
                        let hash = shared.key_for(&format!("csm:{site}"));
                        conn.hdel(&hash, &[dropped]).await?;
                    }
                    Ok(())
                })
                .await;
            }
            if let Some(mut alert) = alert {
                alert.site = site.to_string();
                alert.page = page.clone();
                alert.new_host = new_host;
                alerts.push(alert);
            }
        }
        alerts
    }

    fn new_host(&self, site: &str, url: &str) -> bool {
        let host = host_of(url);
        !self
            .records
            .lock()
            .unwrap()
            .get(site)
            .is_some_and(|s| s.keys().any(|u| host_of(u) == host))
    }

    /// Whether `site` can take another script: it has space, or one no
    /// longer watched to drop.
    fn has_room(&self, site: &str, watched: &HashSet<&str>) -> bool {
        self.records.lock().unwrap().get(site).is_none_or(|s| {
            s.len() < MAX_SCRIPTS || s.keys().any(|u| !watched.contains(u.as_str()))
        })
    }

    /// Store a record. A full site first drops the script checked longest
    /// ago among those no longer watched, which is returned.
    fn keep(
        &self,
        site: &str,
        url: &str,
        record: Record,
        watched: &HashSet<&str>,
    ) -> Option<String> {
        let mut records = self.records.lock().unwrap();
        let site = records.entry(site.to_string()).or_default();
        let mut dropped = None;
        if !site.contains_key(url) && site.len() >= MAX_SCRIPTS {
            dropped = site
                .iter()
                .filter(|(u, _)| !watched.contains(u.as_str()))
                .min_by_key(|(_, r)| r.checked)
                .map(|(u, _)| u.clone());
            site.remove(dropped.as_ref()?);
        }
        site.insert(url.to_string(), record);
        dropped
    }

    /// Fetch `url` and fold what it holds into its record.
    async fn observe(
        &self,
        url: &str,
        record: Option<Record>,
        now: u64,
    ) -> (Record, Option<Alert>) {
        let first = record.is_none();
        let mut r = record.unwrap_or_default();
        r.checked = now;
        let alert = |sha384: String, previous, bytes, volatile, error| Alert {
            site: String::new(),
            url: url.to_string(),
            page: String::new(),
            sha384,
            previous,
            bytes,
            volatile,
            new_host: false,
            error,
        };
        let (sha, bytes) = match self.fetcher.fetch(url).await {
            Ok(found) => found,
            Err(e) => {
                let mut error = format!("{e:#}");
                error = super::truncate(&error, MAX_ERROR);
                r.error = Some(error.clone());
                let new = first.then(|| alert(String::new(), None, 0, false, Some(error)));
                return (r, new);
            }
        };
        r.error = None;
        if r.versions.iter().any(|v| v.sha384 == sha) {
            if r.current == sha {
                r.unchanged = r.unchanged.saturating_add(1);
                if r.unchanged >= STABLE_AFTER {
                    r.volatile = false;
                }
            } else {
                r.current = sha;
                r.unchanged = 0;
            }
            return (r, None);
        }
        let was_volatile = r.volatile;
        if !was_volatile
            && let Ok((again, _)) = self.fetcher.fetch(url).await
            && again != sha
            && !r.versions.iter().any(|v| v.sha384 == again)
        {
            r.volatile = true;
        }
        let previous = std::mem::replace(&mut r.current, sha.clone());
        r.unchanged = 0;
        r.versions.push(Version {
            sha384: sha.clone(),
            bytes,
            first_seen: now,
        });
        if r.versions.len() > MAX_VERSIONS {
            r.versions.remove(0);
        }
        let found = if first {
            Some(alert(sha, None, bytes, r.volatile, None))
        } else if previous.is_empty() || was_volatile {
            // The first content of a script already reported as new, or one
            // known to change on every fetch.
            None
        } else {
            Some(alert(sha, Some(previous), bytes, r.volatile, None))
        };
        (r, found)
    }
}

fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest)
}

/// A state file of `client_scripts`, empty when absent or unreadable.
pub(super) fn load<T: serde::de::DeserializeOwned + Default + 'static>(path: &Path) -> T {
    let Ok(meta) = std::fs::metadata(path) else {
        return T::default();
    };
    let read = || -> anyhow::Result<T> {
        anyhow::ensure!(meta.len() <= MAX_STATE_BYTES, "too large");
        Ok(json::from_str(&std::fs::read_to_string(path)?)?)
    };
    read().unwrap_or_else(|e| {
        tracing::warn!(path = %path.display(), error = %format!("{e:#}"), "client script state not read");
        T::default()
    })
}

pub(super) fn store<T: Serialize>(path: &Path, value: &T) {
    let Ok(text) = json::to_string(value) else {
        return;
    };
    if let Err(e) = wafi_common::util::atomic_write(path, text.as_bytes(), 0o600) {
        tracing::warn!(path = %path.display(), error = %format!("{e:#}"), "client script state not saved");
    }
}

fn lock_key(shared: &Shared, site: &str, url: &str) -> String {
    let digest = Sha256::digest(url);
    let id = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    shared.key_for(&format!("csm-lock:{site}:{id:016x}"))
}

/// Take the check of `url` for `interval` seconds.
async fn claim(shared: &Shared, site: &str, url: &str, interval: u64) -> anyhow::Result<bool> {
    let conn = shared.conn().await?;
    let key = lock_key(shared, site, url);
    let ttl = interval.to_string();
    let reply = conn
        .cmd(&[b"SET", key.as_bytes(), b"1", b"NX", b"EX", ttl.as_bytes()])
        .await?;
    Ok(!matches!(reply, crate::redis::Value::Nil))
}

async fn read(shared: &Shared, site: &str, url: &str) -> anyhow::Result<Option<Record>> {
    let conn = shared.conn().await?;
    let found = conn
        .hget(&shared.key_for(&format!("csm:{site}")), url)
        .await?;
    Ok(found.and_then(|r| json::from_str(&r).ok()))
}

async fn write(shared: &Shared, site: &str, url: &str, record: &Record) -> anyhow::Result<()> {
    let conn = shared.conn().await?;
    let hash = shared.key_for(&format!("csm:{site}"));
    conn.hset(&hash, url, &json::to_string(record)?).await?;
    let ttl = REDIS_TTL_SECS.to_string();
    conn.cmd(&[b"EXPIRE", hash.as_bytes(), ttl.as_bytes()])
        .await?;
    Ok(())
}

/// The scripts of an inventory to watch: https, reported by enough
/// addresses, and not clipped.
fn candidates(items: Vec<Item>) -> Vec<(String, String)> {
    items
        .into_iter()
        .filter(|i| {
            i.kind == Kind::Script
                && !i.few_reporters
                && i.value.starts_with("https://")
                && i.value.len() < MAX_VALUE - 3
        })
        .map(|i| {
            let page = i.pages.into_iter().next().unwrap_or_default();
            (i.value, page)
        })
        .collect()
}

/// One pass over every site with fetching on: check what is due, audit what
/// is new.
pub(crate) async fn run(security: &Security, now: u64) {
    let policy = security.policy.load_full();
    let mut sites: BTreeMap<&str, u64> = BTreeMap::new();
    for (scope, settings) in &policy.client_scripts {
        if let Some(secs) = settings.fetch_secs {
            let kept = sites.entry(&scope.site).or_insert(secs);
            *kept = secs.min(*kept);
        }
    }
    if sites.is_empty() {
        return;
    }
    let inventory = &security.client_scripts;
    let shared = security.state.shared.as_deref();
    let mut checked = false;
    for (site, interval) in sites {
        let (items, _) = inventory.list(site, shared).await;
        let found = candidates(items);
        let mut budget = CHECKS_PER_PASS;
        let alerts = inventory
            .monitor
            .check(site, interval, &found, shared, now, &mut budget)
            .await;
        for alert in alerts {
            super::report(security, alert.event()).await;
        }
        checked |= budget < CHECKS_PER_PASS;
    }
    if checked && shared.is_none() {
        inventory.monitor.save();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::security::client_scripts::{Inventory, Violation};

    type Files = Arc<Mutex<HashMap<&'static str, String>>>;

    /// An https server on 127.0.0.1 with its own certificate: `files` by
    /// path; `/random.js` differs on every request.
    async fn server(files: Files) -> (u16, rustls::ClientConfig) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let der: CertificateDer<'static> = cert.cert.der().clone();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let count = Arc::new(AtomicU64::new(0));
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (acceptor, files, count) = (acceptor.clone(), files.clone(), count.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&head);
                    let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                    let (status, location, body) = match path.as_str() {
                        "/random.js" => {
                            let n = count.fetch_add(1, Ordering::Relaxed);
                            ("200 OK", None, format!("var n = {n};"))
                        }
                        "/moved.js" => ("302 Found", Some("a.js"), String::new()),
                        "/private.js" => (
                            "302 Found",
                            Some("https://169.254.169.254/latest/meta-data/"),
                            String::new(),
                        ),
                        "/huge.js" => ("200 OK", None, "x".repeat(MAX_SCRIPT_BYTES + 1)),
                        p => match files.lock().unwrap().get(p) {
                            Some(body) => ("200 OK", None, body.clone()),
                            None => ("404 Not Found", None, "none".into()),
                        },
                    };
                    let location =
                        location.map_or_else(String::new, |l| format!("location: {l}\r\n"));
                    let reply = format!(
                        "HTTP/1.1 {status}\r\n{location}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (port, client)
    }

    /// The test server's address alone; the real check for every other URL.
    fn test_target(url: &str) -> anyhow::Result<(String, String, Vec<SocketAddr>)> {
        match url
            .strip_prefix("https://127.0.0.1:")
            .and_then(|rest| rest.split('/').next()?.parse::<u16>().ok())
        {
            Some(port) => Ok((
                url.to_string(),
                "127.0.0.1".into(),
                vec![SocketAddr::from(([127, 0, 0, 1], port))],
            )),
            None => crate::security::feeds::validate_public_feed_target(url),
        }
    }

    fn inventory(tls: rustls::ClientConfig) -> Inventory {
        let mut inventory = Inventory::default();
        inventory.monitor.fetcher = Fetcher {
            target: test_target,
            tls: Some(tls),
        };
        inventory
    }

    fn report(inventory: &Inventory, url: &str, reporters: u8) {
        for n in 0..reporters {
            let ip: IpAddr = format!("192.0.2.{}", n + 1).parse().unwrap();
            let script = Violation {
                kind: Kind::Script,
                value: url.into(),
                page: "/checkout".into(),
                host: "shop.test".into(),
            };
            inventory.record("shop", &[script], ip);
        }
    }

    async fn pass(inventory: &Inventory, now: u64) -> Vec<Alert> {
        let (items, _) = inventory.list("shop", None).await;
        let mut budget = CHECKS_PER_PASS;
        inventory
            .monitor
            .check("shop", 60, &candidates(items), None, now, &mut budget)
            .await
    }

    fn of<'a>(alerts: &'a [Alert], path: &str) -> Vec<&'a Alert> {
        alerts.iter().filter(|a| a.url.ends_with(path)).collect()
    }

    #[tokio::test]
    async fn audits_new_and_changed_scripts_and_learns_volatile_ones() {
        let files: Files = Arc::default();
        files.lock().unwrap().insert("/a.js", "one".into());
        let (port, tls) = server(files.clone()).await;
        let base = format!("https://127.0.0.1:{port}");
        let inventory = inventory(tls);
        for path in ["a.js", "random.js", "moved.js"] {
            report(&inventory, &format!("{base}/{path}"), 3);
        }
        // Too few addresses: never fetched.
        report(&inventory, &format!("{base}/forged.js"), 2);

        let alerts = pass(&inventory, 1000).await;
        assert_eq!(alerts.len(), 3, "{alerts:?}");
        let a = of(&alerts, "/a.js")[0];
        assert_eq!(a.rule(), "client_script_new");
        assert_eq!(
            a.sha384,
            format!(
                "sha384-{}",
                base64::encode(digest::digest(&digest::SHA384, b"one").as_ref())
            )
        );
        assert_eq!(
            (a.bytes, a.volatile, a.page.as_str()),
            (3, false, "/checkout")
        );
        assert!(of(&alerts, "/random.js")[0].volatile);
        // The redirect led to the same content.
        assert_eq!(of(&alerts, "/moved.js")[0].sha384, a.sha384);
        let first = a.sha384.clone();

        // Not due, then due and unchanged.
        assert!(pass(&inventory, 1030).await.is_empty());
        assert!(pass(&inventory, 1060).await.is_empty());

        files.lock().unwrap().insert("/a.js", "two".into());
        let alerts = pass(&inventory, 1120).await;
        let changed = of(&alerts, "/a.js");
        assert_eq!(changed.len(), 1, "{alerts:?}");
        assert_eq!(changed[0].rule(), "client_script_changed");
        assert_eq!(changed[0].previous.as_deref(), Some(first.as_str()));
        assert!(of(&alerts, "/random.js").is_empty(), "volatile: {alerts:?}");
        let event = changed[0].event();
        assert_eq!(event.rule.as_deref(), Some("client_script_changed"));
        assert_eq!(event.site.as_deref(), Some("shop"));
        assert!(event.detail.unwrap().contains(&first));

        // Back to a content already seen: nothing new.
        files.lock().unwrap().insert("/a.js", "one".into());
        assert!(of(&pass(&inventory, 1180).await, "/a.js").is_empty());

        let records = inventory.monitor.records("shop", None).await;
        let a = &records[&format!("{base}/a.js")];
        assert_eq!((a.versions.len(), &a.current), (2, &first));
        assert!(records[&format!("{base}/random.js")].volatile);
        assert!(!records.contains_key(&format!("{base}/forged.js")));

        inventory.clear("shop", None).await;
        assert!(inventory.monitor.records("shop", None).await.is_empty());
    }

    #[tokio::test]
    async fn refuses_private_addresses_and_large_scripts() {
        let (port, tls) = server(Files::default()).await;
        let base = format!("https://127.0.0.1:{port}");
        let inventory = inventory(tls);
        for url in [
            format!("{base}/private.js"),
            format!("{base}/huge.js"),
            format!("{base}/gone.js"),
            "https://10.0.0.1/x.js".into(),
            "https://169.254.169.254/x.js".into(),
            "https://metadata.google.internal/x.js".into(),
            "https://localhost/x.js".into(),
            "http://example.com/x.js".into(),
        ] {
            report(&inventory, &url, 3);
        }
        let alerts = pass(&inventory, 1000).await;
        let error = |path: &str| of(&alerts, path)[0].error.clone().unwrap();
        assert!(error("/private.js").starts_with("refused"), "{alerts:?}");
        assert!(error("/huge.js").contains("larger than"), "{alerts:?}");
        assert!(error("/gone.js").contains("404"), "{alerts:?}");
        for url in ["10.0.0.1", "169.254.169.254", "internal", "localhost"] {
            let alert = alerts.iter().find(|a| a.url.contains(url)).unwrap();
            assert!(
                alert.error.as_deref().unwrap().starts_with("refused"),
                "{alert:?}"
            );
        }
        // Plain http is not watched.
        assert!(alerts.iter().all(|a| !a.url.starts_with("http:")));
        assert_eq!(alerts.len(), 7, "{alerts:?}");
        // The production check refuses the test server too.
        let strict = Fetcher::default();
        assert!(strict.fetch(&format!("{base}/a.js")).await.is_err());
    }

    #[test]
    fn redirects_resolve_against_the_url_that_gave_them() {
        let base = "https://cdn.test/lib/v1/a.js?x=/y";
        for (location, want) in [
            ("https://o.test/b.js", "https://o.test/b.js"),
            ("//o.test/b.js", "https://o.test/b.js"),
            ("/b.js", "https://cdn.test/b.js"),
            ("b.js", "https://cdn.test/lib/v1/b.js"),
        ] {
            assert_eq!(resolve(base, location).unwrap(), want);
        }
        assert_eq!(
            resolve("https://cdn.test", "b.js").unwrap(),
            "https://cdn.test/b.js"
        );
    }

    /// A monitor whose every fetch is refused, without a network.
    fn refusing() -> Monitor {
        Monitor {
            fetcher: Fetcher {
                target: |_| anyhow::bail!("no"),
                tls: None,
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn instances_share_the_checks_and_the_history() {
        let Some(url) = wafi_common::test_env::require("WAFI_TEST_REDIS_URL") else {
            return;
        };
        let config: crate::security::shared::RedisConfig = toml::from_str(&format!(
            "url = {url:?}\nkey_prefix = \"wafi-test-csm-{:x}:\"",
            wafi_common::rand::u64(..)
        ))
        .unwrap();
        let shared = || {
            let metrics = crate::metrics::Metrics::new();
            Shared::new(config.clone(), metrics.redis_errors, metrics.redis_unshared).unwrap()
        };
        let (sa, sb) = (shared(), shared());
        let (a, b) = (refusing(), refusing());
        let candidates = [("https://cdn.test/a.js".to_string(), "/".to_string())];
        let mut budget = 10;
        let alerts = a
            .check("shop", 60, &candidates, Some(&sa), 1000, &mut budget)
            .await;
        assert_eq!(alerts.len(), 1);
        // The other instance leaves it for the interval, and has the history.
        let alerts = b
            .check("shop", 60, &candidates, Some(&sb), 1001, &mut budget)
            .await;
        assert!(alerts.is_empty());
        assert_eq!(budget, 9);
        let history = b.records("shop", Some(&sb)).await;
        assert_eq!(history[&candidates[0].0].checked, 1000);
        // Clearing the history frees the check too.
        b.clear_shared("shop", &sb).await.unwrap();
        assert!(b.records("shop", Some(&sb)).await.is_empty());
        let alerts = b
            .check("shop", 60, &candidates, Some(&sb), 1002, &mut budget)
            .await;
        assert_eq!(alerts.len(), 1);
        b.clear_shared("shop", &sb).await.unwrap();
    }

    #[tokio::test]
    async fn a_small_budget_reaches_every_script() {
        let monitor = refusing();
        let candidates: Vec<(String, String)> = ["a", "b", "c"]
            .iter()
            .map(|n| (format!("https://cdn.test/{n}.js"), "/".to_string()))
            .collect();
        let mut reached = Vec::new();
        for now in [1000, 2000, 3000] {
            let mut budget = 1;
            let alerts = monitor
                .check("shop", 60, &candidates, None, now, &mut budget)
                .await;
            reached.extend(alerts.into_iter().map(|a| a.url));
        }
        let all: Vec<String> = candidates.into_iter().map(|c| c.0).collect();
        assert_eq!(reached, all);
    }

    #[test]
    fn a_full_site_drops_what_is_no_longer_watched() {
        let monitor = Monitor::default();
        let urls: Vec<String> = (0..MAX_SCRIPTS)
            .map(|i| format!("https://cdn.test/{i}.js"))
            .collect();
        let watched: HashSet<&str> = urls.iter().map(String::as_str).collect();
        for (i, url) in urls.iter().enumerate() {
            let record = Record {
                checked: i as u64,
                ..Default::default()
            };
            assert_eq!(monitor.keep("shop", url, record, &watched), None);
        }
        assert!(!monitor.has_room("shop", &watched));
        let mut fewer = watched.clone();
        fewer.remove(urls[7].as_str());
        assert!(monitor.has_room("shop", &fewer));
        let dropped = monitor.keep("shop", "https://cdn.test/new.js", Record::default(), &fewer);
        assert_eq!(dropped.as_ref(), Some(&urls[7]));
    }

    #[test]
    fn keeps_the_history_on_disk() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-scripts");
        let monitor = Monitor::open(Some(&dir));
        let record = Record {
            checked: 7,
            current: "sha384-x".into(),
            ..Default::default()
        };
        let kept = monitor.keep(
            "shop",
            "https://cdn.test/a.js",
            record.clone(),
            &HashSet::new(),
        );
        assert_eq!(kept, None);
        monitor.save();
        let again = Monitor::open(Some(&dir));
        assert_eq!(
            again.records.lock().unwrap()["shop"]["https://cdn.test/a.js"],
            record
        );
    }
}
