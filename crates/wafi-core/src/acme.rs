//! Certificates from an ACME CA (Let's Encrypt by default), managed in
//! process:
//!
//! * challenges: TLS-ALPN-01 (on the HTTPS port), HTTP-01 (port 80) or
//!   DNS-01 (a TXT record written through a DNS provider: Azure DNS,
//!   Cloudflare, or a command), which also gives wildcard certificates;
//! * every site's names get a certificate at start; renewal when a third of
//!   the lifetime is left;
//! * on-demand certificates: a name not known in advance gets one during
//!   its first TLS handshake, if `allow` or the `ask` service approves it
//!   (as Caddy's on-demand TLS), at a bounded rate;
//! * certificates and the account are cached in `cache_dir`;
//! * renewal follows the CA's renewal information (RFC 9773) where it has
//!   any; a second CA is tried when the first fails; external account
//!   binding and certificate profiles.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::acme_ari::{self, Window};
use crate::acme_client::{
    Account, AuthorizationStatus, Credentials, ExternalAccount, LETS_ENCRYPT_PRODUCTION,
    LETS_ENCRYPT_STAGING, OrderOptions, OrderStatus, ProblemError,
};
use anyhow::{Context, bail, ensure};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use wafi_common::sharded::ShardedMap;

use crate::config::{AcmeChallenge, DnsProvider, ExternalAccountBinding, OnDemandTls, Tls};

/// The ALPN protocol of TLS-ALPN-01 validation (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// How long a name refused (or failed) on demand is not tried again.
const ON_DEMAND_RETRY: Duration = Duration::from_secs(600);

/// Refusals remembered at most: random names in ClientHellos must not grow
/// memory without bound.
const ON_DEMAND_REFUSED_MAX: usize = 100_000;

/// One certificate's names and lifetime.
#[derive(Clone, Debug)]
struct Managed {
    names: Vec<String>,
    not_before: i64,
    not_after: i64,
    /// Its name in renewal information (RFC 9773).
    cert_id: Option<String>,
    /// The CA's window and the time picked in it.
    suggested: Option<(Window, i64)>,
    /// Which CA knows the certificate, and when to ask it again.
    ca: Option<usize>,
    next_check: i64,
    /// On demand and no longer allowed: served until it expires, not renewed.
    retired: bool,
}

impl Managed {
    fn renew_at(&self) -> i64 {
        let suggested = self.suggested.map(|(_, at)| at);
        acme_ari::renew_at(self.not_before, self.not_after, suggested)
    }

    fn due(&self, now: i64) -> bool {
        now >= self.renew_at()
    }
}

/// A CA certificates are ordered from.
struct Ca {
    directory: String,
    ca_file: Option<PathBuf>,
    eab: Option<ExternalAccountBinding>,
    profile: Option<String>,
    account: tokio::sync::OnceCell<Account>,
    /// Its renewal information URL, if it has one.
    renewal_info: tokio::sync::OnceCell<Option<String>>,
}

impl Ca {
    fn new(
        directory: String,
        ca_file: Option<PathBuf>,
        eab: Option<ExternalAccountBinding>,
        profile: Option<String>,
    ) -> Self {
        Self {
            directory,
            ca_file,
            eab,
            profile,
            account: tokio::sync::OnceCell::new(),
            renewal_info: tokio::sync::OnceCell::new(),
        }
    }
}

struct OnDemand {
    config: OnDemandTls,
    http: wafi_http::client::Client,
    refused: ShardedMap<String, Instant>,
    locks: ShardedMap<String, Arc<tokio::sync::Mutex<()>>>,
    minute: Mutex<(Instant, u32)>,
}

pub struct Acme {
    /// The CA, then the fallback.
    cas: Vec<Ca>,
    contact: Option<String>,
    cache_dir: PathBuf,
    challenge: AcmeChallenge,
    dns: Option<Dns>,
    resolvers: Vec<String>,
    propagation: Duration,
    on_demand: Option<OnDemand>,
    /// Groups of names configured to get one certificate each.
    groups: Vec<Vec<String>>,
    provider: Arc<CryptoProvider>,
    /// Certificates by name (wildcards as `*.example.com`).
    certs: ShardedMap<String, Arc<CertifiedKey>>,
    /// Issued certificates, by their first name.
    managed: ShardedMap<String, Managed>,
    /// TLS-ALPN-01 challenge certificates, by name.
    alpn: ShardedMap<String, Arc<CertifiedKey>>,
    /// HTTP-01 key authorizations, by token.
    tokens: ShardedMap<String, String>,
    default: Option<String>,
    report: std::sync::OnceLock<crate::edge::AcmeReport>,
}

impl std::fmt::Debug for Acme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acme")
            .field("directory", &self.cas[0].directory)
            .finish()
    }
}

/// Whether `name` is a host name a certificate can be issued for.
pub fn valid_hostname(name: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name);
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `name` matches `pattern` (`*.example.com` matches one label).
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => name
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => pattern == name,
    }
}

impl Acme {
    /// Set up certificate management for `[tls] mode = "acme"` with these
    /// certificate groups; cached certificates are loaded.
    pub fn new(
        tls: &Tls,
        groups: Vec<Vec<String>>,
        http: wafi_http::client::Client,
        imds: wafi_http::client::Client,
    ) -> anyhow::Result<Arc<Self>> {
        let Tls::Acme {
            contact,
            cache_dir,
            production,
            directory_url,
            directory_ca_file,
            challenge,
            dns,
            dns_resolvers,
            dns_propagation_timeout_secs,
            on_demand,
            eab,
            profile,
            fallback,
            ..
        } = tls
        else {
            bail!("not ACME");
        };
        let directory = directory_url.clone().unwrap_or_else(|| {
            if *production {
                LETS_ENCRYPT_PRODUCTION.into()
            } else {
                LETS_ENCRYPT_STAGING.into()
            }
        });
        std::fs::create_dir_all(cache_dir.join("certs"))
            .with_context(|| format!("creating {}", cache_dir.display()))?;
        let mut cas = vec![Ca::new(
            directory,
            directory_ca_file.clone(),
            eab.as_deref().cloned(),
            profile.clone(),
        )];
        if let Some(fallback) = fallback {
            cas.push(Ca::new(
                fallback.directory_url.clone(),
                fallback.directory_ca_file.clone(),
                fallback.eab.clone(),
                fallback.profile.clone(),
            ));
        }
        // A key that cannot be read stops the start, not the first order.
        for eab in cas.iter().filter_map(|ca| ca.eab.as_ref()) {
            external_account(eab)?;
        }
        let acme = Self {
            cas,
            contact: contact.clone(),
            cache_dir: cache_dir.clone(),
            challenge: *challenge,
            dns: dns
                .as_deref()
                .map(|d| Dns::new(d, http.clone(), imds.clone())),
            resolvers: dns_resolvers.clone(),
            propagation: Duration::from_secs(*dns_propagation_timeout_secs),
            on_demand: on_demand.as_ref().map(|config| OnDemand {
                config: config.clone(),
                http: http.clone(),
                refused: ShardedMap::new(),
                locks: ShardedMap::new(),
                minute: Mutex::new((Instant::now(), 0)),
            }),
            default: groups.first().and_then(|g| g.first()).cloned(),
            groups,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            certs: ShardedMap::new(),
            managed: ShardedMap::new(),
            alpn: ShardedMap::new(),
            tokens: ShardedMap::new(),
            report: std::sync::OnceLock::new(),
        };
        acme.load_cache();
        Ok(Arc::new(acme))
    }

    fn load_cache(&self) {
        let Ok(entries) = std::fs::read_dir(self.cache_dir.join("certs")) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "pem") {
                continue;
            }
            match std::fs::read(&path)
                .map_err(anyhow::Error::from)
                .and_then(|pem| self.install(&pem))
            {
                Ok(names) => {
                    tracing::info!(names = %names.join(","), "certificate loaded from cache")
                }
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %format!("{e:#}"), "ignoring a cached certificate")
                }
            }
        }
    }

    /// Install a PEM bundle (key and chain); returns its names.
    fn install(&self, pem: &[u8]) -> anyhow::Result<Vec<String>> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<_, _>>()
            .context("certificate PEM")?;
        let key = PrivateKeyDer::from_pem_slice(pem).context("private key PEM")?;
        let leaf = chain.first().context("no certificate")?;
        let parsed = crate::x509::parse(leaf).context("certificate")?;
        let names: Vec<String> = parsed
            .dns_names()
            .unwrap_or_default()
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        ensure!(!names.is_empty(), "certificate without DNS names");
        let managed = Managed {
            names: names.clone(),
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            cert_id: acme_ari::cert_id(leaf),
            suggested: None,
            ca: None,
            next_check: 0,
            retired: false,
        };
        let certified = Arc::new(CertifiedKey::from_der(chain, key, &self.provider)?);
        for name in &names {
            self.certs.insert(name.clone(), certified.clone());
        }
        self.managed.insert(group_key(&names), managed);
        Ok(names)
    }

    /// The certificate for a name: exact, then a wildcard one.
    pub fn lookup(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(cert) = self.certs.get(name) {
            return Some(cert.clone());
        }
        let (_, rest) = name.split_once('.')?;
        self.certs.get(&format!("*.{rest}")).map(|c| c.clone())
    }

    /// Where a certificate for `names` is cached.
    fn cache_file(&self, names: &[String]) -> PathBuf {
        let first = names.iter().min().map_or("", String::as_str);
        self.cache_dir
            .join("certs")
            .join(format!("{}.pem", file_name(first)))
    }

    /// Drop a certificate (memory and cache).
    fn forget(&self, names: &[String]) {
        self.managed.remove(&group_key(names));
        for name in names {
            self.certs.remove(name);
        }
        let _ = std::fs::remove_file(self.cache_file(names));
    }

    pub fn on_demand(&self) -> bool {
        self.on_demand.is_some()
    }

    /// The HTTP-01 answer for a token.
    pub fn http01(&self, token: &str) -> Option<String> {
        self.tokens.get(token).map(|k| k.clone())
    }

    async fn account<'a>(&self, ca: &'a Ca) -> anyhow::Result<&'a Account> {
        ca.account
            .get_or_try_init(|| async {
                let http = acme_http(ca.ca_file.as_deref())?;
                let digest = wafi_common::hex::encode(
                    &wafi_common::sha256::Sha256::digest(ca.directory.as_bytes())[..8],
                );
                let file = self.cache_dir.join(format!("account-{digest}.json"));
                if let Ok(text) = std::fs::read_to_string(&file) {
                    let credentials: Credentials =
                        wafi_common::json::from_str(&text).context("cached ACME account")?;
                    return Account::from_credentials(http, credentials).await;
                }
                let contacts: Vec<String> =
                    self.contact.iter().map(|c| format!("mailto:{c}")).collect();
                let external = ca.eab.as_ref().map(external_account).transpose()?;
                let (account, credentials) =
                    Account::create(http, &ca.directory, &contacts, external.as_ref())
                        .await
                        .with_context(|| format!("creating an ACME account at {}", ca.directory))?;
                wafi_common::util::atomic_write(
                    &file,
                    wafi_common::json::to_string(&credentials)?.as_bytes(),
                    0o600,
                )?;
                tracing::info!(directory = %ca.directory, "ACME account created");
                Ok(account)
            })
            .await
    }

    /// Count issuances and report renewals that keep failing there.
    pub(crate) fn report_to(&self, report: crate::edge::AcmeReport) {
        let _ = self.report.set(report);
    }

    /// Order, validate and install one certificate for `names`, from the
    /// first CA that will.
    pub async fn issue(&self, names: &[String]) -> anyhow::Result<()> {
        let outcome = self.issue_from_cas(names).await;
        if let Some(report) = self.report.get() {
            report.issuance(outcome.is_ok());
        }
        outcome
    }

    async fn issue_from_cas(&self, names: &[String]) -> anyhow::Result<()> {
        // The certificate being replaced, known to one of the CAs.
        let previous = self
            .managed
            .get(&group_key(names))
            .and_then(|m| Some((m.ca?, m.cert_id.clone()?)));
        let mut failures = Vec::new();
        for (index, ca) in self.cas.iter().enumerate() {
            let replaces = previous
                .as_ref()
                .filter(|(known_by, _)| *known_by == index)
                .map(|(_, id)| id.as_str());
            match self.issue_at(ca, names, replaces).await {
                Ok(()) => return Ok(()),
                Err(e) if self.cas.len() == 1 => return Err(e),
                Err(e) => {
                    tracing::warn!(names = %names.join(","), directory = %ca.directory, error = %format!("{e:#}"), "certificate issuance failed at this CA");
                    failures.push(format!("{}: {e:#}", ca.directory));
                }
            }
        }
        bail!("{}", failures.join("; "))
    }

    async fn issue_at(
        &self,
        ca: &Ca,
        names: &[String],
        replaces: Option<&str>,
    ) -> anyhow::Result<()> {
        let account = self.account(ca).await?;
        let options = OrderOptions {
            profile: ca.profile.as_deref(),
            replaces,
        };
        let mut order = match account.new_order(names, options).await {
            // A CA may refuse the replacement (replaced already, say): the
            // certificate is still wanted.
            Err(e) if replaces.is_some() && refused(&e) => {
                let options = OrderOptions {
                    replaces: None,
                    ..options
                };
                account.new_order(names, options).await?
            }
            order => order?,
        };
        let mut cleanup = Cleanup::default();
        // The answers stay up until the CA has checked them.
        let outcome = match self.validate(account, &order, &mut cleanup).await {
            Ok(()) => order.poll_ready(Duration::from_secs(180)).await,
            Err(e) => Err(e),
        };
        cleanup.run(self).await;
        let status = outcome?;
        if status != OrderStatus::Ready {
            let mut reasons: Vec<String> =
                order.error().map(|p| p.to_string()).into_iter().collect();
            for authz in order.authorizations().await.unwrap_or_default() {
                for challenge in &authz.challenges {
                    if let Some(problem) = &challenge.error {
                        reasons.push(format!("{}: {problem}", authz.identifier));
                    }
                }
            }
            bail!("order {status:?}: {}", reasons.join("; "));
        }
        let key = order.finalize().await?;
        let chain = order.poll_certificate(Duration::from_secs(120)).await?;
        let pem = format!("{key}\n{chain}");
        self.install(pem.as_bytes())?;
        wafi_common::util::atomic_write(&self.cache_file(names), pem.as_bytes(), 0o600)?;
        tracing::info!(names = %names.join(","), directory = %ca.directory, "certificate issued");
        Ok(())
    }

    /// Ask the CAs when the certificate under `key` should be renewed, if it
    /// is time to ask.
    async fn refresh_renewal_info(&self, key: &str, now: i64) {
        let Some((id, next_check)) = self
            .managed
            .get(key)
            .and_then(|m| Some((m.cert_id.clone()?, m.next_check)))
        else {
            return;
        };
        if now < next_check {
            return;
        }
        let mut answer = None;
        let mut failed = false;
        for (index, ca) in self.cas.iter().enumerate() {
            match self.renewal_info(ca, &id).await {
                Ok(Some((window, retry_after))) => {
                    answer = Some((index, window, retry_after));
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    failed = true;
                    tracing::warn!(directory = %ca.directory, error = %format!("{e:#}"), "no renewal information");
                }
            }
        }
        let Some(mut managed) = self.managed.get_mut(key) else {
            return;
        };
        // A certificate installed meanwhile is asked about on its own.
        if managed.cert_id.as_deref() != Some(&id) {
            return;
        }
        match answer {
            Some((index, window, retry_after)) => {
                if managed.suggested.map(|(known, _)| known) != Some(window) {
                    let at = window.pick(wafi_common::rand::u64(..));
                    managed.suggested = Some((window, at));
                    tracing::info!(
                        name = %managed.names[0],
                        from = window.start,
                        to = window.end,
                        renew_at = managed.renew_at(),
                        "the CA's renewal window (Unix seconds)"
                    );
                }
                managed.ca = Some(index);
                managed.next_check = acme_ari::next_check(now, retry_after);
            }
            // After an error what was suggested stands, asked again soon.
            None => managed.next_check = now + if failed { 3600 } else { 86_400 },
        }
    }

    async fn renewal_info(
        &self,
        ca: &Ca,
        id: &str,
    ) -> anyhow::Result<Option<(Window, Option<Duration>)>> {
        let http = acme_http(ca.ca_file.as_deref())?;
        let url = ca
            .renewal_info
            .get_or_try_init(|| crate::acme_client::renewal_info_url(&http, &ca.directory))
            .await?;
        match url {
            Some(url) => crate::acme_client::renewal_info(&http, url, id).await,
            None => Ok(None),
        }
    }

    /// Answer every pending authorization's challenge.
    async fn validate(
        &self,
        account: &Account,
        order: &crate::acme_client::Order<'_>,
        cleanup: &mut Cleanup,
    ) -> anyhow::Result<()> {
        for authz in order.authorizations().await? {
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => bail!("authorization for {} is {other:?}", authz.identifier),
            }
            let wildcard = authz.wildcard;
            if authz.identifier.kind != "dns" {
                bail!("only DNS names are supported");
            }
            let domain = authz.identifier.value.clone();
            let kind = if wildcard {
                AcmeChallenge::Dns01
            } else {
                self.challenge
            };
            let challenge_type = match kind {
                AcmeChallenge::TlsAlpn01 => "tls-alpn-01",
                AcmeChallenge::Http01 => "http-01",
                AcmeChallenge::Dns01 => "dns-01",
            };
            let challenge = authz.challenge(challenge_type).with_context(|| {
                format!("the CA offers no {challenge_type} challenge for {domain}")
            })?;
            let key_authorization = account.key_authorization(challenge);
            match kind {
                AcmeChallenge::TlsAlpn01 => {
                    let cert = self.alpn_certificate(&domain, &key_authorization.digest())?;
                    self.alpn.insert(domain.clone(), cert);
                    cleanup.alpn.push(domain.clone());
                }
                AcmeChallenge::Http01 => {
                    self.tokens.insert(
                        challenge.token.clone(),
                        key_authorization.as_str().to_string(),
                    );
                    cleanup.tokens.push(challenge.token.clone());
                }
                AcmeChallenge::Dns01 => {
                    let dns = self.dns.as_ref().context("dns-01 needs [tls] dns")?;
                    let fqdn = format!("_acme-challenge.{domain}");
                    let value = key_authorization.dns_value();
                    dns.present(&fqdn, &value)
                        .await
                        .with_context(|| format!("writing TXT {fqdn}"))?;
                    cleanup.records.push((fqdn.clone(), value.clone()));
                    self.wait_for_txt(&fqdn, &value).await?;
                }
            }
            order.set_ready(challenge).await?;
        }
        Ok(())
    }

    /// A TLS-ALPN-01 certificate: the name, and the acmeIdentifier
    /// extension with the key authorization's digest (RFC 8737).
    fn alpn_certificate(&self, name: &str, digest: &[u8]) -> anyhow::Result<Arc<CertifiedKey>> {
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()])?;
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
        let key = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        // Not CertifiedKey::from_der: its key check parses the certificate
        // with webpki, which refuses the critical acmeIdentifier extension
        // that RFC 8737 requires. The pair is ours, made just above.
        let signing_key = self.provider.key_provider.load_private_key(key_der)?;
        Ok(Arc::new(CertifiedKey::new(
            vec![cert.der().clone()],
            signing_key,
        )))
    }

    /// Wait until the resolvers see the TXT value (DNS propagation).
    async fn wait_for_txt(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        let resolver = self.resolver()?;
        let deadline = Instant::now() + self.propagation;
        loop {
            if let Ok(records) = resolver.txt(fqdn).await
                && records.iter().any(|txt| txt == value.as_bytes())
            {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!(
                    "TXT {fqdn} not visible after {} s",
                    self.propagation.as_secs()
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// The configured resolvers, else the system's (no cache: every check
    /// asks again).
    fn resolver(&self) -> anyhow::Result<crate::dns::Resolver> {
        let resolver = if self.resolvers.is_empty() {
            crate::dns::Resolver::system()?
        } else {
            let servers = self
                .resolvers
                .iter()
                .map(|r| {
                    r.parse::<std::net::SocketAddr>()
                        .or_else(|_| format!("{r}:53").parse())
                        .or_else(|_| format!("[{r}]:53").parse())
                        .with_context(|| format!("dns_resolvers: {r} is not an address"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            crate::dns::Resolver::new(servers)
        };
        Ok(resolver.with_timeout(Duration::from_secs(3)))
    }

    /// Issue missing certificates and renew those due, then every hour.
    pub fn spawn(self: &Arc<Self>) {
        let acme = self.clone();
        tokio::spawn(async move {
            let mut failures: HashMap<String, u32> = HashMap::new();
            loop {
                let now = wafi_common::util::unix_now() as i64;
                // Configured groups, and certificates obtained on demand
                // (one name each). Others in the cache are left over from
                // an earlier configuration: served until they expire, not
                // renewed.
                let mut wanted: Vec<Vec<String>> = acme.groups.clone();
                let configured: std::collections::HashSet<String> =
                    acme.groups.iter().map(|g| group_key(g)).collect();
                if acme.on_demand.is_some() {
                    for entry in acme.managed.iter() {
                        if entry.names.len() == 1 && !configured.contains(entry.key()) {
                            wanted.push(entry.names.clone());
                        }
                    }
                }
                let mut next = Duration::from_secs(3600);
                for names in wanted {
                    let key = group_key(&names);
                    acme.refresh_renewal_info(&key, now).await;
                    let due = acme.managed.get(&key).is_none_or(|m| m.due(now));
                    if !due {
                        // A CA's window may open before the hourly round.
                        if let Some(at) = acme.managed.get(&key).map(|m| m.renew_at()) {
                            let wait = u64::try_from(at - now).unwrap_or(0).max(60);
                            next = next.min(Duration::from_secs(wait));
                        }
                        continue;
                    }
                    // A certificate obtained on demand is renewed while the
                    // name is still allowed (a customer may have left).
                    if !configured.contains(&key)
                        && let Some(on_demand) = &acme.on_demand
                    {
                        let allowed = acme.allowed(on_demand, &names[0]).await;
                        if let Ok(&allowed) = allowed.as_ref()
                            && let Some(mut managed) = acme.managed.get_mut(&key)
                        {
                            managed.retired = !allowed;
                        }
                        match allowed {
                            Ok(true) => {}
                            Ok(false) => {
                                // Served until it expires; asked again
                                // every hour meanwhile.
                                let expired =
                                    acme.managed.get(&key).is_none_or(|m| now >= m.not_after);
                                if expired {
                                    tracing::info!(name = %names[0], "no longer allowed on demand; certificate dropped");
                                    acme.forget(&names);
                                } else {
                                    tracing::info!(name = %names[0], "no longer allowed on demand; not renewed");
                                }
                                continue;
                            }
                            Err(e) => {
                                tracing::warn!(name = %names[0], error = %format!("{e:#}"), "on_demand check failed; renewal postponed");
                                next = next.min(Duration::from_secs(600));
                                continue;
                            }
                        }
                    }
                    match acme.issue(&names).await {
                        Ok(()) => {
                            failures.remove(&names[0]);
                        }
                        Err(e) => {
                            let n = failures.entry(names[0].clone()).or_insert(0);
                            *n += 1;
                            // 1 min, 2, 4, ... up to an hour.
                            next = next.min(Duration::from_secs(60 << (*n - 1).min(6)));
                            tracing::error!(names = %names.join(","), error = %format!("{e:#}"), "certificate issuance failed");
                            if let Some(report) = acme.report.get() {
                                report.keeps_failing(&names[0], *n);
                            }
                        }
                    }
                }
                tokio::time::sleep(next).await;
            }
        });
    }

    /// Make sure `name` has a certificate, issuing one on demand if
    /// allowed. Concurrent handshakes for one name share one issuance.
    pub async fn ensure(self: &Arc<Self>, name: &str) -> anyhow::Result<()> {
        if self.lookup(name).is_some() {
            return Ok(());
        }
        let on_demand = self
            .on_demand
            .as_ref()
            .context("no on-demand certificates")?;
        ensure!(
            valid_hostname(name) && !name.starts_with("*."),
            "not a host name"
        );
        if let Some(at) = on_demand.refused.get(name)
            && at.elapsed() < ON_DEMAND_RETRY
        {
            bail!("refused recently");
        }
        let lock = on_demand.locks.entry(name.to_string()).or_default().clone();
        let _turn = lock.lock().await;
        if self.lookup(name).is_some() {
            return Ok(());
        }
        let outcome = async {
            ensure!(
                self.allowed(on_demand, name).await?,
                "{name} is not allowed on demand"
            );
            {
                let mut minute = on_demand.minute.lock().unwrap();
                if minute.0.elapsed() > Duration::from_secs(60) {
                    *minute = (Instant::now(), 0);
                }
                if minute.1 >= on_demand.config.per_minute {
                    // Not a refusal: the next handshake may try again.
                    return Ok(Err(anyhow::anyhow!("on-demand issuance rate reached")));
                }
                minute.1 += 1;
            }
            self.issue(&[name.to_string()]).await.map(Ok)
        }
        .await;
        on_demand.locks.remove(name);
        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                tracing::warn!(%name, error = %e, "no on-demand certificate yet");
                Err(e)
            }
            Err(e) => {
                tracing::warn!(%name, error = %format!("{e:#}"), "no on-demand certificate");
                let refused = &on_demand.refused;
                if refused.len() >= ON_DEMAND_REFUSED_MAX {
                    refused.retain(|_, at| at.elapsed() < ON_DEMAND_RETRY);
                    if refused.len() >= ON_DEMAND_REFUSED_MAX {
                        refused.clear();
                    }
                }
                refused.insert(name.to_string(), Instant::now());
                Err(e)
            }
        }
    }

    async fn allowed(&self, on_demand: &OnDemand, name: &str) -> anyhow::Result<bool> {
        if on_demand.config.allow.iter().any(|p| matches(p, name)) {
            return Ok(true);
        }
        let Some(ask) = &on_demand.config.ask else {
            return Ok(false);
        };
        let response = on_demand
            .http
            .get(ask)
            .query(&[("domain", name)])
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .context("on_demand.ask")?;
        Ok(response.status().is_success())
    }
}

/// Whether the CA refused a request as made (not a rate limit or a fault of
/// its own).
fn refused(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ProblemError>().is_some_and(|e| {
        e.status.is_client_error() && e.status != wafi_http_types::StatusCode::TOO_MANY_REQUESTS
    })
}

/// The external account binding with its MAC key read.
fn external_account(eab: &ExternalAccountBinding) -> anyhow::Result<ExternalAccount> {
    let file = &eab.hmac_key_file;
    let text = wafi_common::util::read_secret(file)
        .with_context(|| format!("tls.eab: {}", file.display()))?;
    let hmac_key = wafi_common::codec::base64::decode_url(text.trim_end_matches('='))
        .ok()
        .filter(|key| !key.is_empty())
        .with_context(|| format!("tls.eab: {} is not base64url", file.display()))?;
    Ok(ExternalAccount {
        kid: eab.kid.clone(),
        hmac_key,
    })
}

/// The HTTP client of ACME requests (crate::acme_client): the platform's
/// roots, or only the CA in `ca_file` (a test CA such as Pebble's); no
/// redirects, as the ACME protocol has none; a timeout.
fn acme_http(ca_file: Option<&std::path::Path>) -> anyhow::Result<wafi_http::client::Client> {
    // RFC 8555 §6.1: ACME clients MUST send a User-Agent (CAs refuse requests
    // without one).
    let builder = wafi_http::client::Client::builder()
        .user_agent(concat!(
            "wafi-gateway/",
            env!("CARGO_PKG_VERSION"),
            " (ACME)"
        ))
        .redirect(wafi_http::client::Redirect::none())
        .timeout(Duration::from_secs(30));
    let builder = match ca_file {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(ca)
                .with_context(|| format!("ACME CA {}", ca.display()))?
            {
                roots.add(cert.with_context(|| format!("ACME CA {}", ca.display()))?)?;
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            builder.use_preconfigured_tls(tls)
        }
        None => builder,
    };
    Ok(builder.build()?)
}

impl crate::edge::Inventory for Acme {
    fn served(&self) -> Vec<crate::edge::Served> {
        let served = |name: &str, source, m: &Managed| crate::edge::Served {
            name: name.to_string(),
            source,
            not_before: m.not_before,
            not_after: m.not_after,
        };
        let mut out = Vec::new();
        let mut configured = std::collections::HashSet::new();
        for group in &self.groups {
            let key = group_key(group);
            if let (Some(first), Some(m)) = (group.first(), self.managed.get(&key)) {
                out.push(served(first, "acme", &m));
            }
            configured.insert(key);
        }
        if self.on_demand.is_some() {
            for m in self.managed.iter() {
                if m.names.len() == 1 && !m.retired && !configured.contains(m.key()) {
                    out.push(served(&m.names[0], "on_demand", &m));
                }
            }
        }
        out
    }
}

impl rustls::server::ResolvesServerCert for Acme {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_ascii_lowercase);
        // A CA validating TLS-ALPN-01 gets the challenge certificate only.
        if hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|p| p == ACME_TLS_ALPN))
        {
            return name.and_then(|n| self.alpn.get(&n).map(|c| c.clone()));
        }
        name.as_deref()
            .and_then(|n| self.lookup(n))
            .or_else(|| self.default.as_deref().and_then(|d| self.lookup(d)))
    }
}

/// What a validation left to remove.
#[derive(Default)]
struct Cleanup {
    alpn: Vec<String>,
    tokens: Vec<String>,
    records: Vec<(String, String)>,
}

impl Cleanup {
    async fn run(self, acme: &Acme) {
        for name in self.alpn {
            acme.alpn.remove(&name);
        }
        for token in self.tokens {
            acme.tokens.remove(&token);
        }
        if let Some(dns) = &acme.dns {
            for (fqdn, value) in self.records {
                if let Err(e) = dns.cleanup(&fqdn, &value).await {
                    tracing::warn!(%fqdn, error = %format!("{e:#}"), "could not remove a challenge TXT record");
                }
            }
        }
    }
}

/// A certificate's identity: its names in any order (CAs need not keep the
/// order of the request).
fn group_key(names: &[String]) -> String {
    let mut names = names.to_vec();
    names.sort();
    names.dedup();
    names.join(",")
}

fn file_name(name: &str) -> String {
    name.replace('*', "_wildcard_")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect()
}

/// Tries of a record set write before giving up on concurrent writers.
const AZURE_ATTEMPTS: usize = 8;

/// A DNS provider for dns-01 TXT records.
pub struct Dns {
    config: DnsProvider,
    http: wafi_http::client::Client,
    imds: wafi_http::client::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    /// Cloudflare record IDs, by (name, value).
    created: ShardedMap<(String, String), String>,
}

impl Dns {
    fn new(
        config: &DnsProvider,
        http: wafi_http::client::Client,
        imds: wafi_http::client::Client,
    ) -> Self {
        Self {
            config: config.clone(),
            http,
            imds,
            token: tokio::sync::Mutex::new(None),
            created: ShardedMap::new(),
        }
    }

    pub async fn present(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        match &self.config {
            DnsProvider::Azure { .. } => self.azure(fqdn, value, true).await,
            DnsProvider::Cloudflare {
                zone_id,
                api_token_file,
                api_url,
            } => {
                let token = wafi_common::util::read_secret(api_token_file)?;
                let base = api_url
                    .as_deref()
                    .unwrap_or("https://api.cloudflare.com/client/v4");
                let body: wafi_common::json::Value = self
                    .http
                    .post(format!("{base}/zones/{zone_id}/dns_records"))
                    .bearer_auth(token)
                    .json(&wafi_common::json!({"type": "TXT", "name": fqdn, "content": value, "ttl": 60}))
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                let id = body["result"]["id"]
                    .as_str()
                    .context("Cloudflare returned no record id")?;
                self.created.insert((fqdn.into(), value.into()), id.into());
                Ok(())
            }
            DnsProvider::Exec { command } => exec(command, "present", fqdn, value).await,
        }
    }

    pub async fn cleanup(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        match &self.config {
            DnsProvider::Azure { .. } => self.azure(fqdn, value, false).await,
            DnsProvider::Cloudflare {
                zone_id,
                api_token_file,
                api_url,
            } => {
                let Some((_, id)) = self.created.remove(&(fqdn.to_string(), value.to_string()))
                else {
                    return Ok(());
                };
                let token = wafi_common::util::read_secret(api_token_file)?;
                let base = api_url
                    .as_deref()
                    .unwrap_or("https://api.cloudflare.com/client/v4");
                self.http
                    .delete(format!("{base}/zones/{zone_id}/dns_records/{id}"))
                    .bearer_auth(token)
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await?
                    .error_for_status()?;
                Ok(())
            }
            DnsProvider::Exec { command } => exec(command, "cleanup", fqdn, value).await,
        }
    }

    /// Add (or remove) a value of an Azure DNS TXT record set, keeping its
    /// other records (a name and its wildcard share `_acme-challenge`, as do
    /// gateways serving the same name). A write holds only while the set is
    /// as read (its ETag); otherwise it is read again.
    async fn azure(&self, fqdn: &str, value: &str, add: bool) -> anyhow::Result<()> {
        let DnsProvider::Azure {
            subscription,
            resource_group,
            zone,
            managed_identity_client_id,
            token_file,
            management_url,
        } = &self.config
        else {
            unreachable!()
        };
        let relative = fqdn
            .strip_suffix(&format!(".{zone}"))
            .with_context(|| format!("{fqdn} is not in zone {zone}"))?;
        let base = management_url
            .as_deref()
            .unwrap_or("https://management.azure.com");
        let url = format!(
            "{base}/subscriptions/{subscription}/resourceGroups/{resource_group}/providers/Microsoft.Network/dnsZones/{zone}/TXT/{relative}?api-version=2018-05-01"
        );
        let token = match token_file {
            Some(file) => wafi_common::util::read_secret(file)?,
            None => {
                crate::azure::managed_identity_token(
                    &self.imds,
                    "https://management.azure.com/",
                    managed_identity_client_id.as_deref(),
                    &self.token,
                )
                .await?
            }
        };
        let own = wafi_common::json!([value]);
        for attempt in 0..AZURE_ATTEMPTS {
            if attempt > 0 {
                let wait = wafi_common::rand::u64(10..=200) * attempt as u64;
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            let current = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .timeout(Duration::from_secs(30))
                .send()
                .await?;
            let (etag, mut records) = if current.status() == wafi_http_types::StatusCode::NOT_FOUND
            {
                (None, Vec::new())
            } else {
                let body: wafi_common::json::Value = current.error_for_status()?.json().await?;
                let etag = body["etag"]
                    .as_str()
                    .context("Azure DNS record set without an etag")?
                    .to_string();
                let records = body["properties"]["TXTRecords"].as_array().cloned();
                (Some(etag), records.unwrap_or_default())
            };
            let before = records.len();
            records.retain(|r| r["value"] != own);
            if add {
                records.push(wafi_common::json!({"value": [value]}));
            } else if records.len() == before {
                return Ok(());
            }
            let write = if records.is_empty() {
                self.http.delete(&url)
            } else {
                self.http
                    .put(&url)
                    .json(&wafi_common::json!({"properties": {"TTL": 60, "TXTRecords": records}}))
            };
            // Only over the set as read: 412 if another writer came first.
            let write = match etag {
                Some(etag) => write.header("if-match", etag),
                None => write.header("if-none-match", "*"),
            };
            let written = write
                .bearer_auth(&token)
                .timeout(Duration::from_secs(30))
                .send()
                .await?;
            if !matches!(
                written.status(),
                wafi_http_types::StatusCode::PRECONDITION_FAILED
                    | wafi_http_types::StatusCode::CONFLICT
            ) {
                written.error_for_status()?;
                return Ok(());
            }
        }
        bail!("TXT record set {relative} keeps changing: gave up after {AZURE_ATTEMPTS} tries")
    }
}

/// Run a DNS hook: `<command...> <action> <fqdn> <value>`, killed after two
/// minutes.
async fn exec(command: &[String], action: &str, fqdn: &str, value: &str) -> anyhow::Result<()> {
    let (program, args) = command.split_first().context("empty dns command")?;
    let mut cmd = std::process::Command::new(program);
    cmd.args(args).args([action, fqdn, value]);
    let output = tokio::task::spawn_blocking(move || {
        run_until(cmd, Instant::now() + Duration::from_secs(120))
    })
    .await
    .context("dns command")??;
    ensure!(
        output.status.success(),
        "dns command {action} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Maximum stdout/stderr bytes retained per DNS hook invocation; excess bytes
/// are still drained to prevent pipe stalls without unbounded memory growth.
const MAX_HOOK_OUTPUT: usize = 64 * 1024;

/// Run `cmd` to its end on this (blocking) thread, or kill its process group
/// at `deadline`; its output is drained meanwhile (capped at `MAX_HOOK_OUTPUT`
/// retained bytes per stream) so a full pipe cannot stall it and a grandchild
/// holding stdout/stderr open cannot hang past `deadline` or leak threads. Not
/// tokio's process support: its driver reaps exited children on every park of
/// every runtime, a few atomic operations per request for a hook that runs at
/// certificate renewals (docs/performance/tuning.md §26).
#[cfg(unix)]
fn run_until(
    mut cmd: std::process::Command,
    deadline: Instant,
) -> anyhow::Result<std::process::Output> {
    use std::io::{ErrorKind, Read};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    const DRAIN_PER_TICK: usize = 64 * 1024;
    const POST_EXIT_DRAIN_GRACE: Duration = Duration::from_millis(50);

    fn kill_child_and_group(child: &mut std::process::Child) {
        if let Ok(pgid) = libc::pid_t::try_from(child.id())
            && pgid > 1
        {
            // SAFETY: child was spawned with `process_group(0)` and has not
            // yet been reaped, so `pgid` identifies its dedicated process group.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    struct ChildGuard {
        child: std::process::Child,
        reaped: bool,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if !self.reaped {
                kill_child_and_group(&mut self.child);
                self.reaped = true;
            }
        }
    }

    fn set_nonblocking(fd: libc::c_int) -> std::io::Result<()> {
        // SAFETY: `fd` is an owned live pipe descriptor from `Child`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: sets only `O_NONBLOCK` on our owned pipe descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn drain_nonblocking(pipe: &mut Option<impl Read>, dst: &mut Vec<u8>) {
        let mut drained = 0usize;
        let mut buf = [0u8; 4096];
        while drained < DRAIN_PER_TICK {
            let Some(reader) = pipe.as_mut() else {
                break;
            };
            match reader.read(&mut buf) {
                Ok(0) => {
                    *pipe = None;
                    break;
                }
                Ok(n) => {
                    drained += n;
                    let keep = n.min(MAX_HOOK_OUTPUT.saturating_sub(dst.len()));
                    if keep > 0 {
                        dst.extend_from_slice(&buf[..keep]);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    *pipe = None;
                    break;
                }
            }
        }
    }

    cmd.process_group(0);
    let mut guard = ChildGuard {
        child: cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
        reaped: false,
    };
    let mut stdout_pipe = guard.child.stdout.take();
    let mut stderr_pipe = guard.child.stderr.take();
    if let Some(ref p) = stdout_pipe {
        set_nonblocking(p.as_raw_fd())?;
    }
    if let Some(ref p) = stderr_pipe {
        set_nonblocking(p.as_raw_fd())?;
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut status: Option<std::process::ExitStatus> = None;
    let mut drain_deadline: Option<Instant> = None;

    loop {
        drain_nonblocking(&mut stdout_pipe, &mut stdout);
        drain_nonblocking(&mut stderr_pipe, &mut stderr);

        if status.is_none() {
            if let Some(s) = guard.child.try_wait()? {
                guard.reaped = true;
                status = Some(s);
                drain_deadline = Some(deadline.min(Instant::now() + POST_EXIT_DRAIN_GRACE));
                continue;
            }
            if Instant::now() >= deadline {
                kill_child_and_group(&mut guard.child);
                guard.reaped = true;
                bail!("dns command timed out");
            }
        }

        if let Some(s) = status
            && ((stdout_pipe.is_none() && stderr_pipe.is_none())
                || Instant::now() >= drain_deadline.unwrap_or(deadline))
        {
            return Ok(std::process::Output {
                status: s,
                stdout,
                stderr,
            });
        }

        let wait_until = drain_deadline.unwrap_or(deadline);
        let rem = wait_until.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            continue;
        }
        let step_ms = rem.as_millis().clamp(1, 20) as libc::c_int;

        let mut fds = [
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let mut nfds = 0usize;
        let mut out_idx = None;
        let mut err_idx = None;
        if let Some(ref p) = stdout_pipe {
            fds[nfds].fd = p.as_raw_fd();
            out_idx = Some(nfds);
            nfds += 1;
        }
        if let Some(ref p) = stderr_pipe {
            fds[nfds].fd = p.as_raw_fd();
            err_idx = Some(nfds);
            nfds += 1;
        }
        if nfds == 0 {
            std::thread::sleep(Duration::from_millis(step_ms as u64));
        } else {
            // SAFETY: `fds[..nfds]` contains live descriptors owned by this function.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds as libc::nfds_t, step_ms) };
            if rc > 0 {
                if let Some(i) = out_idx
                    && (fds[i].revents & libc::POLLNVAL) != 0
                {
                    stdout_pipe = None;
                }
                if let Some(i) = err_idx
                    && (fds[i].revents & libc::POLLNVAL) != 0
                {
                    stderr_pipe = None;
                }
            }
        }
    }
}

#[cfg(not(unix))]
fn run_until(
    mut cmd: std::process::Command,
    deadline: Instant,
) -> anyhow::Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    fn drain(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(mut pipe) = pipe {
                let mut buf = [0u8; 4096];
                while let Ok(n) = pipe.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let keep = n.min(MAX_HOOK_OUTPUT.saturating_sub(out.len()));
                    if keep > 0 {
                        out.extend_from_slice(&buf[..keep]);
                    }
                }
            }
            out
        })
    }
    let (stdout, stderr) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("dns command timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

/// The certificate groups: one per site with hostnames, plus `[tls]
/// domains`.
pub fn domain_groups(config: &crate::config::Config, extra: &[String]) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = config
        .sites
        .iter()
        .filter(|s| !s.hosts.is_empty())
        .map(|s| s.hosts.clone())
        .chain(
            // TCP listeners that terminate TLS.
            config
                .tcp
                .iter()
                .filter(|t| t.tls == crate::config::TcpTls::Terminate && !t.hosts.is_empty())
                .map(|t| t.hosts.clone()),
        )
        .collect();
    let extra: Vec<String> = extra
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !groups.iter().flatten().any(|g| g == d))
        .collect();
    if !extra.is_empty() {
        groups.push(extra);
    }
    groups
}

/// The path a CA fetches for an HTTP-01 token.
pub fn http01_token(path: &str) -> Option<&str> {
    path.strip_prefix("/.well-known/acme-challenge/")
        .filter(|t| {
            !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_hooks_report_output_failure_and_time_out() {
        let sh = |script: &str| {
            let mut cmd = std::process::Command::new("sh");
            cmd.args(["-c", script]);
            cmd
        };
        let later = || Instant::now() + Duration::from_secs(30);
        let out = run_until(sh("echo out; echo err >&2"), later()).unwrap();
        assert!(out.status.success());
        assert_eq!(
            (&out.stdout[..], &out.stderr[..]),
            (&b"out\n"[..], &b"err\n"[..])
        );
        // More than a pipe holds, before it exits: drained without stalling,
        // and retained memory stays bounded at MAX_HOOK_OUTPUT.
        let out = run_until(sh("head -c 1000000 /dev/zero"), later()).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), MAX_HOOK_OUTPUT);
        assert!(!run_until(sh("exit 3"), later()).unwrap().status.success());
        let started = Instant::now();
        let err = run_until(
            sh("exec sleep 30"),
            Instant::now() + Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));

        // Infinite output still honors deadline without starving the timeout.
        let started = Instant::now();
        let err = run_until(
            sh("exec cat /dev/zero"),
            Instant::now() + Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));

        // Grandchild holding stdout/stderr open after child exits must not
        // hang past the post-exit drain grace period.
        let started = Instant::now();
        let out = run_until(sh("sleep 3 & echo err >&2; exit 0"), later()).unwrap();
        assert!(out.status.success());
        assert_eq!(&out.stderr[..], b"err\n");
        assert!(started.elapsed() < Duration::from_secs(2));

        // On timeout, the whole process group (including grandchildren) is killed.
        #[cfg(unix)]
        {
            let pid_file = wafi_common::scratch::Scratch::file("wafi-acme-pgrp", "pid");
            let script = format!("sleep 30 & echo $! > '{}'; wait", pid_file.display());
            let err =
                run_until(sh(&script), Instant::now() + Duration::from_millis(250)).unwrap_err();
            assert!(err.to_string().contains("timed out"), "{err}");
            let pid_str = std::fs::read_to_string(&pid_file).unwrap_or_default();
            if let Ok(gpid) = pid_str.trim().parse::<libc::pid_t>() {
                let mut dead = false;
                for _ in 0..40 {
                    // SAFETY: signal 0 only checks process existence.
                    if unsafe { libc::kill(gpid, 0) } != 0 {
                        dead = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                assert!(dead, "grandchild pid {gpid} survived timeout");
            }
        }
    }

    #[test]
    fn names_and_patterns() {
        assert!(valid_hostname("app.example.com"));
        assert!(valid_hostname("*.example.com"));
        assert!(!valid_hostname("localhost"));
        assert!(!valid_hostname("10.0.0.1"));
        assert!(!valid_hostname("bad_name.example.com"));
        assert!(!valid_hostname("-x.example.com"));
        assert!(!valid_hostname("APP.example.com"));
        assert!(matches("*.example.com", "a.example.com"));
        assert!(!matches("*.example.com", "a.b.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(matches("shop.example.com", "shop.example.com"));
        assert_eq!(
            http01_token("/.well-known/acme-challenge/abc-_9"),
            Some("abc-_9")
        );
        assert_eq!(http01_token("/.well-known/acme-challenge/../x"), None);
        assert_eq!(file_name("*.example.com"), "_wildcard_.example.com");
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            group_key(&names(&["wild.example.com", "*.wild.example.com"])),
            group_key(&names(&["*.wild.example.com", "wild.example.com"]))
        );
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    /// A CA validating TLS-ALPN-01 (ALPN acme-tls/1, the name as SNI) gets
    /// the challenge certificate.
    #[tokio::test]
    async fn tls_alpn_01_challenge_is_served() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme");
        let tls: Tls = toml::from_str(&format!(
            "mode = \"acme\"\ncache_dir = \"{}\"\n",
            dir.display()
        ))
        .unwrap();
        let acme = Acme::new(
            &tls,
            vec![vec!["a.example.com".into()]],
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        )
        .unwrap();
        let cert = acme.alpn_certificate("a.example.com", &[7u8; 32]).unwrap();
        acme.alpn.insert("a.example.com".into(), cert);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(acme.clone());
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let result = acceptor.accept(tcp).await;
            eprintln!("server side: {:?}", result.as_ref().err());
        });
        #[derive(Debug)]
        struct AcceptAll;
        impl rustls::client::danger::ServerCertVerifier for AcceptAll {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &rustls::pki_types::ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll))
            .with_no_client_auth();
        client.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect("a.example.com".try_into().unwrap(), tcp)
            .await
            .expect("challenge handshake");
        let (_, session) = tls.get_ref();
        assert_eq!(session.alpn_protocol(), Some(ACME_TLS_ALPN));
        let presented = &session.peer_certificates().unwrap()[0];
        let parsed = crate::x509::parse(presented).unwrap();
        assert!(
            parsed
                .extension_oids()
                .any(|oid| oid == "1.3.6.1.5.5.7.1.31")
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use wafi_http::router::IntoResponse;
    use wafi_http::router::{Path as UrlPath, State};
    use wafi_http::router::{delete, get, post};

    type Records = Arc<StdMutex<HashMap<String, wafi_common::json::Value>>>;

    async fn serve(router: wafi_http::router::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await });
        format!("http://{addr}")
    }

    fn token_file(test: &str) -> wafi_common::scratch::Scratch {
        let file = wafi_common::scratch::Scratch::file(&format!("wafi-dns-{test}"), "token");
        std::fs::write(&file, "t0ken").unwrap();
        file
    }

    /// The part of Azure DNS's record set API the provider uses, with its
    /// ETags: `If-Match` and `If-None-Match: *` answer 412 when the set has
    /// changed.
    #[derive(Default)]
    struct Arm {
        sets: HashMap<String, wafi_common::json::Value>,
        version: u64,
        /// Reads still to hold until two writers have read the same set.
        holds: usize,
        /// Refuse every write, as if someone always wrote first.
        busy: bool,
        writes: usize,
    }

    impl Arm {
        fn refuses(&mut self, name: &str, headers: &wafi_http_types::HeaderMap) -> bool {
            self.writes += 1;
            let etag = self.sets.get(name).map(|s| s["etag"].as_str().unwrap());
            self.busy
                || headers.get("if-none-match").is_some_and(|_| etag.is_some())
                || headers
                    .get("if-match")
                    .is_some_and(|m| Some(m.to_str().unwrap()) != etag)
        }

        /// The values of the set, each record's strings joined by `|`.
        fn values(&self, name: &str) -> Vec<String> {
            let Some(set) = self.sets.get(name) else {
                return Vec::new();
            };
            let mut values: Vec<String> = set["properties"]["TXTRecords"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    let parts = r["value"].as_array().unwrap().iter();
                    parts
                        .map(|v| v.as_str().unwrap())
                        .collect::<Vec<_>>()
                        .join("|")
                })
                .collect();
            values.sort();
            values
        }
    }

    struct Pair(tokio::sync::Barrier);

    impl Default for Pair {
        fn default() -> Self {
            Self(tokio::sync::Barrier::new(2))
        }
    }

    #[derive(Clone, Default)]
    struct FakeArm {
        arm: Arc<StdMutex<Arm>>,
        both_read: Arc<Pair>,
    }

    async fn fake_arm() -> (FakeArm, String) {
        use wafi_http_types::StatusCode;
        let fake = FakeArm::default();
        let path = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/dnsZones/example.com/TXT/{name}";
        let router = wafi_http::router::Router::new()
            .route(
                path,
                get(
                    |State(f): State<FakeArm>,
                     UrlPath(name): UrlPath<String>,
                     headers: wafi_http_types::HeaderMap| async move {
                        assert_eq!(headers["authorization"], "Bearer t0ken");
                        let (set, hold) = {
                            let mut a = f.arm.lock().unwrap();
                            let hold = a.holds > 0;
                            a.holds = a.holds.saturating_sub(1);
                            (a.sets.get(&name).cloned(), hold)
                        };
                        if hold {
                            f.both_read.0.wait().await;
                        }
                        match set {
                            Some(v) => wafi_http::router::Json(v).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                )
                .put(
                    |State(f): State<FakeArm>,
                     UrlPath(name): UrlPath<String>,
                     headers: wafi_http_types::HeaderMap,
                     wafi_http::router::Json(mut body): wafi_http::router::Json<
                        wafi_common::json::Value,
                    >| async move {
                        let mut a = f.arm.lock().unwrap();
                        if a.refuses(&name, &headers) {
                            return StatusCode::PRECONDITION_FAILED;
                        }
                        a.version += 1;
                        body["etag"] = wafi_common::json!(format!("e{}", a.version));
                        a.sets.insert(name, body);
                        StatusCode::OK
                    },
                )
                .delete(
                    |State(f): State<FakeArm>,
                     UrlPath(name): UrlPath<String>,
                     headers: wafi_http_types::HeaderMap| async move {
                        let mut a = f.arm.lock().unwrap();
                        if a.refuses(&name, &headers) {
                            return StatusCode::PRECONDITION_FAILED;
                        }
                        a.sets.remove(&name);
                        StatusCode::OK
                    },
                ),
            )
            .with_state(fake.clone());
        (fake, serve(router).await)
    }

    /// A gateway's Azure DNS provider for the zone example.com.
    fn azure(base: &str, token: &std::path::Path) -> Dns {
        Dns::new(
            &DnsProvider::Azure {
                subscription: "sub".into(),
                resource_group: "rg".into(),
                zone: "example.com".into(),
                managed_identity_client_id: None,
                token_file: Some(token.to_path_buf()),
                management_url: Some(base.into()),
            },
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        )
    }

    const FQDN: &str = "_acme-challenge.wild.example.com";
    const SET: &str = "_acme-challenge.wild";

    /// Azure DNS: a name and its wildcard share one TXT record set, so
    /// values are merged in and taken out one by one.
    #[tokio::test]
    async fn azure_dns_merges_txt_values() {
        let token = token_file("azure");
        let (fake, base) = fake_arm().await;
        let dns = azure(&base, &token);
        dns.present(FQDN, "one").await.unwrap();
        dns.present(FQDN, "two").await.unwrap();
        assert_eq!(fake.arm.lock().unwrap().values(SET), ["one", "two"]);
        dns.cleanup(FQDN, "one").await.unwrap();
        assert_eq!(fake.arm.lock().unwrap().values(SET), ["two"]);
        // A value that is not there is not written over.
        let writes = fake.arm.lock().unwrap().writes;
        dns.cleanup(FQDN, "one").await.unwrap();
        assert_eq!(fake.arm.lock().unwrap().writes, writes);
        dns.cleanup(FQDN, "two").await.unwrap();
        assert!(fake.arm.lock().unwrap().sets.is_empty());
        assert!(dns.present("_acme-challenge.other.org", "x").await.is_err());
    }

    /// Two gateways that read the record set before either writes it keep
    /// each other's values, and another's record stays as it was.
    #[tokio::test]
    async fn azure_dns_concurrent_writers_keep_each_others_values() {
        let token = token_file("azure-race");
        let (fake, base) = fake_arm().await;
        let (one, two) = (azure(&base, &token), azure(&base, &token));
        let present = async || {
            fake.arm.lock().unwrap().holds = 2;
            let (a, b) = tokio::join!(one.present(FQDN, "one"), two.present(FQDN, "two"));
            a.unwrap();
            b.unwrap();
        };
        let cleanup = async || {
            fake.arm.lock().unwrap().holds = 2;
            let (a, b) = tokio::join!(one.cleanup(FQDN, "one"), two.cleanup(FQDN, "two"));
            a.unwrap();
            b.unwrap();
        };
        // No record set yet, then none left.
        present().await;
        assert_eq!(fake.arm.lock().unwrap().values(SET), ["one", "two"]);
        cleanup().await;
        assert!(fake.arm.lock().unwrap().sets.is_empty());

        fake.arm.lock().unwrap().sets.insert(
            SET.into(),
            wafi_common::json!({"etag": "e0", "properties": {"TXTRecords": [{"value": ["other", "part"]}]}}),
        );
        present().await;
        assert_eq!(
            fake.arm.lock().unwrap().values(SET),
            ["one", "other|part", "two"]
        );
        cleanup().await;
        assert_eq!(fake.arm.lock().unwrap().values(SET), ["other|part"]);
    }

    #[tokio::test]
    async fn azure_dns_gives_up_on_a_record_set_that_keeps_changing() {
        let token = token_file("azure-busy");
        let (fake, base) = fake_arm().await;
        fake.arm.lock().unwrap().busy = true;
        let error = azure(&base, &token).present(FQDN, "one").await;
        assert!(format!("{:#}", error.unwrap_err()).contains("changing"));
        assert_eq!(fake.arm.lock().unwrap().writes, AZURE_ATTEMPTS);
    }

    #[tokio::test]
    async fn cloudflare_dns_creates_and_deletes_records() {
        let token = token_file("cloudflare");
        let records: Records = Default::default();
        let router = wafi_http::router::Router::new()
            .route(
                "/zones/z1/dns_records",
                post(
                    |State(r): State<Records>,
                     headers: wafi_http_types::HeaderMap,
                     wafi_http::router::Json(body): wafi_http::router::Json<
                        wafi_common::json::Value,
                    >| async move {
                        assert_eq!(headers["authorization"], "Bearer t0ken");
                        assert_eq!(body["type"], "TXT");
                        let id = format!("id{}", r.lock().unwrap().len());
                        r.lock().unwrap().insert(id.clone(), body);
                        wafi_http::router::Json(
                            wafi_common::json!({"success": true, "result": {"id": id}}),
                        )
                    },
                ),
            )
            .route(
                "/zones/z1/dns_records/{id}",
                delete(
                    |State(r): State<Records>, UrlPath(id): UrlPath<String>| async move {
                        r.lock().unwrap().remove(&id);
                    },
                ),
            )
            .with_state(records.clone());
        let base = serve(router).await;
        let dns = Dns::new(
            &DnsProvider::Cloudflare {
                zone_id: "z1".into(),
                api_token_file: token.to_path_buf(),
                api_url: Some(base),
            },
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        );
        let fqdn = "_acme-challenge.example.com";
        dns.present(fqdn, "one").await.unwrap();
        dns.present(fqdn, "two").await.unwrap();
        assert_eq!(records.lock().unwrap().len(), 2);
        assert_eq!(records.lock().unwrap()["id0"]["content"], "one");
        dns.cleanup(fqdn, "one").await.unwrap();
        dns.cleanup(fqdn, "two").await.unwrap();
        assert!(records.lock().unwrap().is_empty());
    }
}

/// A whole issuance through `acme_client` against a fake ACME CA in this
/// process: every request's JWS is verified (ES256 with the account's JWK,
/// `kid` after the account exists, the `url` and a one-time nonce), one
/// `badNonce` is answered and must be retried, the order is polled through
/// a `Retry-After`, the HTTP-01 answer is checked against the key
/// authorization the CA computes itself, and the CSR is signed by a test
/// CA; the certificate must then serve. A second `Acme` loads the stored
/// account and issues again with it.
#[cfg(test)]
mod issuance_tests {
    use super::*;
    use wafi_common::codec::base64;
    use wafi_common::json::Value;

    #[derive(Default)]
    struct Ca {
        base: String,
        jwk: Option<Value>,
        nonces: std::collections::HashSet<String>,
        next_nonce: u64,
        bad_nonce_sent: bool,
        accounts: usize,
        orders: Vec<(Vec<String>, &'static str)>,
        polls: usize,
        retry_after_sent: bool,
        answer_ok: Option<bool>,
        certificate: Option<String>,
        acme: Option<Arc<Acme>>,
        /// Require external account binding with this kid and MAC key.
        eab: Option<(&'static str, &'static [u8])>,
        /// Offer renewal information with this window.
        window: Option<(&'static str, &'static str)>,
        /// Certificates asked about, and `replaces` and `profile` of orders.
        asked: Vec<String>,
        replaced: Vec<Option<String>>,
        profiles: Vec<Option<String>>,
        refuse_replaces: bool,
    }

    fn thumbprint(jwk: &Value) -> String {
        let s = |k: &str| jwk[k].as_str().unwrap().to_string();
        let canonical = format!(
            r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
            s("crv"),
            s("kty"),
            s("x"),
            s("y")
        );
        base64::encode_url(wafi_common::sha256::Sha256::digest(canonical.as_bytes()))
    }

    fn verify(jwk: &Value, signed: &[u8], signature: &[u8]) -> bool {
        let x = base64::decode_url(jwk["x"].as_str().unwrap()).unwrap();
        let y = base64::decode_url(jwk["y"].as_str().unwrap()).unwrap();
        let mut point = vec![4u8];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
            &point,
        )
        .verify(signed, signature)
        .is_ok()
    }

    type Reply = wafi_http_types::Response<wafi_http::Body>;

    fn reply(ca: &mut Ca, status: u16, extra: &[(&str, String)], body: String) -> Reply {
        ca.next_nonce += 1;
        let nonce = format!("nonce-{}", ca.next_nonce);
        ca.nonces.insert(nonce.clone());
        let mut response = wafi_http_types::Response::builder()
            .status(status)
            .header("replay-nonce", nonce);
        for (k, v) in extra {
            response = response.header(*k, v.as_str());
        }
        response.body(wafi_http::Body::from(body)).unwrap()
    }

    fn problem(ca: &mut Ca, status: u16, kind: &str, detail: &str) -> Reply {
        let body = format!(
            r#"{{"type":"urn:ietf:params:acme:error:{kind}","detail":"{detail}","status":{status}}}"#
        );
        reply(
            ca,
            status,
            &[("content-type", "application/problem+json".into())],
            body,
        )
    }

    async fn handle(ca: Arc<Mutex<Ca>>, req: wafi_http::router::Request) -> Reply {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        // RFC 8555 §6.1: every request carries a User-Agent; Pebble and
        // Boulder refuse one without (found by scripts/test/acme-pebble-check.sh).
        let agent = req
            .headers()
            .get(wafi_http_types::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            agent.starts_with("wafi-gateway/"),
            "User-Agent {agent:?} on {path}"
        );
        let body = wafi_http_types::body::util::BodyExt::collect(req.into_body())
            .await
            .unwrap()
            .to_bytes();
        let mut guard = ca.lock().unwrap();
        let ca_state = &mut *guard;
        let base = ca_state.base.clone();
        if path == "/dir" {
            let ari = if ca_state.window.is_some() {
                format!(r#","renewalInfo":"{base}/ari""#)
            } else {
                String::new()
            };
            let required = ca_state.eab.is_some();
            let dir = format!(
                r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/acct","newOrder":"{base}/order","revokeCert":"{base}/revoke"{ari},"meta":{{"externalAccountRequired":{required},"profiles":{{"shortlived":"six days"}}}}}}"#
            );
            return reply(ca_state, 200, &[], dir);
        }
        if path == "/nonce" {
            return reply(ca_state, 200, &[], String::new());
        }
        if let Some(id) = path.strip_prefix("/ari/") {
            let (start, end) = ca_state.window.expect("renewal information offered");
            ca_state.asked.push(id.to_string());
            let body = format!(r#"{{"suggestedWindow":{{"start":"{start}","end":"{end}"}}}}"#);
            return reply(ca_state, 200, &[("retry-after", "7200".into())], body);
        }
        assert_eq!(method, wafi_http_types::Method::POST, "{path}");
        // The JWS.
        let jws: Value = wafi_common::json::from_slice(&body).unwrap();
        let protected_b64 = jws["protected"].as_str().unwrap();
        let payload_b64 = jws["payload"].as_str().unwrap();
        let signature = base64::decode_url(jws["signature"].as_str().unwrap()).unwrap();
        let protected: Value =
            wafi_common::json::from_slice(&base64::decode_url(protected_b64).unwrap()).unwrap();
        assert_eq!(protected["alg"].as_str(), Some("ES256"));
        assert_eq!(protected["url"].as_str().unwrap(), format!("{base}{path}"));
        let nonce = protected["nonce"].as_str().unwrap().to_string();
        assert!(
            ca_state.nonces.remove(&nonce),
            "a nonce is used once: {nonce}"
        );
        let signed = format!("{protected_b64}.{payload_b64}");
        let jwk = if path == "/acct" {
            assert!(protected["kid"].is_null());
            let jwk = protected["jwk"].clone();
            ca_state.jwk = Some(jwk.clone());
            jwk
        } else {
            assert!(protected["jwk"].is_null(), "kid after the account exists");
            assert_eq!(protected["kid"].as_str().unwrap(), format!("{base}/acct/1"));
            ca_state.jwk.clone().expect("account first")
        };
        assert!(verify(&jwk, signed.as_bytes(), &signature), "JWS signature");
        let payload: Value = if payload_b64.is_empty() {
            Value::Null
        } else {
            wafi_common::json::from_slice(&base64::decode_url(payload_b64).unwrap()).unwrap()
        };
        match path.as_str() {
            "/acct" => {
                assert_eq!(payload["termsOfServiceAgreed"], Value::Bool(true));
                if let Some((kid, key)) = ca_state.eab {
                    check_binding(
                        &payload["externalAccountBinding"],
                        kid,
                        key,
                        &format!("{base}/acct"),
                        &jwk,
                    );
                }
                ca_state.accounts += 1;
                reply(
                    ca_state,
                    201,
                    &[("location", format!("{base}/acct/1"))],
                    r#"{"status":"valid"}"#.into(),
                )
            }
            "/order" => {
                // One badNonce, which the client must retry.
                if !ca_state.bad_nonce_sent {
                    ca_state.bad_nonce_sent = true;
                    return problem(ca_state, 400, "badNonce", "stale");
                }
                let text = |k: &str| payload[k].as_str().map(str::to_string);
                if ca_state.refuse_replaces && text("replaces").is_some() {
                    return problem(ca_state, 409, "alreadyReplaced", "replaced before");
                }
                ca_state.replaced.push(text("replaces"));
                ca_state.profiles.push(text("profile"));
                let names: Vec<String> = payload["identifiers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i["value"].as_str().unwrap().to_string())
                    .collect();
                ca_state.orders.push((names, "pending"));
                ca_state.polls = 0;
                ca_state.retry_after_sent = false;
                ca_state.answer_ok = None;
                let order = order_json(ca_state);
                reply(ca_state, 201, &[("location", format!("{base}/o/1"))], order)
            }
            "/authz/1" => {
                let status = match ca_state.answer_ok {
                    None => "pending",
                    Some(true) => "valid",
                    Some(false) => "invalid",
                };
                let name = ca_state.orders.last().unwrap().0[0].clone();
                let error = if ca_state.answer_ok == Some(false) {
                    r#","error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"wrong key authorization"}"#
                } else {
                    ""
                };
                let body = format!(
                    r#"{{"identifier":{{"type":"dns","value":"{name}"}},"status":"{status}","challenges":[{{"type":"http-01","url":"{base}/chall/1","token":"tok-1","status":"pending"{error}}},{{"type":"tls-alpn-01","url":"{base}/chall/2","token":"tok-2","status":"pending"}}]}}"#
                );
                reply(ca_state, 200, &[], body)
            }
            "/chall/1" => {
                // The CA's own key authorization against what WaFi serves.
                let expected = format!("tok-1.{}", thumbprint(&jwk));
                let served = ca_state.acme.as_ref().unwrap().http01("tok-1");
                ca_state.answer_ok = Some(served.as_deref() == Some(expected.as_str()));
                // A wrong answer fails the authorization and the order.
                ca_state.orders.last_mut().unwrap().1 = if ca_state.answer_ok == Some(true) {
                    "ready"
                } else {
                    "invalid"
                };
                reply(
                    ca_state,
                    200,
                    &[],
                    r#"{"type":"http-01","status":"processing"}"#.into(),
                )
            }
            "/o/1" => {
                ca_state.polls += 1;
                // The first poll of a good order: still pending, come back
                // in a second.
                if !ca_state.retry_after_sent && ca_state.answer_ok == Some(true) {
                    ca_state.retry_after_sent = true;
                    let mut order = order_json(ca_state);
                    order = order.replace(r#""status":"ready""#, r#""status":"pending""#);
                    return reply(ca_state, 200, &[("retry-after", "1".into())], order);
                }
                let order = order_json(ca_state);
                reply(ca_state, 200, &[], order)
            }
            "/fin/1" => {
                let csr = base64::decode_url(payload["csr"].as_str().unwrap()).unwrap();
                let mut csr = rcgen::CertificateSigningRequestParams::from_der(
                    &rustls::pki_types::CertificateSigningRequestDer::from(csr),
                )
                .unwrap();
                let names: Vec<String> = csr
                    .params
                    .subject_alt_names
                    .iter()
                    .map(|s| match s {
                        rcgen::SanType::DnsName(n) => n.to_string(),
                        other => panic!("unexpected SAN {other:?}"),
                    })
                    .collect();
                assert_eq!(names, ca_state.orders.last().unwrap().0);
                let ca_key = rcgen::KeyPair::generate().unwrap();
                let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
                params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                let ca_cert = params.self_signed(&ca_key).unwrap();
                let issuer = rcgen::Issuer::new(params, &ca_key);
                csr.params.use_authority_key_identifier_extension = true;
                let leaf = csr.signed_by(&issuer).unwrap();
                ca_state.certificate = Some(format!("{}{}", leaf.pem(), ca_cert.pem()));
                ca_state.orders.last_mut().unwrap().1 = "valid";
                let order = order_json(ca_state);
                reply(ca_state, 200, &[], order)
            }
            "/cert/1" => {
                let chain = ca_state.certificate.clone().unwrap();
                reply(
                    ca_state,
                    200,
                    &[("content-type", "application/pem-certificate-chain".into())],
                    chain,
                )
            }
            other => problem(ca_state, 404, "malformed", &format!("no {other}")),
        }
    }

    /// RFC 8555 §7.3.4: HS256 with the CA's key, over the account's JWK.
    fn check_binding(binding: &Value, kid: &str, key: &[u8], url: &str, jwk: &Value) {
        let field = |k: &str| binding[k].as_str().expect("an external account binding");
        let protected: Value =
            wafi_common::json::from_slice(&base64::decode_url(field("protected")).unwrap())
                .unwrap();
        assert_eq!(protected["alg"].as_str(), Some("HS256"));
        assert_eq!(protected["kid"].as_str(), Some(kid));
        assert_eq!(protected["url"].as_str(), Some(url));
        assert!(protected["nonce"].is_null());
        let bound: Value =
            wafi_common::json::from_slice(&base64::decode_url(field("payload")).unwrap()).unwrap();
        assert_eq!(&bound, jwk, "the account's key is bound");
        aws_lc_rs::hmac::verify(
            &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key),
            format!("{}.{}", field("protected"), field("payload")).as_bytes(),
            &base64::decode_url(field("signature")).unwrap(),
        )
        .expect("the binding's MAC");
    }

    fn order_json(ca: &Ca) -> String {
        let base = &ca.base;
        let (names, status) = ca.orders.last().unwrap();
        let ids: Vec<String> = names
            .iter()
            .map(|n| format!(r#"{{"type":"dns","value":"{n}"}}"#))
            .collect();
        let certificate = if *status == "valid" {
            format!(r#","certificate":"{base}/cert/1""#)
        } else {
            String::new()
        };
        format!(
            r#"{{"status":"{status}","identifiers":[{}],"authorizations":["{base}/authz/1"],"finalize":"{base}/fin/1"{certificate}}}"#,
            ids.join(",")
        )
    }

    async fn fake_ca() -> (Arc<Mutex<Ca>>, String) {
        let ca = Arc::new(Mutex::new(Ca::default()));
        let state = ca.clone();
        let router =
            wafi_http::router::Router::new().fallback(move |req: wafi_http::router::Request| {
                let state = state.clone();
                async move { handle(state, req).await }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await });
        ca.lock().unwrap().base = base.clone();
        (ca, format!("{base}/dir"))
    }

    fn acme(dir: &std::path::Path, directory: &str) -> Arc<Acme> {
        acme_with(dir, directory, "")
    }

    fn acme_with(dir: &std::path::Path, directory: &str, more: &str) -> Arc<Acme> {
        let tls: Tls = toml::from_str(&format!(
            "mode = \"acme\"\ncache_dir = \"{}\"\ndirectory_url = \"{directory}\"\nchallenge = \"http-01\"\ncontact = \"ops@example.com\"\n{more}",
            dir.display()
        ))
        .unwrap();
        Acme::new(
            &tls,
            vec![vec!["a.example.com".into()]],
            wafi_http::client::Client::new(),
            wafi_http::client::Client::new(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_certificate_is_issued_end_to_end() {
        let (ca, directory) = fake_ca().await;
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme-issue");
        let names = vec!["a.example.com".to_string()];

        let first = acme(&dir, &directory);
        ca.lock().unwrap().acme = Some(first.clone());
        first.issue(&names).await.unwrap();
        assert!(
            first.lookup("a.example.com").is_some(),
            "the certificate serves"
        );
        let served = crate::edge::Inventory::served(&*first);
        assert_eq!(served.len(), 1);
        assert_eq!(
            (served[0].name.as_str(), served[0].source),
            ("a.example.com", "acme")
        );
        assert!(served[0].not_after > served[0].not_before);
        assert!(
            first.http01("tok-1").is_none(),
            "the challenge answer is withdrawn"
        );
        {
            let ca = ca.lock().unwrap();
            assert_eq!(ca.accounts, 1);
            assert!(ca.bad_nonce_sent && ca.retry_after_sent);
            assert!(ca.polls >= 2);
        }
        let stored = std::fs::read_dir(&*dir)
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().starts_with("account-"))
            .expect("the account is stored");
        let credentials: crate::acme_client::Credentials =
            wafi_common::json::from_str(&std::fs::read_to_string(stored.path()).unwrap()).unwrap();
        assert_eq!(credentials.directory.as_deref(), Some(directory.as_str()));

        // A new process: the stored account is used, none is created.
        let second = acme(&dir, &directory);
        ca.lock().unwrap().acme = Some(second.clone());
        second.issue(&names).await.unwrap();
        assert_eq!(ca.lock().unwrap().accounts, 1);
        assert!(second.lookup("a.example.com").is_some());
    }

    #[tokio::test]
    async fn a_wrong_answer_fails_the_order_with_the_ca_reasons() {
        let (ca, directory) = fake_ca().await;
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme-refused");
        let refused = acme(&dir, &directory);
        let outcomes = wafi_common::metrics::IntCounterVec::new(
            wafi_common::metrics::Opts::new("issuance", "help"),
            &["result"],
        )
        .unwrap();
        refused.report_to(crate::edge::AcmeReport::new(
            crate::security::audit::AuditLog::disabled(
                wafi_common::metrics::IntCounter::new("dropped", "help").unwrap(),
            ),
            &outcomes,
        ));
        // The CA checks against another Acme, which serves no answer.
        let other_dir = wafi_common::scratch::Scratch::dir("wafi-acme-other");
        ca.lock().unwrap().acme = Some(acme(&other_dir, &directory));
        let error = refused
            .issue(&["a.example.com".to_string()])
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Invalid"), "{error}");
        assert!(
            error.contains("a.example.com"),
            "the CA's reasons are named: {error}"
        );
        assert!(refused.lookup("a.example.com").is_none());
        assert_eq!(outcomes.with_label_values(&["failed"]).get(), 1);
    }

    const MAC_KEY: &[u8] = b"a MAC key the CA handed out, 32+";

    /// An `eab` setting with its key file.
    fn eab_setting(dir: &std::path::Path) -> String {
        let file = dir.join("eab.key");
        std::fs::write(&file, format!("{}\n", base64::encode_url(MAC_KEY))).unwrap();
        format!(
            "eab = {{ kid = \"kid-1\", hmac_key_file = \"{}\" }}\n",
            file.display()
        )
    }

    #[tokio::test]
    async fn an_account_is_bound_to_the_external_account() {
        let (ca, directory) = fake_ca().await;
        ca.lock().unwrap().eab = Some(("kid-1", MAC_KEY));
        let names = vec!["a.example.com".to_string()];
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme-eab");
        let unbound = acme(&dir, &directory);
        let error = format!("{:#}", unbound.issue(&names).await.unwrap_err());
        assert!(error.contains("tls.eab"), "{error}");
        assert_eq!(ca.lock().unwrap().accounts, 0);

        let bound = acme_with(&dir, &directory, &eab_setting(&dir));
        ca.lock().unwrap().acme = Some(bound.clone());
        bound.issue(&names).await.unwrap();
        assert_eq!(ca.lock().unwrap().accounts, 1);
    }

    #[tokio::test]
    async fn renewal_follows_the_cas_window_and_replaces_the_certificate() {
        let (ca, directory) = fake_ca().await;
        // Long past: renew now.
        ca.lock().unwrap().window = Some(("1970-01-01T00:00:00Z", "1970-01-02T00:00:00Z"));
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme-ari");
        let names = vec!["a.example.com".to_string()];
        let key = group_key(&names);
        let acme = acme(&dir, &directory);
        ca.lock().unwrap().acme = Some(acme.clone());
        acme.issue(&names).await.unwrap();
        let first = acme.managed.get(&key).unwrap().clone();
        let id = first.cert_id.clone().expect("a certificate identifier");
        // Right after issue a window in the past is held back.
        let now = first.not_before + 100;
        acme.refresh_renewal_info(&key, now).await;
        assert_eq!(ca.lock().unwrap().asked, std::slice::from_ref(&id));
        let asked = acme.managed.get(&key).unwrap().clone();
        assert_eq!(asked.next_check, now + 7200);
        assert!(!asked.due(now) && asked.due(first.not_before + 3600));
        // Not asked again before the CA said to.
        acme.refresh_renewal_info(&key, now + 60).await;
        assert_eq!(ca.lock().unwrap().asked.len(), 1);

        acme.issue(&names).await.unwrap();
        assert_eq!(ca.lock().unwrap().replaced, [None, Some(id.clone())]);
        let second = acme.managed.get(&key).unwrap().clone();
        assert_ne!(second.cert_id, Some(id));
        assert_eq!(second.suggested, None);

        // A CA that will not have the replacement still gets the order.
        acme.refresh_renewal_info(&key, second.not_before + 100)
            .await;
        ca.lock().unwrap().refuse_replaces = true;
        acme.issue(&names).await.unwrap();
        assert_eq!(ca.lock().unwrap().replaced.last(), Some(&None));
    }

    #[tokio::test]
    async fn a_profile_is_ordered_when_the_ca_offers_it() {
        let (ca, directory) = fake_ca().await;
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme-profile");
        let names = vec!["a.example.com".to_string()];
        let short = acme_with(&dir, &directory, "profile = \"shortlived\"\n");
        ca.lock().unwrap().acme = Some(short.clone());
        short.issue(&names).await.unwrap();
        assert_eq!(
            ca.lock().unwrap().profiles,
            [Some("shortlived".to_string())]
        );
        let unknown = acme_with(&dir, &directory, "profile = \"none\"\n");
        let error = format!("{:#}", unknown.issue(&names).await.unwrap_err());
        assert!(error.contains("no certificate profile"), "{error}");
    }

    #[tokio::test]
    async fn the_fallback_ca_issues_when_the_first_fails() {
        let (down, down_directory) = fake_ca().await;
        down.lock().unwrap().eab = Some(("kid-1", MAC_KEY));
        let (ca, directory) = fake_ca().await;
        let dir = wafi_common::scratch::Scratch::dir("wafi-acme-fallback");
        let acme = acme_with(
            &dir,
            &down_directory,
            &format!("[fallback]\ndirectory_url = \"{directory}\"\n"),
        );
        ca.lock().unwrap().acme = Some(acme.clone());
        acme.issue(&["a.example.com".to_string()]).await.unwrap();
        assert_eq!(ca.lock().unwrap().accounts, 1);
        assert!(acme.lookup("a.example.com").is_some());
    }
}
