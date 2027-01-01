//! WaFi's own ACME client (RFC 8555), on WaFi's HTTP client and the
//! aws-lc crypto rustls already carries; it replaced `instant-acme`, the
//! last crate that pulled the `http` crate into production builds.
//!
//! What `acme.rs` needs and nothing more: the directory, a nonce pool
//! (a `badNonce` answer is retried with a fresh nonce), JWS with ES256
//! (`jwk` for a new account, `kid` after), accounts (created, or loaded
//! from stored credentials in `instant-acme`'s format, so an account file
//! written before the switch keeps working), orders, authorizations,
//! challenges, finalize with a CSR (the certificate key generated here,
//! P-384 as before) and the certificate chain. Problem documents
//! (`urn:ietf:params:acme:error:*`) become errors that name the type and
//! the detail; polling honours `Retry-After`; every response body is
//! capped, every wait bounded. Also: external account binding (RFC 8555
//! §7.3.4), certificate profiles (`draft-ietf-acme-profiles`) and renewal
//! information (RFC 9773).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use wafi_common::codec::base64;
use wafi_http_types::{HeaderValue, Method, StatusCode, header};

/// Let's Encrypt's directories.
pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// The largest response body read (a directory, an order, a certificate
/// chain are a few KiB).
const MAX_BODY: usize = 1 << 20;
/// Attempts of one request when the CA answers `badNonce`.
const NONCE_ATTEMPTS: usize = 3;
/// Nonces kept for reuse.
const NONCES_KEPT: usize = 8;
const JOSE_JSON: &str = "application/jose+json";

/// The directory's URLs (RFC 8555 §7.1.1).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Directory {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_authz: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_change: Option<String>,
    /// Where renewal information is asked for (RFC 9773).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
}

/// The directory's metadata, as far as it is used.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    #[serde(default)]
    pub external_account_required: bool,
    /// Certificate profiles the CA offers: name, description.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, String>,
}

/// The CA account that new ACME accounts are bound to (external account
/// binding): the identifier and MAC key the CA handed out.
pub struct ExternalAccount {
    pub kid: String,
    pub hmac_key: Vec<u8>,
}

/// What an order asks for beyond its names.
#[derive(Clone, Copy, Debug, Default)]
pub struct OrderOptions<'a> {
    /// A certificate profile the directory lists.
    pub profile: Option<&'a str>,
    /// The certificate (RFC 9773 identifier) this one replaces.
    pub replaces: Option<&'a str>,
}

/// A stored account, in `instant-acme`'s format: the account URL, its
/// key (PKCS#8 DER, base64url without padding) and the directory URL (or,
/// from older versions, the directory's URLs).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Credentials {
    pub id: String,
    pub key_pkcs8: String,
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Directory>,
}

/// An ACME problem document (RFC 8555 §6.7, RFC 7807).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Problem {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub subproblems: Vec<Problem>,
}

impl Problem {
    /// The error type without its `urn:ietf:params:acme:error:` prefix.
    pub fn short(&self) -> &str {
        let kind = self.kind.as_deref().unwrap_or("unknown");
        kind.strip_prefix("urn:ietf:params:acme:error:")
            .unwrap_or(kind)
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.short())?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        for sub in &self.subproblems {
            write!(f, "; {sub}")?;
        }
        Ok(())
    }
}

/// A CA's refusal: the problem and, for rate limits, when to come back.
#[derive(Debug)]
pub struct ProblemError {
    pub status: StatusCode,
    pub problem: Problem,
    pub retry_after: Option<Duration>,
}

impl std::fmt::Display for ProblemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ACME {} ({})", self.problem, self.status.as_u16())?;
        if let Some(after) = self.retry_after {
            write!(f, ", retry after {}s", after.as_secs())?;
        }
        Ok(())
    }
}

impl std::error::Error for ProblemError {}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OrderStatus {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthorizationStatus {
    Pending,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Identifier {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

impl std::fmt::Display for Identifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.value)
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Challenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub error: Option<Problem>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Authorization {
    pub identifier: Identifier,
    pub status: AuthorizationStatus,
    #[serde(default)]
    pub challenges: Vec<Challenge>,
    #[serde(default)]
    pub wildcard: bool,
}

impl Authorization {
    /// The challenge of a type (`http-01`, `tls-alpn-01`, `dns-01`).
    pub fn challenge(&self, kind: &str) -> Option<&Challenge> {
        self.challenges.iter().find(|c| c.kind == kind)
    }
}

#[derive(Clone, Debug, Deserialize)]
struct OrderState {
    status: OrderStatus,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    error: Option<Problem>,
}

/// The account key: ES256 (ECDSA P-256), as instant-acme made them.
struct Key {
    pair: EcdsaKeyPair,
    /// The JWK (RFC 7517) of the public key, members in RFC 7638 order.
    jwk: String,
    /// Its thumbprint (RFC 7638), base64url.
    thumbprint: String,
}

impl Key {
    fn from_pkcs8(der: &[u8]) -> anyhow::Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
            .map_err(|e| anyhow::anyhow!("ACME account key: {e}"))?;
        // An uncompressed point: 0x04, x, y (32 bytes each).
        let point = pair.public_key().as_ref();
        anyhow::ensure!(
            point.len() == 65 && point[0] == 4,
            "ACME account key: not P-256"
        );
        let jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            base64::encode_url(&point[1..33]),
            base64::encode_url(&point[33..65])
        );
        let thumbprint = base64::encode_url(wafi_common::sha256::Sha256::digest(jwk.as_bytes()));
        Ok(Self {
            pair,
            jwk,
            thumbprint,
        })
    }

    fn generate() -> anyhow::Result<(Self, Vec<u8>)> {
        let der =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|e| anyhow::anyhow!("generating an ACME account key: {e}"))?;
        let der = der.as_ref().to_vec();
        Ok((Self::from_pkcs8(&der)?, der))
    }

    fn sign(&self, message: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(self
            .pair
            .sign(&SystemRandom::new(), message)
            .map_err(|e| anyhow::anyhow!("signing an ACME request: {e}"))?
            .as_ref()
            .to_vec())
    }
}

/// A challenge's key authorization (RFC 8555 §8.1).
pub struct KeyAuthorization(String);

impl KeyAuthorization {
    /// For HTTP-01.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its SHA-256, for TLS-ALPN-01 (RFC 8737 §3).
    pub fn digest(&self) -> [u8; 32] {
        wafi_common::sha256::Sha256::digest(self.0.as_bytes())
    }

    /// The TXT value of DNS-01: the digest, base64url.
    pub fn dns_value(&self) -> String {
        base64::encode_url(self.digest())
    }
}

/// A response: status, headers we use, body.
struct Reply {
    status: StatusCode,
    location: Option<String>,
    retry_after: Option<Duration>,
    body: bytes::Bytes,
}

struct Inner {
    http: wafi_http::client::Client,
    directory: Directory,
    nonces: Mutex<Vec<String>>,
}

/// An ACME account at one CA.
pub struct Account {
    inner: Arc<Inner>,
    key: Key,
    id: String,
}

impl Account {
    /// A new account (terms of service agreed), and its credentials to store.
    pub async fn create(
        http: wafi_http::client::Client,
        directory_url: &str,
        contacts: &[String],
        external: Option<&ExternalAccount>,
    ) -> anyhow::Result<(Self, Credentials)> {
        let inner = Arc::new(Inner {
            directory: fetch_directory(&http, directory_url).await?,
            http,
            nonces: Mutex::new(Vec::new()),
        });
        anyhow::ensure!(
            external.is_some()
                || !inner
                    .directory
                    .meta
                    .as_ref()
                    .is_some_and(|m| m.external_account_required),
            "this CA requires external account binding (tls.eab)"
        );
        let (key, der) = Key::generate()?;
        let mut payload = wafi_common::json::Map::new();
        payload.insert("termsOfServiceAgreed".into(), true.into());
        if !contacts.is_empty() {
            payload.insert(
                "contact".into(),
                wafi_common::json::Value::Array(
                    contacts.iter().map(|c| c.as_str().into()).collect(),
                ),
            );
        }
        if let Some(external) = external {
            let binding = bind(external, &key.jwk, &inner.directory.new_account)?;
            payload.insert("externalAccountBinding".into(), binding);
        }
        let payload = wafi_common::json::to_string(&wafi_common::json::Value::Object(payload))?;
        let mut account = Self {
            inner,
            key,
            id: String::new(),
        };
        let url = account.inner.directory.new_account.clone();
        let reply = account.post(&url, Some(&payload), Signer::Jwk).await?;
        account.id = reply
            .location
            .context("the CA gave the new account no Location")?;
        let credentials = Credentials {
            id: account.id.clone(),
            key_pkcs8: base64::encode_url(&der),
            directory: Some(directory_url.to_string()),
            urls: None,
        };
        Ok((account, credentials))
    }

    /// An account from stored credentials.
    pub async fn from_credentials(
        http: wafi_http::client::Client,
        credentials: Credentials,
    ) -> anyhow::Result<Self> {
        let der = base64::decode_url(credentials.key_pkcs8.trim_end_matches('='))
            .map_err(|_| anyhow::anyhow!("ACME account key: not base64url"))?;
        let key = Key::from_pkcs8(&der)?;
        let directory = match (credentials.directory, credentials.urls) {
            (Some(url), _) => fetch_directory(&http, &url).await?,
            (None, Some(urls)) => urls,
            (None, None) => bail!("ACME credentials name no directory"),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                http,
                directory,
                nonces: Mutex::new(Vec::new()),
            }),
            key,
            id: credentials.id,
        })
    }

    /// The account URL.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// A new order for DNS names.
    pub async fn new_order(
        &self,
        names: &[String],
        options: OrderOptions<'_>,
    ) -> anyhow::Result<Order<'_>> {
        let identifiers: Vec<wafi_common::json::Value> = names
            .iter()
            .map(|n| {
                let mut m = wafi_common::json::Map::new();
                m.insert("type".into(), "dns".into());
                m.insert("value".into(), n.as_str().into());
                wafi_common::json::Value::Object(m)
            })
            .collect();
        let mut payload = wafi_common::json::Map::new();
        payload.insert(
            "identifiers".into(),
            wafi_common::json::Value::Array(identifiers),
        );
        if let Some(profile) = options.profile {
            let offered = self.inner.directory.meta.as_ref().map(|m| &m.profiles);
            anyhow::ensure!(
                offered.is_some_and(|p| p.contains_key(profile)),
                "the CA offers no certificate profile {profile:?}"
            );
            payload.insert("profile".into(), profile.into());
        }
        // Only a CA with renewal information knows what "replaces" means.
        if let Some(replaces) = options.replaces
            && self.inner.directory.renewal_info.is_some()
        {
            payload.insert("replaces".into(), replaces.into());
        }
        let payload = wafi_common::json::to_string(&wafi_common::json::Value::Object(payload))?;
        let url = self.inner.directory.new_order.clone();
        let reply = self.post(&url, Some(&payload), Signer::Kid).await?;
        let url = reply
            .location
            .context("the CA gave the new order no Location")?;
        let state: OrderState =
            wafi_common::json::from_slice(&reply.body).context("the CA's order")?;
        Ok(Order {
            account: self,
            url,
            names: names.to_vec(),
            state,
        })
    }

    /// A challenge's key authorization with this account's key.
    pub fn key_authorization(&self, challenge: &Challenge) -> KeyAuthorization {
        KeyAuthorization(format!("{}.{}", challenge.token, self.key.thumbprint))
    }

    /// POST a JWS to `url`: `payload` JSON, or `None` for POST-as-GET.
    /// A `badNonce` refusal is retried with a fresh nonce.
    async fn post(
        &self,
        url: &str,
        payload: Option<&str>,
        signer: Signer,
    ) -> anyhow::Result<Reply> {
        let mut last = None;
        for _ in 0..NONCE_ATTEMPTS {
            let nonce = self.nonce().await?;
            let body = self.jws(url, payload, &nonce, signer)?;
            let reply = self
                .inner
                .send(Method::POST, url, Some(body), JOSE_JSON)
                .await?;
            if reply.status.is_success() {
                return Ok(reply);
            }
            let error = problem(&reply);
            if error.problem.short() == "badNonce" {
                last = Some(error);
                continue;
            }
            return Err(error.into());
        }
        Err(last.expect("an attempt was made").into())
    }

    fn jws(
        &self,
        url: &str,
        payload: Option<&str>,
        nonce: &str,
        signer: Signer,
    ) -> anyhow::Result<String> {
        let who = match signer {
            Signer::Jwk => format!(r#""jwk":{}"#, self.key.jwk),
            Signer::Kid => format!(r#""kid":{}"#, json_string(&self.id)?),
        };
        let protected = format!(
            r#"{{"alg":"ES256",{who},"nonce":{},"url":{}}}"#,
            json_string(nonce)?,
            json_string(url)?
        );
        let protected = base64::encode_url(protected);
        let payload = payload.map(base64::encode_url).unwrap_or_default();
        let signature = self.key.sign(format!("{protected}.{payload}").as_bytes())?;
        Ok(format!(
            r#"{{"protected":"{protected}","payload":"{payload}","signature":"{}"}}"#,
            base64::encode_url(signature)
        ))
    }

    async fn nonce(&self) -> anyhow::Result<String> {
        if let Some(nonce) = self.inner.nonces.lock().expect("nonces").pop() {
            return Ok(nonce);
        }
        let url = self.inner.directory.new_nonce.clone();
        self.inner.send(Method::HEAD, &url, None, "").await?;
        self.inner
            .nonces
            .lock()
            .expect("nonces")
            .pop()
            .context("the CA's newNonce gave no Replay-Nonce")
    }
}

#[derive(Clone, Copy)]
enum Signer {
    Jwk,
    Kid,
}

impl Inner {
    /// For requests that need no directory.
    fn plain(http: &wafi_http::client::Client) -> Self {
        Self {
            http: http.clone(),
            directory: Directory::default(),
            nonces: Mutex::new(Vec::new()),
        }
    }

    async fn send(
        &self,
        method: Method,
        url: &str,
        body: Option<String>,
        content_type: &str,
    ) -> anyhow::Result<Reply> {
        let mut request = self.http.request(method, url);
        if let Some(body) = body {
            request = request
                .header(header::CONTENT_TYPE, HeaderValue::from_str(content_type)?)
                .body(body);
        }
        let mut response = request
            .send()
            .await
            .with_context(|| format!("ACME request to {url}"))?;
        let headers = response.headers();
        if let Some(nonce) = headers.get("replay-nonce").and_then(|v| v.to_str().ok()) {
            let mut nonces = self.nonces.lock().expect("nonces");
            if nonces.len() < NONCES_KEPT {
                nonces.push(nonce.to_string());
            }
        }
        let location = headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let retry_after = headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(retry_after);
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.context("reading an ACME reply")? {
            anyhow::ensure!(
                body.len() + chunk.len() <= MAX_BODY,
                "ACME reply over {MAX_BODY} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            location,
            retry_after,
            body: body.into(),
        })
    }
}

/// The external account binding: the new account's key, signed with the
/// CA-issued MAC key (RFC 8555 §7.3.4).
fn bind(
    external: &ExternalAccount,
    jwk: &str,
    new_account: &str,
) -> anyhow::Result<wafi_common::json::Value> {
    let protected = base64::encode_url(format!(
        r#"{{"alg":"HS256","kid":{},"url":{}}}"#,
        json_string(&external.kid)?,
        json_string(new_account)?
    ));
    let payload = base64::encode_url(jwk);
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &external.hmac_key);
    let tag = aws_lc_rs::hmac::sign(&key, format!("{protected}.{payload}").as_bytes());
    let mut binding = wafi_common::json::Map::new();
    binding.insert("protected".into(), protected.into());
    binding.insert("payload".into(), payload.into());
    binding.insert("signature".into(), base64::encode_url(tag.as_ref()).into());
    Ok(wafi_common::json::Value::Object(binding))
}

/// The renewal information URL of a directory, if the CA has one.
pub async fn renewal_info_url(
    http: &wafi_http::client::Client,
    directory_url: &str,
) -> anyhow::Result<Option<String>> {
    Ok(fetch_directory(http, directory_url).await?.renewal_info)
}

/// The renewal window a CA suggests for a certificate (RFC 9773 §4.2), with
/// when it wants to be asked again; `None` when it does not know the
/// certificate (another CA issued it).
pub async fn renewal_info(
    http: &wafi_http::client::Client,
    url: &str,
    cert_id: &str,
) -> anyhow::Result<Option<(crate::acme_ari::Window, Option<Duration>)>> {
    let url = format!("{}/{cert_id}", url.trim_end_matches('/'));
    let reply = Inner::plain(http).send(Method::GET, &url, None, "").await?;
    if reply.status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !reply.status.is_success() {
        return Err(problem(&reply).into());
    }
    let window = crate::acme_ari::Window::parse(&reply.body)
        .with_context(|| format!("the renewal information at {url}"))?;
    Ok(Some((window, reply.retry_after)))
}

async fn fetch_directory(http: &wafi_http::client::Client, url: &str) -> anyhow::Result<Directory> {
    let reply = Inner::plain(http).send(Method::GET, url, None, "").await?;
    if !reply.status.is_success() {
        return Err(problem(&reply).into());
    }
    wafi_common::json::from_slice(&reply.body)
        .with_context(|| format!("the ACME directory at {url}"))
}

/// The problem document of a refusal (or a stand-in naming the status).
fn problem(reply: &Reply) -> ProblemError {
    let problem =
        wafi_common::json::from_slice::<Problem>(&reply.body).unwrap_or_else(|_| Problem {
            kind: None,
            detail: Some(
                String::from_utf8_lossy(&reply.body[..reply.body.len().min(200)]).into_owned(),
            ),
            status: Some(reply.status.as_u16()),
            subproblems: Vec::new(),
        });
    ProblemError {
        status: reply.status,
        problem,
        retry_after: reply.retry_after,
    }
}

/// `Retry-After`: delay-seconds or an HTTP-date (RFC 9110 §10.2.3).
fn retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let at = wafi_common::http_date::parse(value)?;
    let now = std::time::SystemTime::now();
    Some(at.duration_since(now).unwrap_or_default())
}

fn json_string(s: &str) -> anyhow::Result<String> {
    Ok(wafi_common::json::to_string(s)?)
}

/// An order being worked on.
pub struct Order<'a> {
    account: &'a Account,
    url: String,
    names: Vec<String>,
    state: OrderState,
}

impl Order<'_> {
    pub fn status(&self) -> OrderStatus {
        self.state.status
    }

    /// The order's authorizations, as the CA has them now.
    pub async fn authorizations(&self) -> anyhow::Result<Vec<Authorization>> {
        let mut out = Vec::with_capacity(self.state.authorizations.len());
        for url in &self.state.authorizations {
            let reply = self.account.post(url, None, Signer::Kid).await?;
            out.push(
                wafi_common::json::from_slice(&reply.body)
                    .with_context(|| format!("the authorization at {url}"))?,
            );
        }
        Ok(out)
    }

    /// Tell the CA a challenge is ready to be validated.
    pub async fn set_ready(&self, challenge: &Challenge) -> anyhow::Result<()> {
        self.account
            .post(&challenge.url, Some("{}"), Signer::Kid)
            .await?;
        Ok(())
    }

    async fn refresh(&mut self) -> anyhow::Result<Option<Duration>> {
        let reply = self.account.post(&self.url, None, Signer::Kid).await?;
        self.state = wafi_common::json::from_slice(&reply.body).context("the CA's order")?;
        Ok(reply.retry_after)
    }

    /// Poll until the order leaves `pending` (or `processing`), within
    /// `timeout`: its status then.
    async fn poll(
        &mut self,
        timeout: Duration,
        until: &[OrderStatus],
    ) -> anyhow::Result<OrderStatus> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut delay = Duration::from_millis(250);
        loop {
            let hint = self.refresh().await?;
            if until.contains(&self.state.status) || self.state.status == OrderStatus::Invalid {
                return Ok(self.state.status);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                bail!(
                    "ACME order still {:?} after {}s",
                    self.state.status,
                    timeout.as_secs()
                );
            }
            let wait = hint
                .unwrap_or(delay)
                .min(Duration::from_secs(10))
                .min(deadline - now);
            tokio::time::sleep(wait).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }
    }

    /// Wait for `ready` (every authorization valid) or a final state.
    pub async fn poll_ready(&mut self, timeout: Duration) -> anyhow::Result<OrderStatus> {
        self.poll(timeout, &[OrderStatus::Ready, OrderStatus::Valid])
            .await
    }

    /// Finalize with a fresh P-384 key and a CSR for the order's names;
    /// the key, PEM.
    pub async fn finalize(&mut self) -> anyhow::Result<String> {
        let mut params = rcgen::CertificateParams::new(self.names.clone())?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let csr = params.serialize_request(&key)?;
        let payload = format!(r#"{{"csr":"{}"}}"#, base64::encode_url(csr.der()));
        let finalize = self.state.finalize.clone();
        let reply = self
            .account
            .post(&finalize, Some(&payload), Signer::Kid)
            .await?;
        self.state = wafi_common::json::from_slice(&reply.body).context("the CA's order")?;
        Ok(key.serialize_pem())
    }

    /// Wait for the certificate and fetch its chain (PEM).
    pub async fn poll_certificate(&mut self, timeout: Duration) -> anyhow::Result<String> {
        if self.state.status != OrderStatus::Valid {
            let status = self.poll(timeout, &[OrderStatus::Valid]).await?;
            if status != OrderStatus::Valid {
                let reason = self
                    .state
                    .error
                    .as_ref()
                    .map(|p| p.to_string())
                    .unwrap_or_default();
                bail!("ACME order {status:?} {reason}");
            }
        }
        let url = self
            .state
            .certificate
            .clone()
            .context("the valid order names no certificate")?;
        let reply = self.account.post(&url, None, Signer::Kid).await?;
        String::from_utf8(reply.body.to_vec()).context("the certificate chain is not text")
    }

    /// The order's error, if the CA gave one.
    pub fn error(&self) -> Option<&Problem> {
        self.state.error.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// instant-acme's own test credentials (both forms it reads).
    const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH";

    #[test]
    fn stored_accounts_of_instant_acme_load() {
        let new_form = format!(
            r#"{{"id":"id","key_pkcs8":"{KEY}","directory":"https://acme-staging-v02.api.letsencrypt.org/directory"}}"#
        );
        let old_form = format!(
            r#"{{"id":"id","key_pkcs8":"{KEY}","urls":{{"newNonce":"new-nonce","newAccount":"new-acct","newOrder":"new-order", "revokeCert": "revoke-cert"}}}}"#
        );
        for text in [new_form, old_form] {
            let c: Credentials = wafi_common::json::from_str(&text).unwrap();
            assert_eq!(c.id, "id");
            let der = base64::decode_url(&c.key_pkcs8).unwrap();
            Key::from_pkcs8(&der).unwrap();
        }
        // What is written back reads as instant-acme wrote it.
        let c = Credentials {
            id: "id".into(),
            key_pkcs8: KEY.into(),
            directory: Some("https://example.test/dir".into()),
            urls: None,
        };
        assert_eq!(
            wafi_common::json::to_string(&c).unwrap(),
            format!(r#"{{"id":"id","key_pkcs8":"{KEY}","directory":"https://example.test/dir"}}"#)
        );
    }

    #[test]
    fn signatures_verify_and_thumbprints_follow_rfc_7638() {
        let der = base64::decode_url(KEY).unwrap();
        let key = Key::from_pkcs8(&der).unwrap();
        let signature = key.sign(b"header.payload").unwrap();
        let public = aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
            key.pair.public_key().as_ref(),
        );
        public.verify(b"header.payload", &signature).unwrap();
        assert!(public.verify(b"header.payloaX", &signature).is_err());
        assert!(key.jwk.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#));
        assert_eq!(
            key.thumbprint,
            base64::encode_url(wafi_common::sha256::Sha256::digest(key.jwk.as_bytes()))
        );
        assert_eq!(key.thumbprint.len(), 43);
        let (generated, der) = Key::generate().unwrap();
        assert_eq!(Key::from_pkcs8(&der).unwrap().jwk, generated.jwk);
    }

    #[test]
    fn key_authorizations() {
        let ka = KeyAuthorization("token.thumb".into());
        assert_eq!(ka.as_str(), "token.thumb");
        assert_eq!(
            ka.digest(),
            wafi_common::sha256::Sha256::digest(b"token.thumb")
        );
        assert_eq!(ka.dns_value(), base64::encode_url(ka.digest()));
    }

    #[test]
    fn problems_and_retry_after() {
        let p: Problem = wafi_common::json::from_str(
            r#"{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"no","status":400,
                "subproblems":[{"type":"urn:ietf:params:acme:error:caa","detail":"CAA forbids"}]}"#,
        )
        .unwrap();
        assert_eq!(p.short(), "rejectedIdentifier");
        assert_eq!(p.to_string(), "rejectedIdentifier: no; caa: CAA forbids");
        assert_eq!(retry_after("120"), Some(Duration::from_secs(120)));
        assert_eq!(
            retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after("soon"), None);
    }
}
