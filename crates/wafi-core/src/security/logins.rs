//! Login endpoints (`[[sites.<name>.logins]]`, issue #65): which requests are
//! logins, signups or password changes, the credentials in their bodies, and
//! how the application answered them. The account checks build on it (leaked
//! passwords, per-username stuffing, login risk).
//!
//! A username leaves this module as an HMAC-SHA256 of its normalised form
//! (trimmed, NFKC, lower case) under the deployment's key (`[account]
//! key_file`, or `<state_dir>/account.key`); only `[account] log_usernames`
//! puts it in the audit log as sent. A password stays in memory: it is looked
//! up in the leaked lists ([`super::leaked`]) and forwarded, never written.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, ensure};
use aws_lc_rs::hmac;
use bytes::Bytes;
use serde::Deserialize;
use wafi_common::codec::percent::decode_form_part;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_http::body::{Body, Error as BodyError};
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::body::util::BodyExt;
use wafi_http_types::body::{Body as HttpBody, Frame, SizeHint};
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};

use super::RequestContext;
use super::audit::SecurityEvent;
use super::leaked::{Action, LeakCheck, LeakedConfig, NewPassword};
use super::stuffing::DetectionConfig;
use crate::App;
use crate::api::selector::{is_json, media, multipart_ambiguous, strip_bom};
use crate::mode::Mode;
use crate::paths::PathCase;

/// The most of a request body read for credentials; a longer one is not
/// read, and the attempt's outcome is `unknown`.
pub const MAX_BODY: usize = 256 * 1024;
/// The longest username judged.
const MAX_USERNAME: usize = 1024;
const MAX_ENDPOINTS: usize = 32;

/// The reputation signal of a leaked password the application refused.
pub const LEAKED_SIGNAL: &str = "account:leaked_attempt";

/// `[account]` of the policy.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    /// Write usernames as sent in the audit log, beside their HMAC.
    #[serde(default)]
    pub log_usernames: bool,
    /// A key shared by the gateways (32 bytes in hex), in place of
    /// `<state_dir>/account.key`.
    pub key_file: Option<PathBuf>,
    /// Passwords checked against breaches.
    pub leaked_passwords: Option<LeakedConfig>,
    /// Credential stuffing and brute force ([`super::stuffing`]).
    pub detection: Option<DetectionConfig>,
}

impl AccountConfig {
    /// The files read, which a change reloads.
    pub(crate) fn files(&self) -> impl Iterator<Item = &PathBuf> {
        self.key_file
            .iter()
            .chain(self.leaked_passwords.iter().flat_map(LeakedConfig::files))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Login,
    Signup,
    ChangePassword,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Signup => "signup",
            Self::ChangePassword => "change_password",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    /// Neither rule matched, or the body could not be read and the answer is
    /// no failure.
    Unknown,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Unknown => "unknown",
        }
    }
}

fn post() -> String {
    "POST".into()
}

fn off() -> Mode {
    Mode::Off
}

/// One `[[sites.<name>.logins]]` entry as written.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    /// The path clients request, compared normalised, as the site's
    /// `path_case` does, with or without a trailing `/`.
    pub path: String,
    #[serde(default = "post")]
    pub method: String,
    #[serde(default)]
    pub kind: Kind,
    /// `$.a.b`: a JSON member; `name`: a form or multipart field, or a JSON
    /// member. Default `username`.
    pub username: Option<String>,
    /// As `username`. Default `password` (`change_password`: name the new
    /// password's field).
    pub password: Option<String>,
    /// An OAuth token endpoint: only requests with `grant_type=password`
    /// are logins.
    #[serde(default)]
    pub oauth_password_grant: bool,
    /// A rule, or a list of rules of which one is enough. A rule's
    /// conditions all hold. Failure is judged first.
    pub success: Option<toml::Value>,
    pub failure: Option<toml::Value>,
    /// A request whose credentials cannot be read: `detect` records it,
    /// `block` refuses it (400). Off by default: it is forwarded, and only
    /// its outcome is counted.
    #[serde(default = "off")]
    pub unreadable: Mode,
}

/// One success or failure rule.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct RuleConfig {
    #[serde(default)]
    status: Vec<u16>,
    /// The `Location` header, `*` for any run; one starting with `/` is
    /// compared with the path and query of an absolute `Location`.
    location: Option<String>,
    /// A cookie the response sets (not one it removes).
    set_cookie: Option<String>,
    /// Response headers: name to value pattern (`*`: any value).
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

struct Rule {
    status: Vec<u16>,
    location: Option<String>,
    set_cookie: Option<String>,
    headers: Vec<(HeaderName, String)>,
}

/// A login endpoint, compiled.
pub struct Endpoint {
    method: Method,
    /// Normalised, without a trailing `/` (but `/` itself).
    path: String,
    kind: Kind,
    username: Vec<String>,
    password: Vec<String>,
    oauth: bool,
    success: Vec<Rule>,
    failure: Vec<Rule>,
    pub(crate) unreadable: Mode,
}

/// The policy's login endpoints by site, with the key usernames are hashed
/// with.
#[derive(Clone, Default)]
pub struct Logins {
    sites: HashMap<String, (PathCase, Vec<Arc<Endpoint>>)>,
    key: Option<Arc<hmac::Key>>,
    /// `[account] key_file`, when `key` came from it.
    key_file: Option<PathBuf>,
    log_usernames: bool,
    leaks: Option<Arc<LeakCheck>>,
    detection: Option<Arc<DetectionConfig>>,
    /// Some endpoint acts on unreadable credentials.
    judges_unreadable: bool,
}

/// A password, held for the account checks; its `Debug` shows nothing.
pub struct Password(String);

impl Password {
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[password]")
    }
}

/// One request to a login endpoint, held from before it is forwarded (the
/// place for checks of its credentials) until the application answers.
pub struct LoginRequest {
    endpoint: Arc<Endpoint>,
    /// The user name; `None`: the body named no user that could be read.
    username: Option<String>,
    /// Kept whether or not the body names a user (a password change often
    /// does not).
    password: Option<Password>,
    user_hmac: Option<String>,
    log_username: bool,
    leaked: bool,
    /// Why the credentials could not be read, if they could not.
    unread: Option<&'static str>,
}

/// A login as the application answered it: what the account checks consume.
#[derive(Clone, Debug)]
pub struct LoginAttempt<'a> {
    pub site: &'a str,
    pub kind: Kind,
    /// HMAC-SHA256 of the normalised username; `None`: not read.
    pub user_hmac: Option<&'a str>,
    pub ip: IpAddr,
    pub ja4: Option<&'a str>,
    pub outcome: Outcome,
    /// The password was found leaked or banned.
    pub leaked: bool,
}

impl Logins {
    /// The endpoints of the policy's `sites`, checked against gateway.toml;
    /// the key of `previous` is kept across reloads.
    pub(crate) fn compile<'a>(
        sites: impl Iterator<Item = (&'a str, &'a [LoginConfig])>,
        account: &AccountConfig,
        config: &crate::config::Config,
        previous: Option<&Logins>,
    ) -> anyhow::Result<Logins> {
        let scopes = super::profiles::scopes(config);
        let mut compiled = HashMap::new();
        for (name, list) in sites {
            if list.is_empty() {
                continue;
            }
            ensure!(
                list.len() <= MAX_ENDPOINTS,
                "sites.{name}: at most {MAX_ENDPOINTS} logins"
            );
            ensure!(
                scopes.iter().any(|(s, kind, ..)| s.site.as_ref() == name
                    && kind == crate::config::SiteKind::PROXY),
                "sites.{name}.logins: the site proxies no requests"
            );
            let case = config
                .sites
                .iter()
                .find(|s| s.name == name)
                .map_or_else(PathCase::default, |s| s.path_case);
            let mut endpoints: Vec<Arc<Endpoint>> = Vec::new();
            for (i, entry) in list.iter().enumerate() {
                let endpoint = Endpoint::compile(entry)
                    .with_context(|| format!("sites.{name}.logins[{i}]"))?;
                ensure!(
                    !endpoints
                        .iter()
                        .any(|e| e.method == endpoint.method && case.same(&e.path, &endpoint.path)),
                    "sites.{name}.logins[{i}]: {} {} is declared twice",
                    endpoint.method,
                    endpoint.path
                );
                endpoints.push(Arc::new(endpoint));
            }
            compiled.insert(name.to_string(), (case, endpoints));
        }
        let key_file = account.key_file.clone();
        let previous_key = previous
            .filter(|p| p.key_file == key_file)
            .and_then(|p| p.key.clone());
        let key = match &key_file {
            // Read at each load: a key rotated in the file applies.
            Some(path) => Some(Arc::new(shared_key(path)?)),
            None => match previous_key {
                _ if compiled.is_empty() => previous_key,
                Some(key) => Some(key),
                None => Some(Arc::new(open_key(config.security.state_dir.as_deref())?)),
            },
        };
        let leaks = account
            .leaked_passwords
            .as_ref()
            .map(|c| {
                LeakCheck::compile(c, previous.and_then(|p| p.leaks.as_deref()))
                    .context("account.leaked_passwords")
                    .map(Arc::new)
            })
            .transpose()?;
        if leaks.is_some() && compiled.is_empty() {
            tracing::warn!("account.leaked_passwords checks nothing: no site declares logins");
        }
        let detection = account
            .detection
            .as_ref()
            .map(|c| c.validate().map(|()| c).context("account.detection"))
            .transpose()?
            .filter(|c| c.mode != crate::mode::Mode::Off)
            .map(|c| Arc::new(c.clone()));
        if detection.is_some() && compiled.is_empty() {
            tracing::warn!("account.detection watches nothing: no site declares logins");
        }
        if detection.is_some() && config.security.redis.is_some() && key_file.is_none() {
            tracing::warn!(
                "account.detection shares Redis without account.key_file: gateways whose state_dir differs count accounts apart"
            );
        }
        if detection.is_some() && config.security.redis.is_some() && key_file.is_none() {
            tracing::warn!(
                "account.detection shares Redis without account.key_file: gateways whose state_dir differs count accounts apart"
            );
        }
        let judges_unreadable = compiled
            .values()
            .any(|(_, list)| list.iter().any(|e| e.unreadable.is_on()));
        Ok(Logins {
            judges_unreadable,
            sites: compiled,
            key,
            key_file,
            log_usernames: account.log_usernames,
            leaks,
            detection,
        })
    }

    /// The leaked-password check, when `[account.leaked_passwords]` is set.
    pub(crate) fn leaks(&self) -> Option<&Arc<LeakCheck>> {
        self.leaks.as_ref()
    }

    /// `[account.detection]`, unless off.
    pub(crate) fn detection(&self) -> Option<&Arc<DetectionConfig>> {
        self.detection.as_ref()
    }

    /// The sites with logins declared.
    pub(crate) fn sites(&self) -> Vec<&str> {
        let mut sites: Vec<&str> = self.sites.keys().map(String::as_str).collect();
        sites.sort_unstable();
        sites
    }

    /// The endpoint a request is for. `path`: after the site's rewrites.
    pub fn find(&self, site: &str, method: &Method, path: &str) -> Option<&Arc<Endpoint>> {
        let (case, endpoints) = self.sites.get(site)?;
        if !endpoints.iter().any(|e| e.method == *method) {
            return None;
        }
        let path = super::policy::normalize_path(path);
        let path = trim_slash(&path);
        endpoints
            .iter()
            .find(|e| e.method == *method && case.same(path, &e.path))
    }

    /// Whether any endpoint has `unreadable` on: a request without a body
    /// then needs looking at too.
    pub(crate) fn judges_unreadable(&self) -> bool {
        self.judges_unreadable
    }

    /// Whether the endpoint `(method, path)` of `site` has `unreadable` on.
    pub(crate) fn judges_request(&self, site: &str, method: &Method, path: &str) -> bool {
        self.judges_unreadable
            && self
                .find(site, method, path)
                .is_some_and(|e| e.unreadable.is_on())
    }

    /// Whether `path` of `site` is declared, for any method.
    fn declares(&self, site: &str, method: &str, path: &str) -> bool {
        self.sites.get(site).is_some_and(|(case, endpoints)| {
            endpoints
                .iter()
                .any(|e| e.method.as_str() == method && case.same(trim_slash(path), &e.path))
        })
    }

    /// Read a login request's credentials from `body` (decoded; `None`: not
    /// read). `None`: not a login (another OAuth grant).
    pub fn read(
        &self,
        endpoint: &Arc<Endpoint>,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> Option<LoginRequest> {
        let grant = [String::from("grant_type")];
        let mut wanted: Vec<&[String]> = vec![&endpoint.username, &endpoint.password];
        if endpoint.oauth {
            wanted.push(&grant);
        }
        let found = body.and_then(|body| fields(headers, body, &wanted));
        let mut request = LoginRequest {
            endpoint: endpoint.clone(),
            username: None,
            password: None,
            user_hmac: None,
            log_username: self.log_usernames,
            leaked: false,
            unread: None,
        };
        let Some(mut found) = found else {
            request.unread = Some(match body {
                None => "the body was not read",
                Some(_) => "the body cannot be read one way",
            });
            return Some(request);
        };
        if endpoint.oauth && found.pop().flatten().as_deref() != Some("password") {
            return None;
        }
        let password = found.pop().flatten().map(Password);
        let username = found.pop().flatten();
        // A password change names its user by the session.
        let named = endpoint.kind == Kind::ChangePassword
            || username.as_deref().and_then(normalise).is_some();
        if password.is_none() || !named {
            request.unread = Some("no readable username and password");
        }
        if let (Some(username), Some(key)) = (username, &self.key)
            && let Some(normalised) = normalise(&username)
        {
            let tag = hmac::sign(key, normalised.as_bytes());
            request.user_hmac = Some(wafi_common::hex::encode(tag.as_ref()));
            request.username = Some(username);
        }
        request.password = password;
        Some(request)
    }

    /// For a login request no other check buffers: the body read ahead, up
    /// to [`MAX_BODY`] and within `wait`, and its credentials. The body comes
    /// back whole (with its budget) or as a stream to be forwarded unchanged.
    #[cold]
    pub(crate) async fn read_unchecked(
        &self,
        app: &App,
        endpoint: &Arc<Endpoint>,
        headers: &HeaderMap,
        body: Body,
        max_body_bytes: usize,
        wait: Duration,
    ) -> (
        Option<LoginRequest>,
        Result<(Bytes, crate::bulkhead::MemoryPermit), Body>,
    ) {
        let cap = MAX_BODY.min(max_body_bytes);
        let declared = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        let permit = if declared.is_some_and(|n| n > cap) {
            None
        } else {
            app.body_budget.try_reserve(declared.unwrap_or(cap))
        };
        let Some(mut permit) = permit else {
            return (self.read(endpoint, headers, None), Err(body));
        };
        let bytes = match read_ahead(body, cap, wait).await {
            Ok(bytes) => bytes,
            Err(body) => return (self.read(endpoint, headers, None), Err(body)),
        };
        permit.shrink_to(bytes.len());
        let request = {
            let decoded = crate::coding::decoded_with_budget(
                headers,
                &bytes,
                cap,
                app.config.edge.max_decompression_ratio,
                Some(&app.body_budget),
            );
            let decoded = decoded.as_ref().ok().map(|(body, _)| &body[..]);
            self.read(endpoint, headers, decoded)
        };
        (request, Ok((bytes, permit)))
    }

    /// Where API discovery saw a password field on an endpoint of `site` not
    /// declared as a login, add the declaration that would make it one to the
    /// inventory `report`. Nothing is applied.
    pub fn suggest(&self, site: &str, report: &mut Value) {
        let Some(endpoints) = report["endpoints"].as_array_mut() else {
            return;
        };
        for endpoint in endpoints {
            let text = |v: &Value| v.as_str().map(str::to_string);
            let (Some(method), Some(path), Some(password)) = (
                text(&endpoint["method"]),
                text(&endpoint["path"]),
                text(&endpoint["login_fields"]["password"]),
            ) else {
                continue;
            };
            // A templated path cannot be declared as written.
            if !matches!(method.as_str(), "POST" | "PUT" | "PATCH")
                || path.contains('{')
                || self.declares(site, &method, &path)
            {
                continue;
            }
            let quote = |s: &str| json::to_string(&Value::from(s)).unwrap_or_default();
            let bare = !site.is_empty()
                && site
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            let table = if bare { site.to_string() } else { quote(site) };
            let mut toml = format!(
                "[[sites.{table}.logins]]\npath = {}\nmethod = {}\n",
                quote(&path),
                quote(&method)
            );
            if let Some(username) = text(&endpoint["login_fields"]["username"]) {
                toml.push_str(&format!("username = {}\n", quote(&username)));
            }
            toml.push_str(&format!(
                "password = {}\nfailure = {{ status = [401, 403] }}\n",
                quote(&password)
            ));
            endpoint["login_suggestion"] = Value::from(toml);
        }
    }
}

impl LoginRequest {
    pub fn kind(&self) -> Kind {
        self.endpoint.kind
    }

    pub fn user_hmac(&self) -> Option<&str> {
        self.user_hmac.as_deref()
    }

    /// The endpoint's `unreadable` action on a request whose credentials
    /// could not be read: recorded, and in `block` mode refused (`Some`).
    /// A credential field in the query counts: applications may take it for
    /// the body's.
    pub(crate) fn judge_unreadable(
        &mut self,
        app: &App,
        ctx: &mut RequestContext,
        (method, uri, request_headers): (&Method, &Uri, &HeaderMap),
    ) -> Option<Response> {
        let mode = self.endpoint.unreadable;
        if !mode.is_on() {
            return None;
        }
        if self.unread.is_none() && self.endpoint.in_query(uri.query()) {
            self.unread = Some("a credential field is also in the query");
        }
        let why = self.unread?;
        crate::edge_guard::ensure_request_id(ctx);
        let (action, status) = if mode.blocks() {
            ("block", 400)
        } else {
            ("detect", 0)
        };
        let event = SecurityEvent::new(
            ctx,
            method.as_str(),
            uri,
            request_headers,
            action,
            "login",
            status,
        )
        .rule("login.unreadable")
        .detail(why);
        app.security.audit.record(event);
        mode.blocks().then(|| {
            refusal(
                StatusCode::BAD_REQUEST,
                "This sign-in request could not be read.\n",
            )
        })
    }

    /// Look the password up before the request is forwarded. A leaked one is
    /// counted and audited, and either marked for the upstream or refused
    /// (`Some`), as the settings say for this kind. A lookup that fails lets
    /// the request through, unmarked.
    #[cold]
    #[inline(never)]
    pub(crate) async fn check_leaked(
        &mut self,
        app: &App,
        check: &LeakCheck,
        site: &str,
        ctx: &RequestContext,
        (method, uri, request_headers): (&Method, &Uri, &HeaderMap),
        upstream_headers: &mut HeaderMap,
    ) -> Option<Response> {
        let password = self.password.as_ref().filter(|p| !p.reveal().is_empty())?;
        match check.leaked(password.reveal()).await {
            Ok(false) => return None,
            Ok(true) => self.leaked = true,
            Err(e) => {
                app.metrics
                    .leaked_check_errors
                    .with_label_values(&[e.as_str()])
                    .inc();
                tracing::debug!(site, error = e.as_str(), "leaked password lookup failed");
                return None;
            }
        }
        let kind = self.endpoint.kind;
        let step = match kind {
            Kind::Login => match check.action {
                Action::Header => Step::Mark,
                Action::Challenge if cleared(app, ctx, request_headers) => Step::Mark,
                Action::Challenge => Step::Challenge,
                Action::Block => Step::Block,
                Action::Log => Step::Log,
            },
            Kind::Signup | Kind::ChangePassword => match check.new_password {
                NewPassword::Header => Step::Mark,
                NewPassword::Reject => Step::Reject,
                NewPassword::Log => Step::Log,
            },
        };
        app.metrics
            .leaked_passwords
            .with_label_values(&[site, kind.as_str(), step.as_str()])
            .inc();
        // A challenge audits itself.
        if step != Step::Challenge {
            let (action, status) = match step {
                Step::Block => ("block", 403),
                Step::Reject => ("block", 422),
                _ => ("log", 0),
            };
            let detail = format!("user={}", self.user_hmac.as_deref().unwrap_or("-"));
            let event = SecurityEvent::new(
                ctx,
                method.as_str(),
                uri,
                request_headers,
                action,
                "leaked_password",
                status,
            )
            .rule(format!("login.{}", kind.as_str()))
            .detail(detail);
            app.security.audit.record(event);
        }
        match step {
            Step::Mark => {
                upstream_headers.insert(check.header.clone(), HeaderValue::from_static("1"));
                None
            }
            Step::Log => None,
            Step::Block => Some(refusal(
                StatusCode::FORBIDDEN,
                "This password has appeared in a data breach. Reset your password to sign in.\n",
            )),
            Step::Reject => Some(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "This password has appeared in a data breach. Choose a different one.\n",
            )),
            Step::Challenge => Some(crate::edge_guard::challenge_response(
                app,
                ctx,
                (method, uri, request_headers),
                "leaked_password",
                None,
            )),
        }
    }

    /// How the application's answer ends this request. A failure is judged
    /// whether or not the credentials could be read: applications accept
    /// bodies the gateway refuses to read, and such a guess still counts.
    pub fn outcome(&self, status: u16, headers: &HeaderMap) -> Outcome {
        let matches = |rules: &[Rule]| rules.iter().any(|r| r.matches(status, headers));
        if matches(&self.endpoint.failure) {
            Outcome::Failure
        } else if self.username.is_some() && matches(&self.endpoint.success) {
            Outcome::Success
        } else {
            Outcome::Unknown
        }
    }

    /// The application answered: count the attempt and audit it. Returns the
    /// reputation signal it gives.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn answered(
        &self,
        app: &App,
        site: &str,
        ctx: &RequestContext,
        (method, uri, request_headers): (&str, &Uri, &HeaderMap),
        status: u16,
        response_headers: &HeaderMap,
    ) -> Option<&'static str> {
        let attempt = LoginAttempt {
            site,
            kind: self.endpoint.kind,
            user_hmac: self.user_hmac.as_deref(),
            ip: ctx.ip,
            ja4: ctx.ja4.as_deref(),
            outcome: self.outcome(status, response_headers),
            leaked: self.leaked,
        };
        app.metrics
            .logins
            .with_label_values(&[
                attempt.site,
                attempt.kind.as_str(),
                attempt.outcome.as_str(),
            ])
            .inc();
        let mut detail = format!(
            "outcome={} user={}",
            attempt.outcome.as_str(),
            attempt.user_hmac.unwrap_or("-")
        );
        if attempt.leaked {
            detail.push_str(" leaked");
        }
        if let (true, Some(username)) = (self.log_username, &self.username) {
            detail.push_str(" username=");
            detail.push_str(&crate::edge_guard::truncate(username, 256));
        }
        let event = SecurityEvent::new(ctx, method, uri, request_headers, "log", "login", status)
            .rule(format!("login.{}", attempt.kind.as_str()))
            .detail(detail);
        app.security.audit.record(event);
        (attempt.leaked && attempt.outcome == Outcome::Failure).then_some(LEAKED_SIGNAL)
    }
}

/// What a leaked password asks of its request.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Mark,
    Log,
    Block,
    Reject,
    Challenge,
}

impl Step {
    fn as_str(self) -> &'static str {
        match self {
            Self::Mark => "header",
            Self::Log => "log",
            Self::Block => "block",
            Self::Reject => "reject",
            Self::Challenge => "challenge",
        }
    }
}

/// Whether the client holds a challenge clearance.
pub(super) fn cleared(app: &App, ctx: &RequestContext, headers: &HeaderMap) -> bool {
    super::challenge::cookie_value(headers).is_some_and(|cookie| {
        let user_agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        app.security.challenger.cleared(
            cookie,
            ctx.site.as_deref().unwrap_or_default(),
            ctx.ip,
            user_agent,
            super::state::now(),
        )
    })
}

fn refusal(status: StatusCode, text: &'static str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        text,
    )
        .into_response()
}

impl Endpoint {
    fn compile(config: &LoginConfig) -> anyhow::Result<Self> {
        ensure!(
            config.path.starts_with('/') && !config.path.contains(['?', '#']),
            "path must start with / and hold no query"
        );
        let method = match config.method.to_ascii_uppercase().as_str() {
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "PATCH" => Method::PATCH,
            other => anyhow::bail!("method {other:?}: POST, PUT or PATCH"),
        };
        let path = super::policy::normalize_path(&config.path);
        let rules = |value: &Option<toml::Value>, what: &str| -> anyhow::Result<Vec<Rule>> {
            let list = match value {
                None => return Ok(Vec::new()),
                Some(toml::Value::Array(list)) => list.clone(),
                Some(one) => vec![one.clone()],
            };
            ensure!(!list.is_empty(), "{what}: no rules");
            list.into_iter()
                .map(|v| {
                    let rule: RuleConfig = v.try_into().with_context(|| what.to_string())?;
                    Rule::compile(rule).with_context(|| what.to_string())
                })
                .collect()
        };
        let success = rules(&config.success, "success")?;
        let failure = rules(&config.failure, "failure")?;
        ensure!(
            !success.is_empty() || !failure.is_empty(),
            "needs a success or a failure rule"
        );
        Ok(Self {
            method,
            path: trim_slash(&path).to_string(),
            kind: config.kind,
            username: selector(config.username.as_deref().unwrap_or("username"))
                .context("username")?,
            password: selector(config.password.as_deref().unwrap_or("password"))
                .context("password")?,
            oauth: config.oauth_password_grant,
            success,
            failure,
            unreadable: config.unreadable,
        })
    }
}

impl Endpoint {
    /// Whether the query has a parameter named as the username or password
    /// field (a top-level name).
    fn in_query(&self, query: Option<&str>) -> bool {
        query.is_some_and(|query| {
            query.split(['&', ';']).any(|pair| {
                let name = decode_form_part(pair.split('=').next().unwrap_or_default().as_bytes());
                [&self.username, &self.password].into_iter().any(|selector| {
                    matches!(&selector[..], [field] if name.eq_ignore_ascii_case(field.as_bytes()))
                })
            })
        })
    }
}

impl Rule {
    fn compile(config: RuleConfig) -> anyhow::Result<Self> {
        ensure!(
            !config.status.is_empty()
                || config.location.is_some()
                || config.set_cookie.is_some()
                || !config.headers.is_empty(),
            "a rule needs a condition"
        );
        ensure!(
            config.status.iter().all(|s| (100..600).contains(s)),
            "status {:?}: 100 to 599",
            config.status
        );
        if let Some(cookie) = &config.set_cookie {
            ensure!(
                !cookie.is_empty() && !cookie.contains(['=', ';', ' ']),
                "set_cookie {cookie:?} is not a cookie name"
            );
        }
        let headers = config
            .headers
            .into_iter()
            .map(|(name, pattern)| {
                let name: HeaderName = name
                    .parse()
                    .map_err(|_| anyhow::anyhow!("header name {name:?}"))?;
                Ok((name, pattern))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        for pattern in config.location.iter().chain(headers.iter().map(|(_, p)| p)) {
            ensure!(pattern.len() <= 512, "a pattern over 512 bytes");
        }
        Ok(Self {
            status: config.status,
            location: config.location,
            set_cookie: config.set_cookie,
            headers,
        })
    }

    fn matches(&self, status: u16, headers: &HeaderMap) -> bool {
        let text =
            |v: &wafi_http_types::HeaderValue| String::from_utf8_lossy(v.as_bytes()).into_owned();
        (self.status.is_empty() || self.status.contains(&status))
            && self.location.as_ref().is_none_or(|pattern| {
                headers
                    .get(header::LOCATION)
                    .is_some_and(|v| location_matches(pattern, &text(v)))
            })
            && self.set_cookie.as_ref().is_none_or(|name| {
                headers
                    .get_all(header::SET_COOKIE)
                    .iter()
                    .any(|v| sets_cookie(&text(v), name))
            })
            && self.headers.iter().all(|(name, pattern)| {
                headers
                    .get_all(name)
                    .iter()
                    .any(|v| glob(pattern, &text(v)))
            })
    }
}

/// `$.a.b` as `["a", "b"]`; a plain name as itself.
fn selector(text: &str) -> anyhow::Result<Vec<String>> {
    let Some(path) = text.strip_prefix("$.") else {
        ensure!(
            !text.is_empty() && !text.starts_with('$'),
            "{text:?} is neither a field name nor $.a.b"
        );
        return Ok(vec![text.to_string()]);
    };
    let parts: Vec<String> = path.split('.').map(str::to_string).collect();
    ensure!(
        parts.len() <= 8
            && parts
                .iter()
                .all(|p| !p.is_empty() && !p.contains(['[', ']', '*'])),
        "{text:?} is not $.a.b"
    );
    Ok(parts)
}

fn trim_slash(path: &str) -> &str {
    match path.trim_end_matches('/') {
        "" => "/",
        trimmed => trimmed,
    }
}

/// The values of the `wanted` fields of a body (`None`: absent). `None`: the
/// body cannot be read one way (type, syntax, a field given twice).
fn fields(headers: &HeaderMap, body: &[u8], wanted: &[&[String]]) -> Option<Vec<Option<String>>> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let content_type = types.next()?.to_str().ok()?;
    if types.next().is_some() || body.len() > MAX_BODY {
        return None;
    }
    let (essence, charset_ok) = media(content_type);
    if !charset_ok {
        return None;
    }
    let mut found: Vec<Option<String>> = vec![None; wanted.len()];
    // A field a backend may read from either of two places is unreadable.
    fn put(slot: &mut Option<String>, value: &[u8]) -> Option<()> {
        match slot.replace(std::str::from_utf8(value).ok()?.to_string()) {
            Some(_) => None,
            None => Some(()),
        }
    }
    let named = |name: &[u8], selector: &[String]| matches!(selector, [field] if name.eq_ignore_ascii_case(field.as_bytes()));
    match essence.as_str() {
        "application/x-www-form-urlencoded" => {
            for pair in body.split(|&b| b == b'&') {
                let eq = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
                let name = decode_form_part(&pair[..eq]);
                for (slot, selector) in found.iter_mut().zip(wanted) {
                    if named(&name, selector) {
                        put(
                            slot,
                            &decode_form_part(pair.get(eq + 1..).unwrap_or_default()),
                        )?;
                    }
                }
            }
        }
        "multipart/form-data" => {
            let parsed = wafi_modsec::variables::parse_multipart(content_type, body, None);
            if multipart_ambiguous(&parsed) {
                return None;
            }
            for part in parsed.parts.iter().filter(|p| !p.is_file()) {
                for (slot, selector) in found.iter_mut().zip(wanted) {
                    if named(part.name.as_bytes(), selector) {
                        put(slot, &part.value)?;
                    }
                }
            }
        }
        e if is_json(e) => {
            let root: Value = json::from_slice_unique(strip_bom(body)).ok()?;
            for (slot, selector) in found.iter_mut().zip(wanted) {
                *slot = member(&root, selector)?;
            }
        }
        _ => return None,
    }
    Some(found)
}

/// For the fuzz targets: what [`fields`] reads at two selectors.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn fuzz_fields(
    headers: &HeaderMap,
    body: &[u8],
    username: &str,
    password: &str,
) -> anyhow::Result<Option<Vec<Option<String>>>> {
    let (username, password) = (selector(username)?, selector(password)?);
    Ok(fields(headers, body, &[&username, &password]))
}

/// The string (or number) at `path` of a JSON document, keys compared without
/// case (as some decoders do): `Some(None)` absent, `None` unreadable.
fn member(root: &Value, path: &[String]) -> Option<Option<String>> {
    let mut at = root;
    for name in path {
        let mut hits = at
            .as_object()?
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name));
        match (hits.next(), hits.next()) {
            (Some((_, value)), None) => at = value,
            (None, _) => return Some(None),
            _ => return None,
        }
    }
    match at {
        Value::String(s) => Some(Some(s.clone())),
        Value::Number(n) => Some(Some(n.to_string())),
        _ => None,
    }
}

/// The username as compared: trimmed, NFKC, lower case.
fn normalise(username: &str) -> Option<String> {
    if username.len() > MAX_USERNAME {
        return None;
    }
    let folded = wafi_common::unicode::nfkc(username.trim()).to_lowercase();
    let folded = folded.trim();
    (!folded.is_empty()).then(|| folded.to_string())
}

/// `*` matches any run.
fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some(i) = rest.find(part) else {
            return false;
        };
        rest = &rest[i + part.len()..];
    }
    rest.ends_with(last)
}

fn location_matches(pattern: &str, location: &str) -> bool {
    if !pattern.starts_with('/') || pattern.starts_with("//") {
        return glob(pattern, location);
    }
    // The path and query of an absolute or scheme-relative URL.
    let after_scheme = match location.strip_prefix("//") {
        Some(rest) => Some(rest),
        None if !location.starts_with('/') => location.split_once("://").map(|(_, rest)| rest),
        None => None,
    };
    let path = match after_scheme {
        Some(rest) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => location,
    };
    glob(pattern, path)
}

/// Whether a `Set-Cookie` value sets `name` to something that lasts.
fn sets_cookie(value: &str, name: &str) -> bool {
    let (pair, attributes) = value.split_once(';').unwrap_or((value, ""));
    pair.split_once('=')
        .is_some_and(|(n, v)| n.trim() == name && !v.trim().trim_matches('"').is_empty())
        && !attributes
            .split(';')
            .any(|a| a.trim().eq_ignore_ascii_case("max-age=0"))
}

/// `[account] key_file`: it must exist, so that a gateway missing the shared
/// key does not hash under one of its own.
fn shared_key(path: &Path) -> anyhow::Result<hmac::Key> {
    let context = || format!("account.key_file {}", path.display());
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{} (make one with `openssl rand -hex 32`)", context()))?;
    let secret = wafi_common::hex::decode(text.trim()).with_context(context)?;
    ensure!(secret.len() == 32, "{}: not a 32-byte hex key", context());
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &secret))
}

/// The key usernames are hashed with: `dir/account.key`, made on first use;
/// an ephemeral one without a state directory.
fn open_key(dir: Option<&Path>) -> anyhow::Result<hmac::Key> {
    if dir.is_none() {
        tracing::warn!(
            "login usernames are hashed with a key of this process (no [security] state_dir): their HMACs change at restart and differ between gateways"
        );
    }
    let secret = super::challenge::state_key(dir, "account.key")?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &secret))
}

/// Read the first `cap` bytes of a streamed body. `Ok`: it ended within them
/// (without trailers). `Err`: the body, as it was, to be forwarded: longer,
/// or not all here within `wait`.
pub(crate) async fn read_ahead(mut body: Body, cap: usize, wait: Duration) -> Result<Bytes, Body> {
    let mut read: VecDeque<Result<Frame<Bytes>, BodyError>> = VecDeque::new();
    let mut length = 0usize;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(None) if read.iter().all(|f| matches!(f, Ok(f) if f.is_data())) => {
                let mut out = Vec::with_capacity(length);
                for frame in read.into_iter().flatten() {
                    if let Ok(data) = frame.into_data() {
                        out.extend_from_slice(&data);
                    }
                }
                return Ok(out.into());
            }
            Ok(Some(Ok(frame))) => {
                let more = frame.is_data();
                length += match frame.into_data() {
                    Ok(data) => {
                        let n = data.len();
                        read.push_back(Ok(Frame::data(data)));
                        n
                    }
                    Err(other) => {
                        read.push_back(Ok(other));
                        0
                    }
                };
                if !more || length > cap {
                    break;
                }
            }
            Ok(Some(Err(e))) => {
                read.push_back(Err(e));
                break;
            }
            // The end after trailers, or a slow client.
            Ok(None) | Err(_) => break,
        }
    }
    let rest = (!matches!(read.back(), Some(Err(_)))).then_some(body);
    Err(Body::from_body(Resumed { read, rest }))
}

/// A body read ahead: what was read, then the rest.
struct Resumed {
    read: VecDeque<Result<Frame<Bytes>, BodyError>>,
    rest: Option<Body>,
}

impl HttpBody for Resumed {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = self.get_mut();
        if let Some(frame) = this.read.pop_front() {
            return Poll::Ready(Some(frame));
        }
        match &mut this.rest {
            Some(rest) => Pin::new(rest).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.read.is_empty() && self.rest.as_ref().is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let read: u64 = self
            .read
            .iter()
            .filter_map(|f| f.as_ref().ok()?.data_ref())
            .map(|d| d.len() as u64)
            .sum();
        let rest = self.rest.as_ref().map(HttpBody::size_hint);
        let mut hint = SizeHint::default();
        hint.set_lower(read + rest.as_ref().map_or(0, SizeHint::lower));
        if let Some(upper) = rest.map_or(Some(0), |r| r.upper()) {
            hint.set_upper(read + upper);
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(toml: &str) -> anyhow::Result<Endpoint> {
        Endpoint::compile(&toml::from_str::<LoginConfig>(toml)?)
    }

    fn headers(content_type: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
        h
    }

    fn logins() -> Logins {
        Logins {
            sites: HashMap::new(),
            key: Some(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &[7; 32]))),
            ..Default::default()
        }
    }

    fn read(config: &str, content_type: &str, body: &str) -> Option<LoginRequest> {
        let endpoint = Arc::new(endpoint(config).expect(config));
        logins().read(&endpoint, &headers(content_type), Some(body.as_bytes()))
    }

    fn credentials(request: &LoginRequest) -> Option<(&str, Option<&str>)> {
        let password = request.password.as_ref().map(Password::reveal);
        request.username.as_deref().map(|name| (name, password))
    }

    const FORM: &str = "application/x-www-form-urlencoded";
    const JSON: &str = "application/json";
    const BASIC: &str = "path = \"/login\"\nfailure = { status = [401] }";

    #[test]
    fn credentials_come_from_each_body_format() {
        let multipart = "--b\r\ncontent-disposition: form-data; name=\"username\"\r\n\r\nann\r\n\
                         --b\r\ncontent-disposition: form-data; name=\"password\"\r\n\r\np w\r\n--b--\r\n";
        for (content_type, body) in [
            (FORM, "username=ann&password=p+w"),
            (JSON, r#"{"username":"ann","password":"p w"}"#),
            (JSON, r#"{"UserName":"ann","password":"p w"}"#),
            ("multipart/form-data; boundary=b", multipart),
            (
                "application/x-www-form-urlencoded; charset=UTF-8",
                "password=p%20w&username=ann",
            ),
        ] {
            let request = read(BASIC, content_type, body).unwrap();
            assert_eq!(credentials(&request), Some(("ann", Some("p w"))), "{body}");
            assert!(request.user_hmac().is_some());
        }
        let nested = "path = \"/login\"\nusername = \"$.user.email\"\npassword = \"$.user.pw\"\nfailure = { status = [401] }";
        let request = read(nested, JSON, r#"{"user":{"email":"a@b.c","pw":"x"}}"#).unwrap();
        assert_eq!(credentials(&request), Some(("a@b.c", Some("x"))));
    }

    #[test]
    fn ambiguous_or_unreadable_bodies_name_nobody() {
        for (content_type, body) in [
            (FORM, "username=ann&username=bob&password=x"),
            (FORM, "username=ann&USERNAME=bob&password=x"),
            (JSON, r#"{"username":"ann","username":"bob"}"#),
            (JSON, r#"{"username":"ann","Username":"bob"}"#),
            (JSON, r#"{"username":{"$ne":null}}"#),
            (JSON, r#"["ann"]"#),
            (JSON, "{"),
            (JSON, r#"{"password":"x"}"#),
            (FORM, "password=x"),
            (FORM, "username=%20%20&password=x"),
            ("text/plain", "username=ann&password=x"),
            ("application/json; charset=utf-7", r#"{"username":"ann"}"#),
            ("multipart/form-data; boundary=b", "junk"),
        ] {
            let request = read(BASIC, content_type, body).unwrap();
            assert!(request.username.is_none(), "{body}");
            // The application's answer still says how the attempt ended.
            assert_eq!(
                request.outcome(401, &HeaderMap::new()),
                Outcome::Failure,
                "{body}"
            );
        }
        let big = format!("username=ann&password={}", "x".repeat(MAX_BODY));
        assert!(read(BASIC, FORM, &big).unwrap().username.is_none());
        let endpoint = Arc::new(endpoint(BASIC).unwrap());
        assert!(
            logins()
                .read(&endpoint, &headers(FORM), None)
                .unwrap()
                .username
                .is_none()
        );
    }

    #[test]
    fn what_cannot_be_read_says_why() {
        let unread = |body: &str| read(BASIC, FORM, body).unwrap().unread;
        assert_eq!(unread("username=ann&password=x"), None);
        assert_eq!(unread("username=ann&password="), None);
        for body in ["username=ann", "password=x", "username=+&password=x"] {
            assert_eq!(
                unread(body),
                Some("no readable username and password"),
                "{body}"
            );
        }
        assert_eq!(
            unread("username=ann&username=bob&password=x"),
            Some("the body cannot be read one way")
        );
        // A password change names no user, and its password is still kept
        // for the checks; so is a login's whose name cannot be read.
        let change = "path = \"/p\"\nkind = \"change_password\"\nfailure = { status = [401] }";
        let request = read(change, FORM, "password=x").unwrap();
        assert_eq!(request.unread, None);
        for request in [request, read(BASIC, FORM, "password=x").unwrap()] {
            assert_eq!(request.password.as_ref().map(Password::reveal), Some("x"));
            assert!(request.username.is_none() && request.user_hmac().is_none());
        }
        let endpoint = endpoint(BASIC).unwrap();
        for query in ["password=x", "a=1&USERNAME=b", "a=1;pass%77ord=x"] {
            assert!(endpoint.in_query(Some(query)), "{query}");
        }
        for query in [None, Some("next=/password"), Some("passwords=1")] {
            assert!(!endpoint.in_query(query), "{query:?}");
        }
        assert!(!endpoint.unreadable.is_on(), "off by default");
    }

    #[test]
    fn an_oauth_endpoint_counts_password_grants_only() {
        let oauth = "path = \"/token\"\noauth_password_grant = true\nfailure = { status = [400] }";
        let request = read(oauth, FORM, "grant_type=password&username=ann&password=x").unwrap();
        assert_eq!(credentials(&request), Some(("ann", Some("x"))));
        for body in ["grant_type=client_credentials", "username=ann&password=x"] {
            assert!(read(oauth, FORM, body).is_none(), "{body}");
        }
    }

    #[test]
    fn a_username_is_hashed_as_normalised() {
        let hmac = |name: &str| {
            let body = format!(
                "{{\"username\":{},\"password\":\"x\"}}",
                json::to_string(&Value::from(name)).unwrap()
            );
            read(BASIC, JSON, &body)
                .unwrap()
                .user_hmac()
                .map(str::to_string)
        };
        let ann = hmac("ann@example.com").unwrap();
        assert_eq!(ann.len(), 64);
        for same in [" Ann@Example.com\t", "ＡＮＮ@example.com"] {
            assert_eq!(hmac(same).as_deref(), Some(ann.as_str()), "{same}");
        }
        assert_ne!(hmac("bob@example.com").unwrap(), ann);
        assert!(hmac(&"a".repeat(MAX_USERNAME + 1)).is_none());
    }

    fn answer(headers: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in headers {
            h.append(k.parse::<HeaderName>().unwrap(), v.parse().unwrap());
        }
        h
    }

    #[test]
    fn the_answer_is_judged_failure_first() {
        let config = "path = \"/login\"\n\
            success = { status = [200, 302], set_cookie = \"session\" }\n\
            failure = [{ status = [401, 403] }, { location = \"/login?error*\" }, { headers = { x-auth = \"den*\" } }]";
        let request = read(config, FORM, "username=a&password=b").unwrap();
        let session = ("set-cookie", "session=abc; HttpOnly");
        for (status, headers, outcome) in [
            (200, vec![session], Outcome::Success),
            (302, vec![session, ("location", "/home")], Outcome::Success),
            (200, vec![], Outcome::Unknown),
            (200, vec![("set-cookie", "other=1")], Outcome::Unknown),
            (
                200,
                vec![("set-cookie", "session=; Path=/")],
                Outcome::Unknown,
            ),
            (
                200,
                vec![("set-cookie", "session=x; Max-Age=0")],
                Outcome::Unknown,
            ),
            (401, vec![], Outcome::Failure),
            (
                302,
                vec![session, ("location", "/login?error=1")],
                Outcome::Failure,
            ),
            (
                302,
                vec![("location", "https://app.test/login?error=bad")],
                Outcome::Failure,
            ),
            (
                302,
                vec![("location", "//app.test/login?error")],
                Outcome::Failure,
            ),
            (
                302,
                vec![("location", "/other?next=/login?error")],
                Outcome::Unknown,
            ),
            (200, vec![session, ("x-auth", "denied")], Outcome::Failure),
        ] {
            assert_eq!(
                request.outcome(status, &answer(&headers)),
                outcome,
                "{status} {headers:?}"
            );
        }
    }

    #[test]
    fn globs_match_runs() {
        for (pattern, text, matches) in [
            ("/a*", "/abc", true),
            ("*", "", true),
            ("a*c*e", "abcde", true),
            ("a*c*e", "abde", false),
            ("abc", "abc", true),
            ("abc", "abcd", false),
            ("*b", "ab", true),
            ("a*a", "a", false),
        ] {
            assert_eq!(glob(pattern, text), matches, "{pattern} {text}");
        }
    }

    #[test]
    fn a_wrong_endpoint_is_refused() {
        for config in [
            "path = \"login\"\nfailure = { status = [401] }",
            "path = \"/l?x\"\nfailure = { status = [401] }",
            "path = \"/l\"\nmethod = \"GET\"\nfailure = { status = [401] }",
            "path = \"/l\"",
            "path = \"/l\"\nfailure = {}",
            "path = \"/l\"\nfailure = []",
            "path = \"/l\"\nfailure = { status = [99] }",
            "path = \"/l\"\nfailure = { staus = [401] }",
            "path = \"/l\"\nsuccess = { set_cookie = \"a=b\" }",
            "path = \"/l\"\nusername = \"$\"\nfailure = { status = [401] }",
            "path = \"/l\"\npassword = \"$.a[0]\"\nfailure = { status = [401] }",
        ] {
            assert!(endpoint(config).is_err(), "{config}");
        }
    }

    #[test]
    fn discovery_suggests_undeclared_logins() {
        let inventory = crate::api::Inventory::default();
        for path in ["/api/session", "/login", "/users/42/password"] {
            inventory.record(100, "POST", path, "", None, 200);
        }
        inventory.observe_login_fields(
            "POST",
            "/api/session",
            true,
            br#"{"user":{"email":"a@b.c","Password":"x"}}"#,
        );
        inventory.observe_login_fields("POST", "/login", false, b"user=a&pass%77ord=b");
        inventory.observe_login_fields("POST", "/users/42/password", false, b"password=x");
        let mut report = inventory.list();
        let mut logins = logins();
        logins.sites.insert(
            "app".into(),
            (
                PathCase::Sensitive,
                vec![Arc::new(endpoint(BASIC).unwrap())],
            ),
        );
        logins.suggest("app", &mut report);
        let suggestions: BTreeMap<String, String> = report["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| {
                Some((
                    e["path"].as_str()?.to_string(),
                    e["login_suggestion"].as_str()?.to_string(),
                ))
            })
            .collect();
        // `/login` is declared; a templated path cannot be.
        assert_eq!(
            suggestions.keys().collect::<Vec<_>>(),
            ["/api/session"],
            "{report:?}"
        );
        let suggestion = &suggestions["/api/session"];
        let declared = suggestion
            .strip_prefix("[[sites.app.logins]]\n")
            .expect(suggestion);
        let endpoint = endpoint(declared).expect("the suggestion compiles");
        assert_eq!(endpoint.username, ["user", "email"]);
        assert_eq!(endpoint.password, ["user", "Password"]);
    }

    #[tokio::test]
    async fn a_body_read_ahead_is_forwarded_as_it_was() {
        let chunks = |parts: &[&'static str]| {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
            for p in parts {
                tx.try_send(Ok(Bytes::from_static(p.as_bytes()))).unwrap();
            }
            Body::from_channel(rx)
        };
        let wait = Duration::from_secs(1);
        let whole = read_ahead(chunks(&["ab", "cd"]), 16, wait).await;
        assert_eq!(whole.ok().as_deref(), Some(&b"abcd"[..]));
        let Err(long) = read_ahead(chunks(&["abcd", "efgh", "ij"]), 4, wait).await else {
            panic!("over the cap");
        };
        let out = wafi_http::body::to_bytes(long, 100).await.unwrap();
        assert_eq!(&out[..], b"abcdefghij");
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
        tx.try_send(Ok(Bytes::from_static(b"ab"))).unwrap();
        let slow = read_ahead(Body::from_channel(rx), 16, Duration::from_millis(20)).await;
        let Err(slow) = slow else {
            panic!("not all here");
        };
        tx.try_send(Ok(Bytes::from_static(b"cd"))).unwrap();
        drop(tx);
        let out = wafi_http::body::to_bytes(slow, 100).await.unwrap();
        assert_eq!(&out[..], b"abcd");
    }
}
