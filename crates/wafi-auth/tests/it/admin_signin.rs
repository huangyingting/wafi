//! The admin console's sign-in (`[admin_auth]`) against a hostile browser
//! or a misbehaving identity provider: forged, replayed, expired or
//! cross-purpose sign-in cookies, state and code mix-ups, ID tokens for
//! another application or without a role, and sign-out of sessions that
//! were never issued. Every refusal must leave the browser without a
//! session.

use crate::common;

use std::sync::Arc;

use common::*;
use wafi_auth::admin::{AdminAuth, AdminAuthConfig, authenticator};
use wafi_common::json;
use wafi_common::json::Value;
use wafi_core::App;
use wafi_core::admin_auth::{AdminAuthenticator, COOKIE, Role};
use wafi_core::config::Config;
use wafi_http::Body;
use wafi_http::router::Router;
use wafi_http_types::{Request, Response};

const CLIENT: &str = "wafi-admin";

struct Console {
    app: Arc<App>,
    auth: Arc<dyn AdminAuthenticator>,
    routes: Router,
    idp: Idp,
    key: TestKey,
}

async fn console(extra: &str) -> Console {
    let key = TestKey::p256("k");
    let idp = Idp::start(&[&key]).await;
    let app_config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
    let app = App::new(app_config, "admin-test-secret".into()).unwrap();
    let config: AdminAuthConfig = toml::from_str(&format!(
        "issuer = \"{b}\"\nclient_id = \"{CLIENT}\"\nauthorization_endpoint = \"{b}/authorize\"\n\
         token_endpoint = \"{b}/token\"\njwks_url = \"{b}/keys\"\n\
         redirect_url = \"http://127.0.0.1:9000/admin/ui/callback\"\n{extra}",
        b = idp.base
    ))
    .unwrap();
    let admin = AdminAuth::new(app.clone(), config).unwrap();
    let auth = authenticator(&admin);
    let routes = auth.login_routes().expect("redirect_url set");
    Console {
        app,
        auth,
        routes,
        idp,
        key,
    }
}

fn request(method: &str, uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::empty()).unwrap()
}

fn set_cookies(r: &Response<Body>) -> Vec<String> {
    r.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

impl Console {
    async fn call(&self, method: &str, uri: &str, cookie: Option<&str>) -> Response<Body> {
        self.routes
            .clone()
            .oneshot(request(method, uri, cookie))
            .await
    }

    /// Start a sign-in: the login cookie (`name=value`) and the `state` and
    /// PKCE verifier it holds.
    async fn login(&self) -> (String, String, String) {
        let r = self.call("GET", "/admin/ui/login", None).await;
        assert_eq!(r.status(), 302);
        let cookie = set_cookies(&r)[0].split(';').next().unwrap().to_string();
        let value = cookie.strip_prefix("wafi_login=").unwrap();
        let pending: Value =
            json::from_str(&self.app.admin_sessions.open_signed("login", value).unwrap()).unwrap();
        (
            cookie,
            pending["state"].as_str().unwrap().to_string(),
            pending["verifier"].as_str().unwrap().to_string(),
        )
    }

    /// The provider answers the code with this ID token's claims (signed
    /// by its key; issuer and times added when absent).
    fn answer_with(&self, mut claims: Value) {
        let obj = claims.as_object_mut().unwrap();
        obj.entry("iss").or_insert(json!(self.idp.base));
        obj.entry("exp").or_insert(json!(now() + 600));
        obj.entry("sub").or_insert(json!("op-1"));
        obj.entry("aud").or_insert(json!(CLIENT));
        let token = self.key.sign(&claims);
        *self.idp.token.lock().unwrap() = (200, json!({"id_token": token}).to_string());
    }

    async fn callback(&self, query: &str, cookie: Option<&str>) -> Response<Body> {
        self.call("GET", &format!("/admin/ui/callback?{query}"), cookie)
            .await
    }
}

fn session_of(r: &Response<Body>) -> Option<String> {
    set_cookies(r)
        .iter()
        .find(|c| c.starts_with(&format!("{COOKIE}=")) && !c.contains("Max-Age=0"))
        .map(|c| c.split(';').next().unwrap()[COOKIE.len() + 1..].to_string())
}

async fn body_text(r: Response<Body>) -> String {
    let bytes = wafi_http::body::to_bytes(r.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn sign_in_carries_state_and_pkce() {
    let c = console("").await;
    let r = c.call("GET", "/admin/ui/login", None).await;
    assert_eq!(r.status(), 302);
    let location = r.headers()["location"].to_str().unwrap().to_string();
    let (endpoint, query) = location.split_once('?').unwrap();
    assert_eq!(endpoint, format!("{}/authorize", c.idp.base));
    let form: Vec<(String, String)> = wafi_common::form::from_str(query).unwrap();
    let param = |k: &str| {
        form.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(param("client_id"), CLIENT);
    assert_eq!(param("response_type"), "code");
    assert_eq!(param("code_challenge_method"), "S256");
    assert_eq!(
        param("redirect_uri"),
        "http://127.0.0.1:9000/admin/ui/callback"
    );
    let cookie = &set_cookies(&r)[0];
    for attr in ["HttpOnly", "SameSite=Lax", "Path=/admin/ui", "Max-Age=600"] {
        assert!(cookie.contains(attr), "{cookie}");
    }
    // A loopback http redirect (development) is the only case without Secure.
    assert!(!cookie.contains("Secure"), "{cookie}");
    let (_, state, verifier) = c.login().await;
    let challenge =
        wafi_common::base64::encode_url(wafi_common::sha256::Sha256::digest(verifier.as_bytes()));
    assert_ne!(
        param("code_challenge"),
        challenge,
        "each sign-in has its own verifier"
    );
    assert_ne!(param("state"), state, "each sign-in has its own state");
    assert!(state.len() >= 16 && verifier.len() >= 43);

    // A production redirect URL makes every cookie Secure.
    let https = console("").await;
    let config: AdminAuthConfig = toml::from_str(&format!(
        "issuer = \"{b}\"\nclient_id = \"c\"\nauthorization_endpoint = \"{b}/authorize\"\n\
         token_endpoint = \"{b}/token\"\njwks_url = \"{b}/keys\"\nredirect_url = \"https://admin.example.com/admin/ui/callback\"\n",
        b = https.idp.base
    ))
    .unwrap();
    let routes = authenticator(&AdminAuth::new(https.app.clone(), config).unwrap())
        .login_routes()
        .unwrap();
    let r = routes
        .oneshot(request("GET", "/admin/ui/login", None))
        .await;
    assert!(set_cookies(&r)[0].contains("; Secure"));
}

#[tokio::test]
async fn a_valid_sign_in_exchanges_the_code_with_its_verifier() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-admin-secret");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("secret"), "client-secret\n").unwrap();
    let c = console(&format!(
        "client_secret_file = \"{}\"",
        dir.join("secret").display()
    ))
    .await;
    let (cookie, state, verifier) = c.login().await;
    c.answer_with(
        json!({"roles": ["WaFi.Reader", "WaFi.SecurityAdmin"], "preferred_username": "ann"}),
    );
    let r = c
        .callback(&format!("code=the-code&state={state}"), Some(&cookie))
        .await;
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/admin/ui/");
    let cookies = set_cookies(&r);
    let session_cookie = cookies.iter().find(|c| c.starts_with(COOKIE)).unwrap();
    for attr in ["HttpOnly", "SameSite=Lax", "Path=/admin", "Max-Age=28800"] {
        assert!(session_cookie.contains(attr), "{session_cookie}");
    }
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("wafi_login=;") && c.contains("Max-Age=0")),
        "the sign-in cookie is cleared: {cookies:?}"
    );
    let operator = c
        .app
        .admin_sessions
        .verify(&session_of(&r).unwrap())
        .unwrap();
    assert_eq!(operator.role, Role::SecurityAdmin, "the highest role wins");
    assert_eq!(
        (operator.id.as_str(), operator.name.as_str()),
        ("oidc:op-1", "ann")
    );

    // What the provider was sent: the code, this sign-in's verifier, the
    // registered redirect, the client; nothing of the browser's.
    let body = c.idp.token_requests.lock().unwrap().pop().unwrap();
    let form: Vec<(String, String)> = wafi_common::form::from_str(&body).unwrap();
    let param = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(param("grant_type"), Some("authorization_code"));
    assert_eq!(param("code"), Some("the-code"));
    assert_eq!(param("code_verifier"), Some(verifier.as_str()));
    assert_eq!(param("client_id"), Some(CLIENT));
    assert_eq!(
        param("redirect_uri"),
        Some("http://127.0.0.1:9000/admin/ui/callback")
    );
    assert_eq!(param("client_secret"), Some("client-secret"));
    assert_eq!(form.iter().filter(|(k, _)| k == "code").count(), 1);
}

#[tokio::test]
async fn forged_or_stale_sign_in_cookies_get_no_session() {
    let c = console("").await;
    c.answer_with(json!({"roles": ["WaFi.SecurityAdmin"]}));
    let (cookie, state, verifier) = c.login().await;
    let value = cookie.strip_prefix("wafi_login=").unwrap();
    let pending = |state: &str, exp: i64| {
        json!({"state": state, "verifier": verifier, "exp": exp}).to_string()
    };
    let sessions = &c.app.admin_sessions;
    let other_app = App::new(
        toml::from_str("admin_token_file = \"/dev/null\"").unwrap(),
        "another-secret".into(),
    )
    .unwrap();
    let mut flipped = value.to_string().into_bytes();
    flipped[3] ^= 1;
    let forged = [
        // Signed for another purpose (a session cookie's key use).
        format!(
            "wafi_login={}",
            sessions.sign("session", &pending(&state, now() + 600))
        ),
        // Signed by another gateway's key.
        format!(
            "wafi_login={}",
            other_app
                .admin_sessions
                .sign("login", &pending(&state, now() + 600))
        ),
        // Tampered, truncated, unsigned.
        format!("wafi_login={}", String::from_utf8(flipped).unwrap()),
        format!("wafi_login={}", &value[..value.len() - 2]),
        format!(
            "wafi_login={}",
            wafi_common::base64::encode_url(pending(&state, now() + 600))
        ),
        // Expired: signed, right state, too slow.
        format!(
            "wafi_login={}",
            sessions.sign("login", &pending(&state, now() - 1))
        ),
        // Signed but not the shape the sign-in keeps.
        format!("wafi_login={}", sessions.sign("login", "not json")),
        format!(
            "wafi_login={}",
            sessions.sign("login", &json!({"state": state}).to_string())
        ),
        "wafi_login=".into(),
        "other=1".into(),
    ];
    for cookie in &forged {
        let r = c
            .callback(&format!("code=c&state={state}"), Some(cookie))
            .await;
        assert_eq!(r.status(), 403, "{cookie}");
        assert!(session_of(&r).is_none(), "{cookie}");
    }
    assert!(
        c.idp.token_requests.lock().unwrap().is_empty(),
        "no code exchange without a valid sign-in in progress"
    );
    let r = c.callback(&format!("code=c&state={state}"), None).await;
    assert_eq!(r.status(), 403);

    // State: another one, empty, a prefix of it, missing; no code.
    for query in [
        "code=c&state=forged".to_string(),
        "code=c&state=".to_string(),
        format!("code=c&state={}", &state[..state.len() - 1]),
        format!("code=c&state={state}x"),
        "code=c".to_string(),
        format!("state={state}"),
        format!("code=c&state={state}&state=other"),
    ] {
        let r = c.callback(&query, Some(&cookie)).await;
        // 403, or 400 for a query the extractor refuses (a repeated name).
        assert!(
            matches!(r.status().as_u16(), 400 | 403),
            "{query}: {}",
            r.status()
        );
        assert!(session_of(&r).is_none(), "{query}");
    }
    // The valid pair still signs in.
    let r = c
        .callback(&format!("code=c&state={state}"), Some(&cookie))
        .await;
    assert_eq!(r.status(), 302);
    assert!(session_of(&r).is_some());
}

#[tokio::test]
async fn id_tokens_must_be_for_this_application_with_a_role() {
    let c = console("").await;
    let (cookie, state, _) = c.login().await;
    let query = format!("code=c&state={state}");
    let try_with = |claims: Value| {
        c.answer_with(claims);
        c.callback(&query, Some(&cookie))
    };
    let other_key = TestKey::p256("k");
    for claims in [
        json!({"roles": []}),
        json!({"roles": ["Admin", "wafi.securityadmin"]}),
        json!({"roles": "WaFi.Operator ", "x": 1}),
        json!({"roles": ["WaFi.Operator"], "aud": "another-app"}),
        json!({"roles": ["WaFi.Operator"], "iss": "https://evil.example"}),
        json!({"roles": ["WaFi.Operator"], "exp": now() - 3600}),
        json!({"roles": ["WaFi.Operator"], "sub": ""}),
    ] {
        let r = try_with(claims.clone()).await;
        assert_eq!(r.status(), 403, "{claims}");
        assert!(session_of(&r).is_none(), "{claims}");
    }
    // An ID token signed by someone else's key with this provider's key ID.
    let forged = other_key.sign(&json!({"iss": c.idp.base, "aud": CLIENT, "sub": "x", "exp": now() + 600, "roles": ["WaFi.SecurityAdmin"]}));
    *c.idp.token.lock().unwrap() = (200, json!({"id_token": forged}).to_string());
    let r = c
        .callback(&format!("code=c&state={state}"), Some(&cookie))
        .await;
    assert_eq!(r.status(), 403);
    // No ID token, an error, not JSON, an ID token that is not a string.
    for (status, body) in [
        (200, json!({"access_token": "opaque"}).to_string()),
        (400, json!({"error": "invalid_grant"}).to_string()),
        (200, "<html>".to_string()),
        (200, json!({"id_token": 42}).to_string()),
        (500, String::new()),
    ] {
        *c.idp.token.lock().unwrap() = (status, body.clone());
        let r = c
            .callback(&format!("code=c&state={state}"), Some(&cookie))
            .await;
        assert_eq!(r.status(), 403, "{status} {body}");
        assert!(session_of(&r).is_none());
    }
    // A role claim as a single string is a role.
    let r = try_with(json!({"roles": "WaFi.Operator"})).await;
    assert_eq!(r.status(), 302);
    let op = c
        .app
        .admin_sessions
        .verify(&session_of(&r).unwrap())
        .unwrap();
    assert_eq!(op.role, Role::Operator);
}

#[tokio::test]
async fn provider_errors_are_shown_as_text_only() {
    let c = console("").await;
    let (cookie, ..) = c.login().await;
    let script = "%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E";
    let r = c.callback(&format!("error={script}"), Some(&cookie)).await;
    assert_eq!(r.status(), 403);
    let content_type = r
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("text/plain"),
        "an error the provider (or anyone) puts in the URL is reflected: it must not be HTML ({content_type:?})"
    );
    assert!(session_of(&r).is_none());
    // A long error parameter is no problem either.
    let long = "e".repeat(4000);
    let r = c.callback(&format!("error={long}"), Some(&cookie)).await;
    assert_eq!(r.status(), 403);
    assert!(body_text(r).await.len() < 5000);
}

#[tokio::test]
async fn sign_out_revokes_and_ignores_what_it_did_not_issue() {
    let c = console("").await;
    let (cookie, state, _) = c.login().await;
    c.answer_with(json!({"roles": ["WaFi.Reader"]}));
    let r = c
        .callback(&format!("code=c&state={state}"), Some(&cookie))
        .await;
    let session = session_of(&r).unwrap();
    let sessions = &c.app.admin_sessions;
    assert!(sessions.verify(&session).is_some());

    // Sign-out with something that is not a session: nothing revoked, the
    // cookie cleared all the same.
    let login_value = cookie.strip_prefix("wafi_login=").unwrap();
    for bogus in [
        format!("{COOKIE}=garbage"),
        format!("{COOKIE}={login_value}"),
        format!("{COOKIE}="),
        String::new(),
    ] {
        let r = c
            .call(
                "POST",
                "/admin/ui/logout",
                Some(&bogus).filter(|b| !b.is_empty()).map(String::as_str),
            )
            .await;
        assert_eq!(r.status(), 204, "{bogus}");
        assert!(set_cookies(&r)[0].contains("Max-Age=0"));
        assert!(
            sessions.verify(&session).is_some(),
            "{bogus} revoked a real session"
        );
    }
    // A sign-in cookie is not a session, whatever it says.
    assert!(sessions.verify(login_value).is_none());

    let r = c
        .call(
            "POST",
            "/admin/ui/logout",
            Some(&format!("{COOKIE}={session}")),
        )
        .await;
    assert_eq!(r.status(), 204);
    assert!(
        sessions.verify(&session).is_none(),
        "a copy of the cookie is dead too"
    );
    // Signing out twice is harmless.
    let r = c
        .call(
            "POST",
            "/admin/ui/logout",
            Some(&format!("{COOKIE}={session}")),
        )
        .await;
    assert_eq!(r.status(), 204);
}

#[tokio::test]
async fn bearer_tokens_map_to_configured_role_names() {
    let c = console(
        "roles_claim = \"realm_access.roles\"\n[roles]\nreader = [\"viewer\"]\noperator = [\"ops\"]\nsecurity_admin = [\"secadmin\", \"root\"]\n",
    )
    .await;
    let token = |roles: Value| {
        c.key.sign(
            &json!({"iss": c.idp.base, "aud": CLIENT, "sub": "svc", "exp": now() + 600,
            "realm_access": {"roles": roles}}),
        )
    };
    let auth = &c.auth;
    let role = |roles: Value| {
        let t = token(roles);
        async move { auth.bearer(&t).await.map(|o| o.role) }
    };
    assert_eq!(role(json!(["viewer"])).await, Some(Role::Reader));
    assert_eq!(role(json!(["viewer", "ops"])).await, Some(Role::Operator));
    assert_eq!(role(json!(["root"])).await, Some(Role::SecurityAdmin));
    // The default names mean nothing once replaced; no role, no operator.
    assert_eq!(role(json!(["WaFi.SecurityAdmin"])).await, None);
    assert_eq!(role(json!([])).await, None);
    // Roles at the top level are not the configured claim.
    let top = c.key.sign(&json!({"iss": c.idp.base, "aud": CLIENT, "sub": "svc", "exp": now() + 600, "roles": ["root"]}));
    assert_eq!(c.auth.bearer(&top).await, None);
    // The default audience is the client ID or api://<client ID>.
    let api_aud = c.key.sign(
        &json!({"iss": c.idp.base, "aud": format!("api://{CLIENT}"), "sub": "svc",
        "exp": now() + 600, "realm_access": {"roles": ["ops"]}}),
    );
    assert_eq!(
        c.auth.bearer(&api_aud).await.map(|o| o.role),
        Some(Role::Operator)
    );
    assert_eq!(c.auth.bearer("not-a-jwt").await, None);
}
