//! Browser sign-in for a site (`[sites.auth.sso]`) through the gateway: the
//! redirect to the provider, the callback, the session at the upstream, and
//! what a forged or foreign request gets.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use wafi_auth::keys::KeyStore;
use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sha256::Sha256;
use wafi_core::config::Config;
use wafi_core::ext::Gateway;
use wafi_core::jws::SigningKey;
use wafi_gateway::{Settings, build};
use wafi_http::router::{Json, Router, get, post};
use wafi_http_types::HeaderMap;

const CLIENT: &str = "web";

pub(crate) async fn serve(router: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// A provider: its keys, and a token endpoint that answers with the ID token
/// set by the test, recording what it was sent.
pub(crate) struct Provider {
    pub(crate) base: String,
    pub(crate) key: SigningKey,
    id_token: Arc<Mutex<String>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Provider {
    pub(crate) async fn start() -> Self {
        let key = SigningKey::generate_p256().unwrap();
        let mut jwk = key.public_jwk().unwrap();
        jwk["kid"] = "k".into();
        let id_token: Arc<Mutex<String>> = Arc::default();
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let (token, seen) = (id_token.clone(), asked.clone());
        let router = Router::new()
            .route(
                "/keys",
                get(move || {
                    let keys = json!({"keys": [jwk.clone()]});
                    async move { Json(keys) }
                }),
            )
            .route(
                "/token",
                post(move |body: String| {
                    seen.lock().unwrap().push(body);
                    let answer = json!({"id_token": token.lock().unwrap().clone()});
                    async move { Json(answer) }
                }),
            );
        let base = format!("http://{}", serve(router).await);
        Self {
            base,
            key,
            id_token,
            asked,
        }
    }

    fn issue(&self, nonce: &str, audience: &str) {
        let now = wafi_common::util::unix_now() as i64;
        let claims = json!({"iss": self.base, "aud": audience, "sub": "alice", "nonce": nonce,
            "preferred_username": "alice@example.com", "iat": now, "exp": now + 600});
        let token = self
            .key
            .sign("ES256", json!({"typ": "JWT", "kid": "k"}), &claims)
            .unwrap();
        *self.id_token.lock().unwrap() = token;
    }
}

pub(crate) async fn upstream() -> SocketAddr {
    serve(Router::new().fallback(|headers: HeaderMap| async move {
        let seen: wafi_common::json::Map = headers
            .iter()
            .map(|(k, v)| {
                let value = Value::String(v.to_str().unwrap_or("").to_string());
                (k.to_string(), value)
            })
            .collect();
        Json(Value::Object(seen))
    }))
    .await
}

async fn gateway(idp: &Provider, up: SocketAddr) -> SocketAddr {
    wafi_gateway::install();
    let b = &idp.base;
    let config = Config::parse(&format!(
        r#"
admin_token_file = "/unused"

[[sites]]
name = "app"
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://{up}"]

  [sites.auth]
  api_keys = false
  public_origin = "https://app.test"

  [sites.auth.sso]
  issuer = "{b}"
  client_id = "{CLIENT}"
  authorization_endpoint = "{b}/authorize"
  token_endpoint = "{b}/token"
  jwks_url = "{b}/keys"
"#
    ))
    .unwrap();
    config.validate().unwrap();
    let gw: Arc<Gateway> =
        build(Settings::from_config(config, KeyStore::from_entries(Vec::new())).unwrap()).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let app = gw.app.clone();
    tokio::spawn(async move {
        wafi_core::edge::serve_public(app, wafi_core::public_service(gw), listener, None, stopped)
            .await
            .unwrap()
    });
    addr
}

struct Browser {
    client: reqwest::Client,
    gateway: SocketAddr,
}

impl Browser {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        headers: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut request = self
            .client
            .request(method, format!("http://{}{path}", self.gateway))
            .header("host", "app.test");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    async fn get(&self, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        self.send(reqwest::Method::GET, path, headers).await
    }

    /// Start a sign-in for `path`: the login cookie and the provider's
    /// query parameters.
    async fn begin(&self, path: &str) -> (String, Vec<(String, String)>) {
        let response = self.get(path, &[("accept", "text/html")]).await;
        assert_eq!(response.status(), 302);
        let location = response.headers()["location"].to_str().unwrap().to_string();
        let (endpoint, query) = location.split_once('?').unwrap();
        assert!(endpoint.ends_with("/authorize"), "{location}");
        let params = wafi_common::form::from_str(query).unwrap();
        (cookie(&response, "__Host-wafi_sso_login_"), params)
    }
}

/// The `name=value` of the cookie starting with `prefix` the response sets.
fn cookie(response: &reqwest::Response, prefix: &str) -> String {
    let set = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with(prefix))
        .unwrap_or_else(|| panic!("no {prefix} cookie"));
    assert!(set.contains("HttpOnly") && set.contains("Secure") && set.contains("SameSite=Lax"));
    set.split(';').next().unwrap().to_string()
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> &'a str {
    &params.iter().find(|(k, _)| k == name).unwrap().1
}

#[tokio::test]
async fn a_browser_signs_in_and_the_session_is_its_own() {
    let idp = Provider::start().await;
    let gw = gateway(&idp, upstream().await).await;
    let browser = Browser {
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        gateway: gw,
    };

    // Without a session a script is refused, a page load sent to sign in.
    assert_eq!(browser.get("/api", &[]).await.status(), 401);
    let (login, params) = browser.begin("/page?x=1").await;
    assert_eq!(
        param(&params, "redirect_uri"),
        "https://app.test/.wafi/sso/callback"
    );
    assert_eq!(param(&params, "code_challenge_method"), "S256");
    let (state, nonce) = (param(&params, "state"), param(&params, "nonce"));
    let callback = format!("/.wafi/sso/callback?code=abc&state={state}");

    // A state from elsewhere, no login cookie, another sign-in's ID token or
    // another application's: no session.
    idp.issue(nonce, CLIENT);
    for (path, cookie) in [
        ("/.wafi/sso/callback?code=abc&state=other", login.as_str()),
        (callback.as_str(), "a=1"),
        (
            &format!("{callback}&iss=https%3A%2F%2Fevil.example"),
            login.as_str(),
        ),
    ] {
        let response = browser.get(path, &[("cookie", cookie)]).await;
        assert_eq!(response.status(), 403, "{path}");
        assert!(response.headers().get("set-cookie").is_none());
    }
    for (bad_nonce, audience) in [("other", CLIENT), (nonce, "another-app")] {
        idp.issue(bad_nonce, audience);
        let response = browser.get(&callback, &[("cookie", &login)]).await;
        assert_eq!(response.status(), 403, "{bad_nonce} {audience}");
    }

    idp.issue(nonce, CLIENT);
    let response = browser.get(&callback, &[("cookie", &login)]).await;
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "https://app.test/page?x=1");
    let session = cookie(&response, "__Host-wafi_sso_");
    // PKCE: the verifier sent to the provider matches the challenge.
    let sent: Vec<(String, String)> =
        wafi_common::form::from_str(idp.asked.lock().unwrap().last().unwrap()).unwrap();
    assert_eq!(
        wafi_common::base64::encode_url(Sha256::digest(param(&sent, "code_verifier").as_bytes())),
        param(&params, "code_challenge")
    );

    // The upstream learns the user, never holds the session.
    let cookies = format!("a=1; {session}");
    let response = browser
        .get(
            "/page",
            &[("cookie", &cookies), ("x-wafi-principal", "admin")],
        )
        .await;
    assert_eq!(response.status(), 200);
    let seen: Value = wafi_common::json::from_slice(&response.bytes().await.unwrap()).unwrap();
    let id = format!("sso:{}#alice", idp.base);
    assert_eq!(seen["x-wafi-principal"].as_str(), Some(id.as_str()));
    assert_eq!(
        seen["x-wafi-principal-name"].as_str(),
        Some("alice@example.com")
    );
    assert_eq!(seen["cookie"].as_str(), Some("a=1"));

    // Another site's page cannot act with the session.
    for (origin, status) in [("https://evil.test", 403), ("https://app.test", 200)] {
        let response = browser
            .send(
                reqwest::Method::POST,
                "/transfer",
                &[("cookie", &session), ("origin", origin)],
            )
            .await;
        assert_eq!(response.status(), status, "{origin}");
    }
    let response = browser
        .get(
            "/ws",
            &[
                ("cookie", &session),
                ("origin", "https://evil.test"),
                ("connection", "upgrade"),
                ("upgrade", "websocket"),
            ],
        )
        .await;
    assert_eq!(response.status(), 403);

    // A forged cookie is no session.
    let forged = format!("{}x", session);
    assert_eq!(
        browser.get("/api", &[("cookie", &forged)]).await.status(),
        401
    );

    // Signing out ends the session, wherever a copy of the cookie is.
    let response = browser
        .send(
            reqwest::Method::POST,
            "/.wafi/sso/logout",
            &[("cookie", &session), ("origin", "https://app.test")],
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        browser.get("/api", &[("cookie", &session)]).await.status(),
        401
    );
    assert_eq!(
        browser
            .get("/page", &[("cookie", &session), ("accept", "text/html")])
            .await
            .status(),
        302
    );
}
