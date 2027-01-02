//! The auth module as the gateway runs it: the `keys` command that
//! creates, revokes and re-enables API keys in the keys file, and the admin
//! route that reloads the file, so a revoked key stops working at once and
//! a broken file never takes the keys in service down.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;

use wafi_auth::config::AuthConfig;
use wafi_auth::keys::{KeyFile, KeyStore, new_key};
use wafi_auth::{Auth, MODULE};
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::{Extension, Module};
use wafi_http::Body;
use wafi_http_types::Request;

async fn keys(file: &std::path::Path, args: &[&str]) -> anyhow::Result<()> {
    let command = MODULE.command().expect("the keys command");
    let mut argv = vec!["--file".to_string(), file.display().to_string()];
    argv.extend(args.iter().map(|a| a.to_string()));
    let matches = command
        .try_parse_from(argv)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    MODULE.run_command(&matches).await
}

#[tokio::test]
async fn the_keys_command_creates_revokes_and_enables() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-keys-cli");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("keys.json");
    keys(
        &file,
        &["create", "--name", "batch", "--rpm", "5", "--models", "a,b"],
    )
    .await
    .unwrap();
    keys(&file, &["create", "--name", "web"]).await.unwrap();
    let created = KeyFile::read(&file).unwrap().keys;
    assert_eq!(created.len(), 2);
    let batch = &created[0];
    assert_eq!(
        (batch.name.as_str(), batch.rpm, batch.enabled),
        ("batch", 5, true)
    );
    assert_eq!(
        batch.models.as_deref(),
        Some(&["a".to_string(), "b".to_string()][..])
    );
    assert_eq!(created[1].models, None, "no --models: every model");
    assert_eq!(
        batch.hash.len(),
        64,
        "only the SHA-256 of the secret is kept"
    );
    // The file holds credentials' hashes: not world-readable.
    let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o007, 0, "keys file mode {mode:o}");

    // A key added with its secret known to the test: revoking it in the
    // file revokes it in a store that reads the file.
    let (entry, secret) = new_key("probe", 60, 1000, 4, None);
    let mut file_keys = KeyFile::read(&file).unwrap();
    file_keys.keys.push(entry.clone());
    file_keys.write(&file).unwrap();
    assert!(
        KeyStore::open(file.clone())
            .unwrap()
            .authenticate(&secret)
            .is_some()
    );
    keys(&file, &["revoke", &entry.id]).await.unwrap();
    assert!(
        KeyStore::open(file.clone())
            .unwrap()
            .authenticate(&secret)
            .is_none()
    );
    keys(&file, &["enable", &entry.id]).await.unwrap();
    assert!(
        KeyStore::open(file.clone())
            .unwrap()
            .authenticate(&secret)
            .is_some()
    );

    // An unknown ID changes nothing.
    let before = std::fs::read(&file).unwrap();
    assert!(keys(&file, &["revoke", "k_nope"]).await.is_err());
    assert_eq!(std::fs::read(&file).unwrap(), before);
    keys(&file, &["list"]).await.unwrap();
    // Bad numbers and missing arguments are usage errors, not keys.
    assert!(
        keys(&file, &["create", "--name", "x", "--rpm", "-1"])
            .await
            .is_err()
    );
    assert!(keys(&file, &["create"]).await.is_err());
    assert!(keys(&file, &["revoke"]).await.is_err());
    assert_eq!(std::fs::read(&file).unwrap(), before);
    // A keys file that is not JSON is not overwritten by a new key.
    std::fs::write(&file, "{ not json").unwrap();
    assert!(keys(&file, &["create", "--name", "x"]).await.is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{ not json");
}

#[tokio::test]
async fn the_reload_route_keeps_the_keys_when_the_file_is_broken() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-reload");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("keys.json");
    let (entry, secret) = new_key("svc", 60, 1000, 4, None);
    KeyFile {
        keys: vec![entry.clone()],
    }
    .write(&file)
    .unwrap();
    let config: Config = toml::from_str("admin_token_file = \"/dev/null\"").unwrap();
    let app = App::new(config, "admin-test-secret".into()).unwrap();
    let store = KeyStore::open(file.clone()).unwrap();
    let auth = Auth::new(app, AuthConfig::default(), store.clone(), HashMap::new()).unwrap();
    let routes = auth.admin_routes().unwrap();
    let reload = || {
        let routes = routes.clone();
        async move {
            routes
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/v1/keys/reload")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .status()
                .as_u16()
        }
    };
    std::fs::write(&file, "{\"keys\": [").unwrap();
    assert_eq!(reload().await, 500);
    assert!(
        store.authenticate(&secret).is_some(),
        "a broken file keeps the keys"
    );
    let mut revoked = entry;
    revoked.enabled = false;
    KeyFile {
        keys: vec![revoked],
    }
    .write(&file)
    .unwrap();
    assert_eq!(reload().await, 204);
    assert!(store.authenticate(&secret).is_none(), "revoked at once");
}

#[test]
fn the_module_checks_and_describes_its_settings() {
    let dir = wafi_common::scratch::Scratch::dir("wafi-auth-module");
    std::fs::create_dir_all(&dir).unwrap();
    let (entry, _) = new_key("svc", 60, 1000, 4, None);
    let (mut off, _) = new_key("off", 60, 1000, 4, None);
    off.enabled = false;
    KeyFile {
        keys: vec![entry, off],
    }
    .write(&dir.join("keys.json"))
    .unwrap();
    std::fs::write(dir.join("secret"), "s").unwrap();
    let text = format!(
        r#"
admin_token_file = "/dev/null"
keys_file = "{d}/keys.json"
[entra]
tenants = ["t1"]
audiences = ["api://x"]
[[oauth]]
name = "okta"
issuer = "https://example.okta.com"
introspection = {{ url = "https://example.okta.com/introspect", client_id = "c", client_secret_file = "{d}/secret" }}
audiences = ["api://wafi"]
[[oauth]]
name = "opaque"
introspection = {{ url = "https://idp.example.com/introspect", client_id = "c", client_secret_file = "{d}/secret" }}
required_scopes = ["s"]
"#,
        d = dir.display()
    );
    // Configuration loading sets the module's keys aside for it.
    wafi_core::ext::install(wafi_core::ext::Product {
        name: "wafi-auth-test",
        about: "the auth module alone",
        modules: vec![&MODULE],
        default_kind: wafi_core::config::SiteKind::PROXY,
        implicit_site: false,
    });
    let config = Config::parse(&text).unwrap();
    MODULE.validate(&config).unwrap();
    let policy = wafi_core::security::policy::Policy::default();
    let lines = MODULE.check(&config, &policy).unwrap();
    let all = lines.join("\n");
    assert!(all.contains("entra: tenants t1"), "{all}");
    assert!(
        all.contains("oauth okta: JWTs from https://example.okta.com, opaque tokens via"),
        "{all}"
    );
    assert!(
        all.contains("oauth opaque: opaque tokens via https://idp.example.com/introspect"),
        "{all}"
    );
    assert!(all.contains("api keys: 1 enabled"), "{all}");
    // And refuses what would accept tokens it should not.
    let bad = text.replace("audiences = [\"api://wafi\"]", "");
    assert!(MODULE.validate(&Config::parse(&bad).unwrap()).is_err());
    // [sites.auth] belongs on proxy and static sites, naming known
    // providers and accepting some credential.
    let site = |auth: &str| {
        format!(
            "{text}[[sites]]\nname = \"a\"\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://127.0.0.1:1\"]\nauth = {auth}\n"
        )
    };
    // A site taking two introspecting providers is warned about while one
    // has no token_prefix, as its tokens may reach the other.
    let warnings = |text: &str| -> Vec<String> {
        MODULE
            .check(&Config::parse(text).unwrap(), &policy)
            .unwrap()
            .into_iter()
            .filter(|l| l.starts_with("warning:"))
            .collect()
    };
    let both = site("{ oauth = [\"okta\", \"opaque\"] }");
    let found = warnings(&both);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("site a: oauth okta, opaque"), "{found:?}");
    assert!(warnings(&site("{ oauth = [\"okta\"] }")).is_empty());
    let prefix = |text: &str, url: &str, prefix: &str| {
        text.replace(
            &format!("url = \"{url}\", "),
            &format!("url = \"{url}\", token_prefix = \"{prefix}\", "),
        )
    };
    let one = prefix(&both, "https://example.okta.com/introspect", "ok_");
    assert!(warnings(&one)[0].contains("oauth opaque has no"), "{one}");
    let all = prefix(&one, "https://idp.example.com/introspect", "op_");
    assert!(warnings(&all).is_empty());
    // A provider named as the gateway names other callers.
    for name in ["fwd", "cert", "sso"] {
        let renamed = text.replace("name = \"okta\"", &format!("name = \"{name}\""));
        let found = warnings(&renamed);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(&format!("warning: oauth {name}:")),
            "{found:?}"
        );
        assert!(MODULE.validate(&Config::parse(&renamed).unwrap()).is_ok());
    }
    assert!(
        MODULE
            .validate(&Config::parse(&site("{ oauth = [\"okta\"] }")).unwrap())
            .is_ok()
    );
    for bad in [
        "{ oauth = [\"nope\"] }",
        "{ api_keys = false, oauth = [] }",
        "{ exclude_paths = [\"/\"] }",
        "{ exclude_paths = [\"relative\"] }",
    ] {
        assert!(
            MODULE
                .validate(&Config::parse(&site(bad)).unwrap())
                .is_err(),
            "{bad}"
        );
    }
}
