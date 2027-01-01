//! The admin listener over TLS (`[admin_tls]`), reached by the gateway's own
//! client, with and without a required client certificate.

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use wafi_auth::keys::KeyStore;
use wafi_common::scratch::Scratch;
use wafi_core::App;
use wafi_core::admin_tls::AdminTls;
use wafi_core::config::Config;
use wafi_gateway::{Settings, build_parts};

const TOKEN: &str = "admin-tls-test-token-0123456789";

struct Admin {
    app: Arc<App>,
    config: Config,
}

/// A gateway's admin listener on loopback with `admin_tls`.
async fn start(dir: &std::path::Path, admin_tls: AdminTls) -> Admin {
    let token_file = dir.join("admin.token");
    std::fs::write(&token_file, TOKEN).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config {
        admin_listen: listener.local_addr().unwrap(),
        admin_token_file: token_file,
        admin_tls: Some(admin_tls),
        ..Config::default()
    };
    let mut settings = Settings::new(config.clone(), KeyStore::from_entries(Vec::new()));
    settings.admin_token = TOKEN.into();
    let running = build_parts(settings).unwrap();
    let app = running.gateway.app.clone();
    let acceptor = wafi_core::admin_tls::acceptor(&app).unwrap().unwrap();
    let router = wafi_core::admin_router(running.gateway.clone());
    let accept = move |tcp| acceptor.accept(tcp);
    tokio::spawn(wafi_http::router::serve_accepted(
        listener,
        router,
        accept,
        std::future::pending(),
    ));
    Admin { app, config }
}

/// `GET /metrics` with the admin token, as `config`'s own commands would.
async fn metrics(config: &Config) -> Result<String, String> {
    let (client, base) =
        wafi_core::admin_tls::client(config, wafi_http::client::Client::builder().no_proxy())
            .unwrap();
    let response = client
        .get(format!("{base}/metrics"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(response.status(), 200);
    response.text().await.map_err(|e| e.to_string())
}

fn write(dir: &std::path::Path, name: &str, pem: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, pem).unwrap();
    path
}

fn admin_tls(dir: &std::path::Path, name: &str) -> AdminTls {
    let own = rcgen::generate_simple_self_signed(vec!["admin.test".to_string()]).unwrap();
    AdminTls {
        cert_file: write(dir, &format!("{name}.pem"), &own.cert.pem()),
        key_file: write(
            dir,
            &format!("{name}.key"),
            &own.signing_key.serialize_pem(),
        ),
        client_ca_file: None,
        client_cert_file: None,
        client_key_file: None,
    }
}

#[tokio::test]
async fn the_admin_api_is_served_over_tls_to_clients_that_pin_its_certificate() {
    let dir = Scratch::dir("wafi-admin-tls");
    std::fs::create_dir_all(&*dir).unwrap();
    let admin = start(&dir, admin_tls(&dir, "admin")).await;

    let text = metrics(&admin.config).await.unwrap();
    assert!(
        text.contains(
            r#"wafi_gateway_tls_certificate_expiry_seconds{name="admin.test",source="admin"}"#
        ),
        "{text}"
    );
    // Plain HTTP gets no answer.
    let plain = format!("http://{}/metrics", admin.config.admin_listen);
    assert!(
        wafi_http::client::Client::new()
            .get(plain)
            .send()
            .await
            .is_err()
    );
    // A client expecting another certificate refuses this one.
    let mut other = admin.config.clone();
    other.admin_tls = Some(admin_tls(&dir, "other"));
    assert!(metrics(&other).await.is_err());
    drop(admin.app);
}

#[tokio::test]
async fn a_client_certificate_is_required_with_client_ca_file() {
    let dir = Scratch::dir("wafi-admin-mtls");
    std::fs::create_dir_all(&*dir).unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);
    let mut client = CertificateParams::new(vec!["operator".to_string()]).unwrap();
    client.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = KeyPair::generate().unwrap();
    let client_pem = client.signed_by(&client_key, &issuer).unwrap().pem();

    let tls = AdminTls {
        client_ca_file: Some(write(&dir, "ca.pem", &ca_pem)),
        client_cert_file: Some(write(&dir, "client.pem", &client_pem)),
        client_key_file: Some(write(&dir, "client.key", &client_key.serialize_pem())),
        ..admin_tls(&dir, "admin")
    };
    let admin = start(&dir, tls.clone()).await;
    assert!(metrics(&admin.config).await.is_ok());

    let mut without = admin.config.clone();
    without.admin_tls = Some(AdminTls {
        client_cert_file: None,
        client_key_file: None,
        ..tls
    });
    assert!(metrics(&without).await.is_err());
    drop(admin.app);
}
