//! TCP proxies (`[[tcp]]`) through real sockets: relaying with half-close,
//! failover, PROXY protocol, bans, the allow list, connection caps, idle
//! connections, TLS passed through by name and TLS terminated.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_core::App;
use wafi_core::config::{Config, TcpProxy, Tls};
use wafi_core::ext::Gateway;

/// Reads until the client closes its side, then answers `echo:<data>`.
async fn echo_upstream(connections: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut data = Vec::new();
                let _ = socket.read_to_end(&mut data).await;
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&data);
                let _ = socket.write_all(&out).await;
            });
        }
    });
    addr
}

fn dead_address() -> SocketAddr {
    wafi_http::testing::refusing_addr()
}

/// A gateway serving one TCP proxy on a free port.
pub(crate) async fn proxy(
    tcp: &str,
    customize: impl FnOnce(&mut Config),
) -> (SocketAddr, Arc<Gateway>) {
    let tcp: TcpProxy =
        toml::from_str(&format!("name = \"t\"\nlisten = \"127.0.0.1:0\"\n{tcp}")).unwrap();
    let mut config = Config {
        tcp: vec![tcp.clone()],
        ..Config::default()
    };
    customize(&mut config);
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    let tls = wafi_core::edge::tls_config(&app).unwrap().map(|t| t.config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(wafi_core::tcp::serve(
        gw.clone(),
        tcp,
        listener,
        tls,
        stopped,
    ));
    (addr, gw)
}

async fn exchange(addr: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(data).await.unwrap();
    socket.shutdown().await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn relays_with_half_close_and_fails_over() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let (addr, gw) = proxy(
        &format!("upstreams = [\"{}\", \"{up}\"]", dead_address()),
        |_| {},
    )
    .await;
    for _ in 0..3 {
        assert_eq!(exchange(addr, b"hello").await, b"echo:hello");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    let metrics = gw.render_metrics();
    assert!(
        metrics
            .contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"completed\"} 3"),
        "{metrics}"
    );
    assert!(
        metrics.contains("wafi_gateway_tcp_bytes_total{direction=\"upstream\",listener=\"t\"} 15")
    );
}

#[tokio::test]
async fn tells_upstreams_the_client_with_proxy_protocol() {
    // Answers the client address of the PROXY v2 header it gets.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 28];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        let ip = std::net::Ipv4Addr::new(header[16], header[17], header[18], header[19]);
        let port = u16::from_be_bytes([header[24], header[25]]);
        socket
            .write_all(format!("{ip}:{port}").as_bytes())
            .await
            .unwrap();
    });
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nproxy_protocol = true"),
        |_| {},
    )
    .await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let client = socket.local_addr().unwrap();
    let mut out = String::new();
    socket.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, client.to_string());
}

#[tokio::test]
async fn refuses_banned_unlisted_and_excess_clients() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;

    // Not on the allow list.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nallow = [\"10.0.0.0/8\"]"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"");

    // Banned (as for HTTP).
    let (addr, gw) = proxy(&format!("upstreams = [\"{up}\"]"), |_| {}).await;
    gw.app
        .security
        .state
        .ban("127.0.0.1".parse().unwrap(), 60, "test")
        .await;
    assert_eq!(exchange(addr, b"x").await, b"");
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "no upstream connection"
    );

    // One connection per client.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nmax_connections_per_ip = 1"),
        |_| {},
    )
    .await;
    let first = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(exchange(addr, b"x").await, b"", "second connection refused");
    drop(first);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(exchange(addr, b"x").await, b"echo:x");
}

#[tokio::test]
async fn closes_idle_connections() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections).await;
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nidle_timeout_secs = 1"),
        |_| {},
    )
    .await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf))
        .await
        .expect("closed before the test's own timeout")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(started.elapsed() >= Duration::from_millis(900));
}

pub(crate) fn cert(names: &[&str]) -> (String, String) {
    let cert =
        rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
            .unwrap();
    (cert.cert.pem(), cert.signing_key.serialize_pem())
}

/// A TLS server (certificate for `names`) answering `name` to anyone.
async fn tls_upstream(name: &'static str, names: &[&str]) -> (SocketAddr, String) {
    let (cert_pem, key_pem) = cert(names);
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::pem::PemObject::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key: rustls::pki_types::PrivateKeyDer<'static> =
        rustls::pki_types::pem::PemObject::from_pem_slice(key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    let _ = tls.write_all(name.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (addr, cert_pem)
}

async fn tls_read(addr: SocketAddr, name: &str, roots: &[&str], send: &[u8]) -> Option<String> {
    let mut store = rustls::RootCertStore::empty();
    for pem in roots {
        for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(pem.as_bytes()) {
            store.add(cert.unwrap()).unwrap();
        }
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let socket = TcpStream::connect(addr).await.ok()?;
    let mut tls = connector
        .connect(name.to_string().try_into().unwrap(), socket)
        .await
        .ok()?;
    if !send.is_empty() {
        tls.write_all(send).await.ok()?;
        tls.shutdown().await.ok()?;
    }
    let mut out = String::new();
    tls.read_to_string(&mut out).await.ok()?;
    Some(out)
}

#[tokio::test]
async fn passes_tls_through_by_name() {
    let (a, a_cert) = tls_upstream("a.example.com", &["a.example.com"]).await;
    let (b, b_cert) = tls_upstream("b", &["b.example.com", "x.example.org"]).await;
    let (addr, _gw) = proxy(
        &format!(
            "tls = \"passthrough\"\n[routes]\n\"a.example.com\" = [\"{a}\"]\n\"*.example.org\" = [\"{b}\"]\n"
        ),
        |_| {},
    )
    .await;
    // End to end with each upstream's own certificate: the gateway never
    // decrypts.
    let roots = [a_cert.as_str(), b_cert.as_str()];
    assert_eq!(
        tls_read(addr, "a.example.com", &roots, b"")
            .await
            .as_deref(),
        Some("a.example.com")
    );
    // A wildcard route.
    assert_eq!(
        tls_read(addr, "x.example.org", &roots, b"")
            .await
            .as_deref(),
        Some("b")
    );
    // No route, no default: refused.
    assert_eq!(tls_read(addr, "c.example.net", &roots, b"").await, None);
}

#[tokio::test]
async fn terminates_tls() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-tcp");
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_pem, key_pem) = cert(&["tls.example.com"]);
    let (cert_file, key_file): (PathBuf, PathBuf) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_file, &cert_pem).unwrap();
    std::fs::write(&key_file, &key_pem).unwrap();
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\ntls = \"terminate\""),
        |c| {
            c.tls = Some(Tls::Files {
                cert_file: cert_file.clone(),
                key_file: key_file.clone(),
                certificates: Vec::new(),
            });
        },
    )
    .await;
    assert_eq!(
        tls_read(addr, "tls.example.com", &[&cert_pem], b"plain inside")
            .await
            .as_deref(),
        Some("echo:plain inside")
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn presents_client_certificates_to_upstreams() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    // A private CA; the upstream's certificate (for 127.0.0.1) and the
    // gateway's client certificate signed by it.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let (server_cert, server_key) = leaf("127.0.0.1", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf("gateway", ExtendedKeyUsagePurpose::ClientAuth);
    let dir = wafi_common::scratch::Scratch::dir("wafi-tcp-mtls");
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };
    let (ca_file, cert_file, key_file) = (
        file("ca.pem", &ca.pem()),
        file("client.pem", &client_cert),
        file("client.key", &client_key),
    );

    // The upstream answers "mtls" to clients with a certificate of the CA.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(server_cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    let _ = tls.write_all(b"mtls").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let (addr, _gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nupstream_tls = {{ cert_file = \"{cert_file}\", key_file = \"{key_file}\", ca_file = \"{ca_file}\" }}"
        ),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"mtls");
    // Without the client certificate the upstream refuses the handshake.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nupstream_tls = {{ ca_file = \"{ca_file}\" }}"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"");
    // Plain `upstream_tls = true` checks against the system's roots: the
    // private CA is not among them.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nupstream_tls = true"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn requires_client_certificates_when_terminating() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let dir = wafi_common::scratch::Scratch::dir("wafi-tcp-client-certs");
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let (server_cert, server_key) = leaf("db.example.com", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf("app", ExtendedKeyUsagePurpose::ClientAuth);
    let file = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path
    };
    let (cert_file, key_file, ca_file) = (
        file("server.pem", &server_cert),
        file("server.key", &server_key),
        file("ca.pem", &ca.pem()),
    );

    let tcp: TcpProxy = toml::from_str(&format!(
        "name = \"t\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"{up}\"]\ntls = \"terminate\"\nrequire_client_cert = true"
    ))
    .unwrap();
    let config = Config {
        tcp: vec![tcp.clone()],
        tls: Some(Tls::Files {
            cert_file,
            key_file,
            certificates: Vec::new(),
        }),
        client_certs: Some(wafi_core::config::ClientCerts {
            ca_file: ca_file.clone(),
            crl_files: vec![],
        }),
        ..Config::default()
    };
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    // As the gateway does: the configuration that asks for certificates.
    let tls = wafi_core::edge::tls_config(&app)
        .unwrap()
        .and_then(|t| t.client_auth)
        .map(|a| a.config);
    assert!(tls.is_some());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(wafi_core::tcp::serve(gw, tcp, listener, tls, stopped));

    let connect = |identity: bool| {
        let (ca, cert, key) = (ca.pem(), client_cert.clone(), client_key.clone());
        async move {
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls::pki_types::pem::PemObject::pem_slice_iter(ca.as_bytes()) {
                roots.add(c.unwrap()).unwrap();
            }
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let config = if identity {
                let chain = rustls::pki_types::pem::PemObject::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let key =
                    rustls::pki_types::pem::PemObject::from_pem_slice(key.as_bytes()).unwrap();
                builder.with_client_auth_cert(chain, key).unwrap()
            } else {
                builder.with_no_client_auth()
            };
            let tcp = TcpStream::connect(addr).await.ok()?;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect("db.example.com".try_into().unwrap(), tcp)
                .await
                .ok()?;
            tls.write_all(b"hi").await.ok()?;
            tls.shutdown().await.ok()?;
            let mut out = String::new();
            tokio::time::timeout(Duration::from_secs(5), tls.read_to_string(&mut out))
                .await
                .ok()?
                .ok()?;
            Some(out)
        }
    };
    assert_eq!(connect(true).await.as_deref(), Some("echo:hi"));
    assert_eq!(
        connect(false).await.unwrap_or_default(),
        "",
        "no certificate, no relay"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn accepts_inbound_proxy_protocol_v1_v2_and_blocks_untrusted_peers() {
    // 1. Trusted proxy sending PROXY v1 -> real client IP passes allowlist AND
    //    is forwarded to upstream in outbound PROXY v2.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 28];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        let ip = std::net::Ipv4Addr::new(header[16], header[17], header[18], header[19]);
        let port = u16::from_be_bytes([header[24], header[25]]);
        let mut payload = Vec::new();
        let _ = socket.read_to_end(&mut payload).await;
        let reply = format!("{ip}:{port}:{}", String::from_utf8_lossy(&payload));
        let _ = socket.write_all(reply.as_bytes()).await;
    });

    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\naccept_proxy_protocol = true\nproxy_protocol = true\nallow = [\"203.0.113.0/24\"]"
        ),
        |c| {
            c.edge.trusted_proxies = vec!["127.0.0.0/8".into()];
        },
    )
    .await;

    let mut sock = TcpStream::connect(addr).await.unwrap();
    // Write PROXY v1 header + payload in one single TCP write to prove zero over-read.
    sock.write_all(b"PROXY TCP4 203.0.113.7 10.0.0.1 54321 443\r\nhello")
        .await
        .unwrap();
    sock.shutdown().await.unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "203.0.113.7:54321:hello");

    // 2. Trusted proxy sending PROXY v2 before TLS passthrough SNI routing.
    let (tls_up, tls_cert) = tls_upstream("proxied-sni", &["sni.example.com"]).await;
    let (passthru_addr, _gw2) = proxy(
        &format!(
            "accept_proxy_protocol = true\ntls = \"passthrough\"\nallow = [\"198.51.100.0/24\"]\n[routes]\n\"sni.example.com\" = [\"{tls_up}\"]"
        ),
        |c| {
            c.edge.trusted_proxies = vec!["127.0.0.0/8".into()];
        },
    )
    .await;

    let mut store = rustls::RootCertStore::empty();
    for c in rustls::pki_types::pem::PemObject::pem_slice_iter(tls_cert.as_bytes()) {
        store.add(c.unwrap()).unwrap();
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    let mut raw = TcpStream::connect(passthru_addr).await.unwrap();
    let mut v2 = Vec::with_capacity(28);
    v2.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    v2.push(0x21);
    v2.push(0x11);
    v2.extend_from_slice(&12u16.to_be_bytes());
    v2.extend_from_slice(&[198, 51, 100, 9]);
    v2.extend_from_slice(&[10, 0, 0, 1]);
    v2.extend_from_slice(&40000u16.to_be_bytes());
    v2.extend_from_slice(&443u16.to_be_bytes());
    raw.write_all(&v2).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect("sni.example.com".try_into().unwrap(), raw)
        .await
        .expect("TLS handshake after PROXY v2 header must succeed without over-read");
    let mut reply = String::new();
    tls.read_to_string(&mut reply).await.unwrap();
    assert_eq!(reply, "proxied-sni");

    // 3. Untrusted peer attempting PROXY protocol must be rejected.
    let (untrusted_addr, gw3) = proxy(
        &format!("upstreams = [\"{up}\"]\naccept_proxy_protocol = true"),
        |c| {
            c.edge.trusted_proxies = vec!["10.0.0.0/8".into()];
        },
    )
    .await;
    assert_eq!(
        exchange(
            untrusted_addr,
            b"PROXY TCP4 203.0.113.7 10.0.0.1 54321 443\r\nhi"
        )
        .await,
        b""
    );
    let m = gw3.render_metrics();
    assert!(
        m.contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"untrusted_proxy_protocol\"} 1"),
        "{m}"
    );
    let _ = gw;
}

#[tokio::test]
async fn least_conn_and_upstream_bulkhead_spillover_and_saturation() {
    async fn tagged_hold_upstream(tag: &'static [u8]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = s.write_all(tag).await;
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    let up_a = tagged_hold_upstream(b"A").await;
    let up_b = tagged_hold_upstream(b"B").await;
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up_a}\", \"{up_b}\"]\nlb = \"least_conn\"\nmax_upstream_connections = 1"
        ),
        |_| {},
    )
    .await;

    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let mut b1 = [0u8; 1];
    c1.read_exact(&mut b1).await.unwrap();

    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let mut b2 = [0u8; 1];
    c2.read_exact(&mut b2).await.unwrap();
    assert_ne!(b1, b2, "least_conn + bulkhead=1 must spread across A and B");

    // 3rd concurrent connection: both upstreams are at max_upstream_connections = 1.
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    let mut b3 = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), c3.read(&mut b3))
            .await
            .unwrap()
            .unwrap_or(0),
        0,
        "3rd connection must be rejected as upstream_saturated"
    );
    let m = gw.render_metrics();
    assert!(
        m.contains(
            "wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"upstream_saturated\"} 1"
        ),
        "{m}"
    );

    // Release c1 -> permit freed, next connection succeeds immediately.
    drop(c1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut c4 = TcpStream::connect(addr).await.unwrap();
    let mut b4 = [0u8; 1];
    c4.read_exact(&mut b4).await.unwrap();
    assert_eq!(b4, b1);
    drop(c2);
    drop(c4);
}

#[tokio::test]
async fn passive_circuit_breaker_ejects_dead_upstream_and_fails_over() {
    let connections = Arc::new(AtomicUsize::new(0));
    let live = echo_upstream(connections.clone()).await;
    let dead = dead_address();
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{dead}\", \"{live}\"]\nlb = \"round_robin\"\ncircuit_consecutive_failures = 2\ncircuit_open_ms = 60000"
        ),
        |_| {},
    )
    .await;

    for i in 0..6 {
        assert_eq!(
            exchange(addr, format!("msg-{i}").as_bytes()).await,
            format!("echo:msg-{i}").as_bytes()
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 6);
    let m = gw.render_metrics();
    assert!(
        m.contains(&format!(
            "wafi_gateway_tcp_upstream_trips_total{{listener=\"t\",upstream=\"{dead}\"}} 1"
        )),
        "expected dead upstream circuit to trip exactly once:\n{m}"
    );
}

#[tokio::test]
async fn full_duplex_concurrent_blast_does_not_deadlock() {
    const TOTAL: usize = 1024 * 1024; // 1 MiB simultaneously in both directions
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    let up_recv_ok = Arc::new(AtomicUsize::new(0));
    let up_recv_ok_clone = up_recv_ok.clone();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (mut r, mut w) = socket.into_split();
        let writer = tokio::spawn(async move {
            let chunk = vec![0xABu8; 32 * 1024];
            let mut left = TOTAL;
            while left > 0 {
                let n = left.min(chunk.len());
                w.write_all(&chunk[..n]).await.unwrap();
                left -= n;
            }
            w.shutdown().await.unwrap();
        });
        let mut received = 0usize;
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|&b| b == 0x55));
            received += n;
        }
        writer.await.unwrap();
        up_recv_ok_clone.store(received, Ordering::SeqCst);
    });

    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nwrite_timeout_ms = 5000\nidle_timeout_secs = 10"),
        |_| {},
    )
    .await;

    let socket = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = socket.into_split();
    let client_writer = tokio::spawn(async move {
        let chunk = vec![0x55u8; 32 * 1024];
        let mut left = TOTAL;
        while left > 0 {
            let n = left.min(chunk.len());
            w.write_all(&chunk[..n]).await.unwrap();
            left -= n;
        }
        w.shutdown().await.unwrap();
    });

    let client_received = tokio::time::timeout(Duration::from_secs(10), async {
        let mut total = 0usize;
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|&b| b == 0xAB));
            total += n;
        }
        total
    })
    .await
    .expect("concurrent 1 MiB full-duplex blast must not deadlock");
    client_writer.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(client_received, TOTAL);
    assert_eq!(up_recv_ok.load(Ordering::SeqCst), TOTAL);
}

#[tokio::test]
async fn enforces_max_session_l4_rate_limit_and_fd_budget() {
    // 1. max_session_secs cuts off an actively trickling session.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trickle_up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                while s.write_all(b".").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }
    });
    let (addr, gw) = proxy(
        &format!("upstreams = [\"{trickle_up}\"]\nidle_timeout_secs = 30\nmax_session_secs = 1"),
        |_| {},
    )
    .await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(4), async {
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await
    .expect("max_session_secs must abort trickling session");
    assert!(started.elapsed() >= Duration::from_millis(900));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let m = gw.render_metrics();
    assert!(
        m.contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"max_session\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("wafi_gateway_tcp_session_duration_seconds_count{listener=\"t\"} 1"),
        "{m}"
    );

    // 2. connections_per_minute_per_ip enforces L4 connection rate limit.
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let (rl_addr, rl_gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nconnections_per_minute_per_ip = 2"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(rl_addr, b"1").await, b"echo:1");
    assert_eq!(exchange(rl_addr, b"2").await, b"echo:2");
    assert_eq!(exchange(rl_addr, b"3").await, b"");
    let rl_m = rl_gw.render_metrics();
    assert!(
        rl_m.contains(
            "wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"rate_limited\"} 1"
        ),
        "{rl_m}"
    );

    // 3. Global edge.max_open_fds = 2 admits 1 TCP session (cost=2 FDs),
    //    rejects a concurrent 2nd session with fd_limit, then admits once freed.
    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_up = hold_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = hold_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(b"R").await;
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });
    let (fd_addr, fd_gw) = proxy(&format!("upstreams = [\"{hold_up}\"]"), |c| {
        c.edge.max_open_fds = 2;
    })
    .await;
    let mut held = TcpStream::connect(fd_addr).await.unwrap();
    let mut b = [0u8; 1];
    held.read_exact(&mut b).await.unwrap();
    assert_eq!(exchange(fd_addr, b"x").await, b"");
    let fd_m = fd_gw.render_metrics();
    assert!(
        fd_m.contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"fd_limit\"} 1"),
        "{fd_m}"
    );
    assert!(
        fd_m.contains("wafi_gateway_fd_rejected_total{listener=\"t\"} 1"),
        "{fd_m}"
    );
    drop(held);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut recovered = TcpStream::connect(fd_addr).await.unwrap();
    recovered.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"R");
}

/// Answers `PING` health checks with `+PONG` while `well` is set (`-ERR`
/// otherwise) and clients with `tag`. With `proxied`, checks must begin with
/// a PROXY v2 `LOCAL` header.
async fn checked_upstream(
    tag: &'static [u8],
    well: Arc<std::sync::atomic::AtomicBool>,
    proxied: bool,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let well = well.clone();
            tokio::spawn(async move {
                if proxied {
                    let mut header = [0u8; 16];
                    socket.read_exact(&mut header).await.unwrap();
                    if header[12] == 0x21 {
                        // A client's connection: skip its addresses.
                        let mut addresses = [0u8; 12];
                        socket.read_exact(&mut addresses).await.unwrap();
                    } else {
                        assert_eq!(&header[12..], [0x20, 0, 0, 0]);
                    }
                }
                let mut data = [0u8; 6];
                if socket.read_exact(&mut data).await.is_err() {
                    return;
                }
                let reply: &[u8] = match &data {
                    b"PING\r\n" if well.load(Ordering::SeqCst) => b"+PONG\r\n",
                    b"PING\r\n" => b"-ERR\r\n",
                    _ => tag,
                };
                let _ = socket.write_all(reply).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn health_checks_take_out_and_bring_back_upstreams() {
    use std::sync::atomic::AtomicBool;
    for proxied in [false, true] {
        let first_well = Arc::new(AtomicBool::new(false));
        let first = checked_upstream(b"first", first_well.clone(), proxied).await;
        let second = checked_upstream(b"second", Arc::new(AtomicBool::new(true)), proxied).await;
        let (addr, gw) = proxy(
            &format!(
                "upstreams = [\"{first}\", \"{second}\"]\nlb = \"first\"\nproxy_protocol = {proxied}\n\
                 [health_check]\ninterval_secs = 1\ntimeout_ms = 500\nfails = 1\npasses = 1\n\
                 send = \"PING\\r\\n\"\nexpect = \"+PONG\""
            ),
            |_| {},
        )
        .await;
        let wait_for = async |tag: &[u8]| {
            for _ in 0..80 {
                if exchange(addr, b"hello\n").await == tag {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        };
        assert!(wait_for(b"second").await, "the failing upstream is skipped");
        let metrics = gw.render_metrics();
        assert!(
            metrics.contains(&format!(
                "wafi_gateway_tcp_upstream_healthy{{listener=\"t\",upstream=\"{first}\"}} 0"
            )),
            "{metrics}"
        );
        first_well.store(true, Ordering::SeqCst);
        assert!(wait_for(b"first").await, "the recovered upstream is back");
    }
}

#[tokio::test]
async fn mongodb_and_mqtt_refusals_never_reach_the_upstream() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    // {find: "c", filter: {$where: "1"}}
    let mut filter = vec![0; 4];
    filter.extend_from_slice(b"\x02$where\0\x02\0\0\x001\0\0");
    let len = filter.len() as i32;
    filter[..4].copy_from_slice(&len.to_le_bytes());
    let mut doc = vec![0; 4];
    doc.extend_from_slice(b"\x02find\0\x02\0\0\0c\0\x03filter\0");
    doc.extend_from_slice(&filter);
    doc.push(0);
    let len = doc.len() as i32;
    doc[..4].copy_from_slice(&len.to_le_bytes());
    let mut message = Vec::new();
    for word in [(21 + doc.len()) as i32, 5, 0, 2013, 0] {
        message.extend_from_slice(&word.to_le_bytes());
    }
    message.push(0);
    message.extend_from_slice(&doc);
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nprotocol = \"mongodb\""),
        |_| {},
    )
    .await;
    let reply = exchange(addr, &message).await;
    let text = String::from_utf8_lossy(&reply);
    assert!(text.contains("server-side JavaScript"), "{text}");
    assert!(!text.contains("$where"), "the upstream saw it: {text}");

    // CONNECT as a user who is not allowed.
    let connect = b"\x10\x13\0\x04MQTT\x04\x82\0\x3c\0\x01c\0\x04evil";
    let (addr, _gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nprotocol = \"mqtt\"\n[protocol_policy]\nallowed_users = [\"sensor\"]"
        ),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, connect).await, [0x20, 2, 0, 5]);
}

/// A security policy file of this test alone.
fn policy_file(name: &str, policy: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("wafi-l4-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, policy).unwrap();
    path
}

#[tokio::test]
async fn refusals_are_audited_and_count_toward_the_automatic_ban() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let policy = policy_file(
        "refusals",
        "[auto_ban]\nthreshold = 3\nwindow_secs = 60\nban_secs = 60\n[reputation]\n",
    );
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nprotocol = \"mqtt\"\n[protocol_policy]\nallowed_users = [\"sensor\"]"
        ),
        |c| c.security.policy_file = Some(policy.clone()),
    )
    .await;
    let security = &gw.app.security;
    let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // CONNECT as a user who is not allowed, until the automatic ban.
    let connect = b"\x10\x13\0\x04MQTT\x04\x82\0\x3c\0\x01c\0\x04evil";
    for _ in 0..3 {
        assert_eq!(exchange(addr, connect).await, [0x20, 2, 0, 5]);
    }
    assert!(security.state.banned(local).is_some(), "not banned");
    assert_eq!(exchange(addr, connect).await, b"", "banned yet answered");
    assert_eq!(connections.load(Ordering::SeqCst), 3);

    let events = security.audit.recent(100, |e| e.source == "l4");
    let user = events
        .iter()
        .find(|e| e.rule.as_deref() == Some("mqtt:user"))
        .expect("the refused user");
    assert_eq!(user.action, "block");
    assert_eq!(user.client_ip, "127.0.0.1");
    assert_eq!(user.detail.as_deref(), Some("tcp listener t"));
    assert!(
        events
            .iter()
            .any(|e| e.rule.as_deref() == Some("mqtt:banned")),
        "{events:?}"
    );
    let bans = security.audit.recent(10, |e| e.source == "auto_ban");
    assert_eq!(bans.len(), 1, "{bans:?}");
    std::fs::remove_file(policy).unwrap();
}

#[tokio::test]
async fn a_server_refusing_a_login_is_a_layer_4_signal() {
    // A Redis that knows no password.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 256];
        while socket.read(&mut buf).await.unwrap_or(0) > 0 {
            socket
                .write_all(b"-WRONGPASS invalid username-password pair\r\n")
                .await
                .unwrap();
        }
    });
    let policy = policy_file("auth", "[reputation]\n");
    let (addr, gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nprotocol = \"redis\""),
        |c| c.security.policy_file = Some(policy.clone()),
    )
    .await;
    let reply = exchange(addr, b"*2\r\n$4\r\nAUTH\r\n$5\r\nguess\r\n").await;
    assert!(reply.starts_with(b"-WRONGPASS"), "{reply:?}");
    let security = &gw.app.security;
    let events = security.audit.recent(10, |e| e.source == "l4");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].rule.as_deref(), Some("redis:auth_failed"));
    let score = security
        .reputation
        .current("127.0.0.1".parse().unwrap(), 600_000);
    assert!(score > 1.9 && score <= 2.0, "{score}");
    std::fs::remove_file(policy).unwrap();
}

/// A layer-4 ladder that bans after a dozen or so refusals, and an automatic
/// ban after three.
const STRICT: &str = "[auto_ban]\nthreshold = 3\nwindow_secs = 60\nban_secs = 3600\n\
    [reputation]\n[[reputation.ladder]]\nscore = 10\naction = \"ban\"\nsecs = 3600\n";

fn score(gw: &Gateway, ip: &str) -> f64 {
    let security = &gw.app.security;
    assert!(
        security.state.banned(ip.parse().unwrap()).is_none(),
        "banned"
    );
    security.reputation.current(ip.parse().unwrap(), 600_000)
}

/// Connect and close, or reset, as a TCP health probe does.
async fn probes(addr: SocketAddr, send: &[u8], reply: usize) {
    for reset in [false, true] {
        for _ in 0..10 {
            let mut probe = TcpStream::connect(addr).await.unwrap();
            if !send.is_empty() {
                probe.write_all(send).await.unwrap();
                probe.read_exact(&mut vec![0; reply]).await.unwrap();
            }
            if reset {
                probe.set_zero_linger().unwrap();
            }
            drop(probe);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn health_probes_are_not_held_against_their_source() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let policy = policy_file("probes", STRICT);
    for protocol in [
        "raw", "postgres", "mysql", "redis", "mongodb", "mqtt", "ssh",
    ] {
        let (addr, gw) = proxy(
            &format!("upstreams = [\"{up}\"]\nprotocol = \"{protocol}\""),
            |c| c.security.policy_file = Some(policy.clone()),
        )
        .await;
        probes(addr, b"", 0).await;
        assert_eq!(score(&gw, "127.0.0.1"), 0.0, "{protocol}");
        let events = gw.app.security.audit.recent(100, |e| e.source == "l4");
        assert!(events.is_empty(), "{protocol}: {events:?}");
    }
    // One that asks PostgreSQL for TLS, is told no, and leaves.
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nprotocol = \"postgres\"\n\
             [protocol_policy]\nallowed_users = [\"app\"]"
        ),
        |c| c.security.policy_file = Some(policy.clone()),
    )
    .await;
    probes(addr, &[0, 0, 0, 8, 4, 210, 22, 47], 1).await;
    assert_eq!(score(&gw, "127.0.0.1"), 0.0);
    // Bytes that are no protocol still count.
    for protocol in ["postgres", "ssh"] {
        let (addr, gw) = proxy(
            &format!("upstreams = [\"{up}\"]\nprotocol = \"{protocol}\""),
            |c| c.security.policy_file = Some(policy.clone()),
        )
        .await;
        exchange(addr, b"GET\n").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(score(&gw, "127.0.0.1") > 2.9, "{protocol}");
    }
    std::fs::remove_file(policy).unwrap();
}

/// A client silent until the banner's time is up may only be waiting for the
/// server's: recorded, not scored.
#[tokio::test]
async fn a_silent_ssh_client_is_recorded_only() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let policy = policy_file("silent", STRICT);
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nprotocol = \"ssh\"\n\
             [protocol_policy]\nssh_banner_timeout_ms = 100"
        ),
        |c| c.security.policy_file = Some(policy.clone()),
    )
    .await;
    let mut silent = TcpStream::connect(addr).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), silent.read_to_end(&mut out)).await;
    let events = gw.app.security.audit.recent(10, |e| e.source == "l4");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].rule.as_deref(), Some("ssh:banner_timeout"));
    assert_eq!(score(&gw, "127.0.0.1"), 0.0);
    std::fs::remove_file(policy).unwrap();
}

/// A connection from `ip`, read until the gateway closes it.
async fn turned_away(addr: SocketAddr, ip: std::net::IpAddr) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(ip, 0)).unwrap();
    let mut stream = socket.connect(addr).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
}

#[tokio::test]
async fn a_full_listener_does_not_count_against_whom_it_turns_away() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let policy = policy_file("full", STRICT);
    for (cap, scored) in [("max_connections", false), ("max_connections_per_ip", true)] {
        let (addr, gw) = proxy(&format!("upstreams = [\"{up}\"]\n{cap} = 1"), |c| {
            c.security.policy_file = Some(policy.clone())
        })
        .await;
        let mut holder = TcpStream::connect(addr).await.unwrap();
        holder.write_all(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Another address is turned away by a full listener; one over its
        // own cap is the holder's.
        let from = if scored { "127.0.0.1" } else { "127.0.0.2" };
        for _ in 0..8 {
            turned_away(addr, from.parse().unwrap()).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got = score(&gw, from);
        assert_eq!(got > 0.0, scored, "{cap}: {got}");
        let events = gw.app.security.audit.recent(20, |e| e.source == "l4");
        assert!(
            events
                .iter()
                .any(|e| e.rule.as_deref() == Some("raw:limit")),
            "{events:?}"
        );
    }
    std::fs::remove_file(policy).unwrap();
}

/// What the server sends wrong closes the connection and is recorded, with
/// nothing against the client.
#[tokio::test]
async fn a_servers_bad_reply_is_not_the_clients_doing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            while socket.read(&mut buf).await.unwrap_or(0) > 0 {
                let _ = socket.write_all(b"?\r\n").await;
            }
        }
    });
    let policy = policy_file("upstream", STRICT);
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nprotocol = \"redis\"\n[protocol_policy]\nread_only = true"
        ),
        |c| c.security.policy_file = Some(policy.clone()),
    )
    .await;
    for _ in 0..8 {
        exchange(addr, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n").await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(score(&gw, "127.0.0.1"), 0.0);
    let events = gw.app.security.audit.recent(20, |e| e.source == "l4");
    assert!(
        events
            .iter()
            .any(|e| e.rule.as_deref() == Some("redis:bad_upstream_frame")),
        "{events:?}"
    );
    std::fs::remove_file(policy).unwrap();
}

/// A PostgreSQL wrong password (28P01) counts against the client; 28000,
/// which pg_hba answers for the gateway's address too, is recorded only.
#[tokio::test]
async fn only_a_wrong_postgres_password_is_a_failed_login() {
    let policy = policy_file("pg-login", STRICT);
    // The StartupMessage of user `app`, database `app`.
    let mut startup = vec![0, 3, 0, 0];
    startup.extend_from_slice(b"user\0app\0database\0app\0\0");
    let mut hello = (startup.len() as u32 + 4).to_be_bytes().to_vec();
    hello.extend(startup);
    for (code, rule, scored) in [
        ("28000", "postgres:login_refused", false),
        ("28P01", "postgres:auth_failed", true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 256];
                let _ = socket.read(&mut buf).await;
                let fields = format!("SFATAL\0C{code}\0Mrefused\0\0");
                let mut error = vec![b'E'];
                error.extend((fields.len() as u32 + 4).to_be_bytes());
                error.extend(fields.as_bytes());
                let _ = socket.write_all(&error).await;
            }
        });
        let (addr, gw) = proxy(
            &format!("upstreams = [\"{up}\"]\nprotocol = \"postgres\""),
            |c| c.security.policy_file = Some(policy.clone()),
        )
        .await;
        for _ in 0..3 {
            let reply = exchange(addr, &hello).await;
            assert_eq!(reply.first(), Some(&b'E'), "{code}: {reply:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let events = gw.app.security.audit.recent(10, |e| e.source == "l4");
        assert!(
            events.iter().any(|e| e.rule.as_deref() == Some(rule)),
            "{code}: {events:?}"
        );
        let local = "127.0.0.1".parse().unwrap();
        let banned = gw.app.security.state.banned(local).is_some();
        let score = gw.app.security.reputation.current(local, 600_000);
        assert_eq!(banned || score > 0.0, scored, "{code}: {score}");
    }
    std::fs::remove_file(policy).unwrap();
}
