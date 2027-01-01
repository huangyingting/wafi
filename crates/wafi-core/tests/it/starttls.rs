//! TLS negotiated inside PostgreSQL and MySQL (`tls = "terminate"`,
//! `upstream_tls`): the exchanges libpq and libmysqlclient make, against
//! servers that make the servers' ones.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_common::scratch::Scratch;
use wafi_core::config::{Config, Tls};

use crate::tcp::{cert, proxy};

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The gateway's and the server's certificates, and the files naming them.
struct Certs {
    dir: Scratch,
    gateway_pem: String,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl Certs {
    fn new() -> Self {
        let dir = Scratch::dir("wafi-starttls");
        std::fs::create_dir_all(&dir).unwrap();
        let (gateway_pem, gateway_key) = cert(&["gw.example.com"]);
        std::fs::write(dir.join("cert.pem"), &gateway_pem).unwrap();
        std::fs::write(dir.join("key.pem"), gateway_key).unwrap();
        let (server_pem, server_key) = cert(&["localhost"]);
        std::fs::write(dir.join("server-ca.pem"), &server_pem).unwrap();
        let certs = CertificateDer::pem_slice_iter(server_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        Self {
            dir,
            gateway_pem,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        }
    }

    /// A listener of `protocol` in front of the server at `port`, that
    /// refuses `DROP`.
    async fn listener(
        &self,
        protocol: &str,
        port: u16,
        terminate: bool,
        upstream_tls: bool,
    ) -> SocketAddr {
        let mut settings =
            format!("upstreams = [\"localhost:{port}\"]\nprotocol = \"{protocol}\"\n");
        if terminate {
            settings.push_str("tls = \"terminate\"\n");
        }
        if upstream_tls {
            let ca = self.dir.join("server-ca.pem");
            settings.push_str(&format!(
                "upstream_tls = {{ ca_file = \"{}\" }}\n",
                ca.display()
            ));
        }
        settings.push_str("[protocol_policy]\nblocked_commands = [\"DROP\"]\n");
        let (cert_file, key_file) = (self.dir.join("cert.pem"), self.dir.join("key.pem"));
        let customize = |c: &mut Config| {
            if terminate {
                c.tls = Some(Tls::Files {
                    cert_file,
                    key_file,
                    certificates: Vec::new(),
                });
            }
        };
        proxy(&settings, customize).await.0
    }

    /// TLS to the gateway, as a client verifying its certificate.
    async fn client_tls(&self, socket: TcpStream, alpn: &[u8]) -> Box<dyn Stream> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(self.gateway_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if !alpn.is_empty() {
            config.alpn_protocols = vec![alpn.to_vec()];
        }
        let name = "gw.example.com".to_string().try_into().unwrap();
        Box::new(
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, socket)
                .await
                .expect("TLS to the gateway"),
        )
    }
}

/// A PostgreSQL message of `kind`.
fn pg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((4 + body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_startup() -> Vec<u8> {
    let params = b"user\0app\0database\0shop\0\0";
    let mut out = (8 + params.len() as u32).to_be_bytes().to_vec();
    out.extend(196_608u32.to_be_bytes());
    out.extend_from_slice(params);
    out
}

/// The kind and body of the next message.
async fn pg_read(stream: &mut (impl AsyncRead + Unpin + ?Sized)) -> (u8, Vec<u8>) {
    let kind = stream.read_u8().await.expect("a message");
    let len = stream.read_u32().await.unwrap() as usize;
    let mut body = vec![0; len - 4];
    stream.read_exact(&mut body).await.unwrap();
    (kind, body)
}

/// A PostgreSQL server that wants TLS asked for; what it was sent inside it
/// is kept in `got`.
async fn pg_server(acceptor: tokio_rustls::TlsAcceptor, got: Arc<Mutex<Vec<u8>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (acceptor, got) = (acceptor.clone(), got.clone());
            tokio::spawn(async move {
                let mut request = [0; 8];
                socket.read_exact(&mut request).await.unwrap();
                assert_eq!(request, SSL_REQUEST);
                socket.write_all(b"S").await.unwrap();
                let mut tls = acceptor.accept(socket).await.expect("TLS from the gateway");
                let len = tls.read_u32().await.unwrap() as usize;
                let mut startup = vec![0; len - 4];
                tls.read_exact(&mut startup).await.unwrap();
                // What a server on TLS offers.
                let mechanisms = b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0";
                tls.write_all(&pg(b'R', mechanisms)).await.unwrap();
                let hello = [pg(b'R', &[0; 4]), pg(b'Z', b"I")].concat();
                tls.write_all(&hello).await.unwrap();
                let mut kind = [0];
                while tls.read_exact(&mut kind).await.is_ok() {
                    let len = tls.read_u32().await.unwrap() as usize;
                    let mut body = vec![0; len - 4];
                    tls.read_exact(&mut body).await.unwrap();
                    got.lock().unwrap().extend_from_slice(&body);
                    let done = [pg(b'C', b"SELECT 1\0"), pg(b'Z', b"I")].concat();
                    tls.write_all(&done).await.unwrap();
                }
            });
        }
    });
    port
}

/// A session: the startup, a query that passes and one the gateway refuses.
async fn pg_session(mut stream: Box<dyn Stream>, binding: bool) {
    stream.write_all(&pg_startup()).await.unwrap();
    let (kind, offer) = pg_read(&mut stream).await;
    assert_eq!(kind, b'R');
    assert_eq!(
        offer.windows(5).any(|w| w == b"-PLUS"),
        binding,
        "channel binding offered"
    );
    assert!(offer.ends_with(b"SCRAM-SHA-256\0\0"));
    assert_eq!(pg_read(&mut stream).await.0, b'R');
    assert_eq!(pg_read(&mut stream).await.0, b'Z');
    stream.write_all(&pg(b'Q', b"SELECT 1\0")).await.unwrap();
    assert_eq!(pg_read(&mut stream).await.0, b'C');
    assert_eq!(pg_read(&mut stream).await.0, b'Z');
    stream
        .write_all(&pg(b'Q', b"DROP TABLE t\0"))
        .await
        .unwrap();
    let (kind, body) = pg_read(&mut stream).await;
    assert_eq!(kind, b'E', "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn postgres_tls_is_negotiated_on_both_sides() {
    let certs = Certs::new();
    let got = Arc::new(Mutex::new(Vec::new()));
    let port = pg_server(certs.acceptor.clone(), got.clone()).await;
    let addr = certs.listener("postgres", port, true, true).await;

    // libpq: GSS, then SSLRequest, then the handshake.
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(&[0, 0, 0, 8, 4, 210, 22, 48])
        .await
        .unwrap();
    assert_eq!(socket.read_u8().await.unwrap(), b'N');
    socket.write_all(&SSL_REQUEST).await.unwrap();
    assert_eq!(socket.read_u8().await.unwrap(), b'S');
    pg_session(certs.client_tls(socket, b"").await, true).await;

    // `sslnegotiation=direct`: the handshake at once, with its ALPN name.
    let socket = TcpStream::connect(addr).await.unwrap();
    pg_session(certs.client_tls(socket, b"postgresql").await, true).await;

    // In the clear to the gateway, TLS to the server: no channel binding.
    let plain = certs.listener("postgres", port, false, true).await;
    let socket = TcpStream::connect(plain).await.unwrap();
    pg_session(Box::new(socket), false).await;

    let seen = String::from_utf8_lossy(&got.lock().unwrap()).into_owned();
    assert!(
        seen.contains("SELECT 1") && !seen.contains("DROP"),
        "{seen}"
    );

    // A startup in the clear is told to use TLS.
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(&pg_startup()).await.unwrap();
    let (kind, body) = pg_read(&mut socket).await;
    assert_eq!(kind, b'E');
    assert!(String::from_utf8_lossy(&body).contains("SSL"), "{body:?}");
}

const CLIENT_SSL: u32 = 0x800;
/// CONNECT_WITH_DB, PROTOCOL_41, SECURE_CONNECTION, PLUGIN_AUTH.
const CLIENT_FLAGS: u32 = 0x0008_8208;

fn mysql(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() as u32).to_le_bytes();
    let mut out = vec![len[0], len[1], len[2], seq];
    out.extend_from_slice(payload);
    out
}

/// The next packet's sequence number and payload.
async fn mysql_read(stream: &mut (impl AsyncRead + Unpin + ?Sized)) -> (u8, Vec<u8>) {
    let mut head = [0; 4];
    stream.read_exact(&mut head).await.expect("a packet");
    let mut payload = vec![0; u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize];
    stream.read_exact(&mut payload).await.unwrap();
    (head[3], payload)
}

fn greeting(tls: bool) -> Vec<u8> {
    let flags = CLIENT_FLAGS | if tls { CLIENT_SSL } else { 0 };
    let mut out = b"\x0a8.0.36\0\x01\0\0\0aaaaaaaa\0".to_vec();
    out.extend((flags as u16).to_le_bytes());
    out.extend([45, 2, 0]);
    out.extend(((flags >> 16) as u16).to_le_bytes());
    out.push(21);
    out.extend([0; 10]);
    out.extend_from_slice(b"bbbbbbbbbbbb\0mysql_native_password\0");
    out
}

fn login_start(flags: u32) -> Vec<u8> {
    let mut out = flags.to_le_bytes().to_vec();
    out.extend((1u32 << 24).to_le_bytes());
    out.push(45);
    out.extend([0; 23]);
    out
}

fn flags_of(payload: &[u8]) -> u32 {
    u32::from_le_bytes(payload[..4].try_into().unwrap())
}

const OK: &[u8] = &[0, 0, 0, 2, 0, 0, 0];

/// A MySQL server that switches the login's method once; its statements
/// are kept in `got`.
async fn mysql_server(tls: Option<tokio_rustls::TlsAcceptor>, got: Arc<Mutex<Vec<u8>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (tls, got) = (tls.clone(), got.clone());
            tokio::spawn(async move {
                let secure = tls.is_some();
                socket
                    .write_all(&mysql(0, &greeting(secure)))
                    .await
                    .unwrap();
                let (mut stream, mut seq): (Box<dyn Stream>, u8) = match tls {
                    Some(acceptor) => {
                        let (seq, request) = mysql_read(&mut socket).await;
                        assert_eq!((seq, request.len()), (1, 32));
                        // The client's own flags: MariaDB keeps these.
                        assert_eq!(flags_of(&request), CLIENT_FLAGS | CLIENT_SSL);
                        let stream = acceptor.accept(socket).await.expect("TLS from the gateway");
                        (Box::new(stream), 2)
                    }
                    None => (Box::new(socket), 1),
                };
                let (got_seq, login) = mysql_read(&mut stream).await;
                assert_eq!(got_seq, seq, "the login's number");
                assert_eq!(flags_of(&login) & CLIENT_SSL != 0, secure);
                seq += 1;
                let switch = [
                    b"\xfemysql_native_password\0".as_slice(),
                    b"ccccccccccccccccccccc",
                ];
                stream
                    .write_all(&mysql(seq, &switch.concat()))
                    .await
                    .unwrap();
                let (got_seq, _) = mysql_read(&mut stream).await;
                assert_eq!(got_seq, seq + 1, "the switched method's number");
                stream.write_all(&mysql(seq + 2, OK)).await.unwrap();
                let mut head = [0; 4];
                while stream.read_exact(&mut head).await.is_ok() {
                    let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
                    let mut command = vec![0; len];
                    stream.read_exact(&mut command).await.unwrap();
                    got.lock().unwrap().extend_from_slice(&command);
                    stream.write_all(&mysql(1, OK)).await.unwrap();
                }
            });
        }
    });
    port
}

/// The login and statements of a client that begins TLS when `secure`.
async fn mysql_session(certs: &Certs, addr: SocketAddr, secure: bool) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let (seq, hello) = mysql_read(&mut socket).await;
    assert_eq!((seq, hello[0]), (0, 10));
    let version = hello.iter().skip(1).position(|&b| b == 0).unwrap();
    let low = u16::from_le_bytes(hello[version + 15..version + 17].try_into().unwrap());
    assert_eq!(u32::from(low) & CLIENT_SSL != 0, secure, "offers TLS");
    let flags = CLIENT_FLAGS | if secure { CLIENT_SSL } else { 0 };
    let (mut stream, mut seq): (Box<dyn Stream>, u8) = if secure {
        socket
            .write_all(&mysql(1, &login_start(flags)))
            .await
            .unwrap();
        (certs.client_tls(socket, b"").await, 2)
    } else {
        (Box::new(socket), 1)
    };
    let mut login = login_start(flags);
    login.extend_from_slice(b"app\0\x14aaaaaaaaaaaaaaaaaaaashop\0mysql_native_password\0");
    stream.write_all(&mysql(seq, &login)).await.unwrap();
    seq += 1;
    let (got, switch) = mysql_read(&mut stream).await;
    assert_eq!((got, switch[0]), (seq, 0xfe));
    stream
        .write_all(&mysql(seq + 1, &[b'd'; 20]))
        .await
        .unwrap();
    let (got, result) = mysql_read(&mut stream).await;
    assert_eq!((got, result[0]), (seq + 2, 0));

    stream.write_all(&mysql(0, b"\x03SELECT 1")).await.unwrap();
    assert_eq!(mysql_read(&mut stream).await, (1, OK.to_vec()));
    stream
        .write_all(&mysql(0, b"\x03DROP TABLE t"))
        .await
        .unwrap();
    let (got, refusal) = mysql_read(&mut stream).await;
    assert_eq!((got, refusal[0]), (1, 0xff));
}

#[tokio::test]
async fn mysql_tls_is_negotiated_on_either_side() {
    let certs = Certs::new();
    for (terminate, upstream_tls) in [(true, true), (true, false), (false, true)] {
        let got = Arc::new(Mutex::new(Vec::new()));
        let acceptor = upstream_tls.then(|| certs.acceptor.clone());
        let port = mysql_server(acceptor, got.clone()).await;
        let addr = certs.listener("mysql", port, terminate, upstream_tls).await;
        mysql_session(&certs, addr, terminate).await;
        let seen = String::from_utf8_lossy(&got.lock().unwrap()).into_owned();
        assert!(
            seen.contains("SELECT 1") && !seen.contains("DROP"),
            "{seen}"
        );

        if terminate {
            // A login in the clear is told to use TLS.
            let mut socket = TcpStream::connect(addr).await.unwrap();
            mysql_read(&mut socket).await;
            let mut login = login_start(CLIENT_FLAGS);
            login.extend_from_slice(b"app\0\x14aaaaaaaaaaaaaaaaaaaashop\0");
            socket.write_all(&mysql(1, &login)).await.unwrap();
            let (_, refusal) = mysql_read(&mut socket).await;
            assert_eq!(
                refusal[..3],
                [0xff, 0x57, 0x0c],
                "ER_SECURE_TRANSPORT_REQUIRED"
            );
        }
    }
}
