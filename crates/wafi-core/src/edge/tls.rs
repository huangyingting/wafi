//! The listeners' TLS: certificates and client certificates, the rustls
//! configuration, the handshake and the hand-over to kernel TLS.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::client_certs::ClientVerifier;
use super::observe::{self, Inventory, Served};
use super::{Accept, ConnInfo};
use crate::App;
use crate::config::{Tls, TlsVersion};

/// The TLS side of a connection, for its requests.
#[derive(Debug, Default)]
pub struct TlsInfo {
    /// The name the client asked for (SNI).
    pub server_name: Option<String>,
    /// The handshake asked for a client certificate (a site with
    /// `client_certs`).
    pub asked: bool,
    /// The certificate the client presented, verified.
    pub client_cert: Option<ClientCert>,
    /// The negotiated TLS version.
    pub version: Option<rustls::ProtocolVersion>,
    /// The handshake resumed an earlier session.
    pub resumed: bool,
}

/// A verified client certificate, leaf first.
#[derive(Debug)]
pub struct ClientCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub subject: String,
}

impl ClientCert {
    fn new(chain: &[CertificateDer<'_>]) -> Option<Self> {
        let leaf = chain.first()?;
        let subject = crate::x509::parse(leaf)
            .map(|c| c.subject().to_string())
            .unwrap_or_default();
        Some(Self {
            chain: chain.iter().map(|c| c.clone().into_owned()).collect(),
            subject,
        })
    }

    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440): DER as byte
    /// sequences (`:base64:`).
    pub fn rfc9440(
        &self,
    ) -> (
        wafi_http_types::HeaderValue,
        Option<wafi_http_types::HeaderValue>,
    ) {
        let item = |c: &CertificateDer| format!(":{}:", wafi_common::base64::encode(c));
        let leaf = wafi_http_types::HeaderValue::from_str(&item(&self.chain[0])).expect("base64");
        let chain = (self.chain.len() > 1).then(|| {
            let list: Vec<String> = self.chain[1..].iter().map(item).collect();
            wafi_http_types::HeaderValue::from_str(&list.join(", ")).expect("base64")
        });
        (leaf, chain)
    }
}

/// A TLS connection, with what the handshake established.
pub struct TlsConn {
    inner: TlsIo,
    info: Arc<TlsInfo>,
    /// For a connection with a client certificate.
    revocation: Option<Revocation>,
}

/// An open connection's client certificate is judged again when the
/// revocation lists change.
struct Revocation {
    verifier: Arc<ClientVerifier>,
    seen: u64,
}

impl TlsConn {
    /// Whether the kernel does this connection's TLS (`edge.ktls`).
    pub fn is_kernel(&self) -> bool {
        matches!(self.inner, TlsIo::Kernel { .. })
    }

    /// Fails once the client certificate is no longer accepted.
    fn check_revocation(&mut self) -> io::Result<()> {
        let Some(revocation) = &mut self.revocation else {
            return Ok(());
        };
        let generation = revocation.verifier.generation();
        if generation == revocation.seen {
            return Ok(());
        }
        if let Some(cert) = &self.info.client_cert
            && !revocation.verifier.accepts(&cert.chain)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client certificate is no longer accepted",
            ));
        }
        revocation.seen = generation;
        Ok(())
    }
}

/// Who does the connection's TLS: rustls (its unbuffered API, with buffers
/// an idle connection gives back), or the kernel (`edge.ktls`).
// Rustls is the usual case: boxing it would add an allocation to every
// connection to shrink the rare others.
#[allow(clippy::large_enum_variant)]
enum TlsIo {
    Rustls(crate::tls_stream::TlsStream),
    /// rustls's buffered stream: a kTLS handshake the kernel could not take.
    Buffered(Box<tokio_rustls::server::TlsStream<crate::ktls::CorkStream>>),
    Kernel {
        stream: crate::ktls::KtlsStream,
        alpn: Option<Box<[u8]>>,
    },
}

impl ConnInfo for TlsConn {
    fn tls_info(&self) -> Option<Arc<TlsInfo>> {
        Some(self.info.clone())
    }
    fn alpn(&self) -> Option<&[u8]> {
        match &self.inner {
            TlsIo::Rustls(tls) => tls.connection().alpn_protocol(),
            TlsIo::Buffered(tls) => tls.get_ref().1.alpn_protocol(),
            TlsIo::Kernel { alpn, .. } => alpn.as_deref(),
        }
    }
}

/// `$call` on whichever stream does the connection's TLS.
macro_rules! tls_io {
    ($self:expr, $s:ident => $call:expr) => {
        match &mut $self.get_mut().inner {
            TlsIo::Rustls($s) => {
                let $s = Pin::new($s);
                $call
            }
            TlsIo::Buffered($s) => {
                let $s = Pin::new(&mut **$s);
                $call
            }
            TlsIo::Kernel { stream: $s, .. } => {
                let $s = Pin::new($s);
                $call
            }
        }
    };
}

impl AsyncRead for TlsConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_revocation()?;
        tls_io!(self, s => s.poll_read(cx, buf))
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_revocation()?;
        tls_io!(self, s => s.poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tls_io!(self, s => s.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tls_io!(self, s => s.poll_shutdown(cx))
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check_revocation()?;
        tls_io!(self, s => s.poll_write_vectored(cx, bufs))
    }
    fn is_write_vectored(&self) -> bool {
        match &self.inner {
            TlsIo::Rustls(tls) => tls.is_write_vectored(),
            TlsIo::Buffered(tls) => tls.is_write_vectored(),
            TlsIo::Kernel { stream, .. } => stream.is_write_vectored(),
        }
    }
}

/// Hand a finished handshake to the kernel when it can take it (TLS 1.3, a
/// cipher it knows, the `tls` module present); otherwise the connection
/// stays with rustls, its reads no longer corked.
async fn hand_over(
    mut tls: tokio_rustls::server::TlsStream<crate::ktls::CorkStream>,
) -> io::Result<TlsIo> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncWriteExt;
    let (io, conn) = tls.get_ref();
    let can = crate::ktls::supported(conn)
        && io.at_record_boundary()
        && {
            match crate::ktls::attach(io.get_ref().as_raw_fd()) {
                Ok(()) => true,
                Err(e) => {
                    static WARNED: std::sync::Once = std::sync::Once::new();
                    WARNED.call_once(|| {
                    tracing::warn!(error = %e, "kernel TLS unavailable (modprobe tls); staying with rustls")
                });
                    false
                }
            }
        };
    if !can {
        tls.get_mut().0.uncork();
        return Ok(TlsIo::Buffered(Box::new(tls)));
    }
    let alpn = conn.alpn_protocol().map(Box::<[u8]>::from);
    // The records rustls still holds (session tickets) go out under its
    // keys and sequence numbers first.
    tls.flush().await?;
    let (io, mut conn) = tls.into_inner();
    let mut plaintext = Vec::new();
    if let Err(e) = conn.reader().read_to_end(&mut plaintext)
        && e.kind() != io::ErrorKind::WouldBlock
    {
        return Err(e);
    }
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(|e| io::Error::other(format!("kernel TLS: {e}")))?;
    let stream = crate::ktls::into_kernel(io.into_inner(), secrets, plaintext)?;
    Ok(TlsIo::Kernel { stream, alpn })
}

/// The public listeners' crypto: aws-lc-rs, key exchange limited to
/// X25519MLKEM768 (post-quantum), X25519 and P-256.
///
/// rustls ranks P-384 above X25519 and picks by rank, not by the key shares
/// a client sent; most clients send an X25519 share but list P-384 too
/// (OpenSSL, curl, Python, many SDKs), and each got a HelloRetryRequest: a
/// round trip more and the costliest curve, for every connection. Without
/// P-384 and P-521, the X25519 share is used at once; P-256 is mandatory
/// for TLS 1.3 clients (RFC 8446 §9.1), so nobody is left out.
pub fn server_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    // The same suites, AES-128-GCM ahead of AES-256-GCM in each family: the
    // order matters only when the server chooses (`edge.tls_prefer_aes128`).
    {
        use rustls::CipherSuite as S;
        let aes128 = |s: &rustls::SupportedCipherSuite| {
            matches!(
                s.suite(),
                S::TLS13_AES_128_GCM_SHA256
                    | S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    | S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            )
        };
        // Stable: within the AES-128 suites and within the others, the
        // provider's own order stays.
        provider.cipher_suites.sort_by_key(|s| !aes128(s));
    }
    Arc::new(provider)
}

/// Lifetime for cached TLS 1.2 session IDs, matching rustls `Ticketer`'s
/// 12-hour ticket rotation window so session IDs cannot live indefinitely.
const TLS12_SESSION_CACHE_TTL_SECS: u64 = 12 * 3600;

/// Wraps `ServerSessionMemoryCache` with a monotonic TTL so TLS 1.2 session
/// IDs expire instead of persisting for the lifetime of the server process.
#[derive(Debug)]
struct ExpiringSessionCache {
    inner: Arc<rustls::server::ServerSessionMemoryCache>,
    epoch: std::time::Instant,
    ttl_secs: u64,
}

impl ExpiringSessionCache {
    fn new(size: usize, ttl_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: rustls::server::ServerSessionMemoryCache::new(size),
            epoch: std::time::Instant::now(),
            ttl_secs,
        })
    }

    fn unwrap_if_fresh(&self, mut value: Vec<u8>) -> Option<Vec<u8>> {
        if value.len() < 8 {
            return None;
        }
        let split = value.len() - 8;
        let ts = u64::from_le_bytes(value[split..].try_into().ok()?);
        if self.epoch.elapsed().as_secs().saturating_sub(ts) >= self.ttl_secs {
            return None;
        }
        value.truncate(split);
        Some(value)
    }
}

impl rustls::server::StoresServerSessions for ExpiringSessionCache {
    fn put(&self, key: Vec<u8>, mut value: Vec<u8>) -> bool {
        let now = self.epoch.elapsed().as_secs();
        value.extend_from_slice(&now.to_le_bytes());
        self.inner.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let raw = self.inner.get(key)?;
        match self.unwrap_if_fresh(raw) {
            Some(v) => Some(v),
            None => {
                let _ = self.inner.take(key);
                None
            }
        }
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.unwrap_if_fresh(self.inner.take(key)?)
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

fn rustls_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    clients: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    edge: &crate::config::Edge,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let has_client_auth = clients.is_some();
    let provider = server_provider();
    // TLS 1.2 and 1.3 with AEAD suites only.
    let builder = rustls::ServerConfig::builder_with_provider(provider);
    let builder = match edge.tls_min_version {
        TlsVersion::Tls12 => builder.with_safe_default_protocol_versions()?,
        TlsVersion::Tls13 => builder.with_protocol_versions(&[&rustls::version::TLS13])?,
    };
    let builder = match clients {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(resolver);
    // `acme-tls/1` is only ever negotiated by ACME validation servers
    // (TLS-ALPN-01); ordinary clients offer h2/http1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];
    // Never allow session resumption on mTLS configs: rustls restores
    // `peer_certificates` from the resumed session without re-running
    // `ClientCertVerifier` or checking `not_after`, and re-mints tickets on
    // every resumed handshake, letting an expired or revoked client
    // certificate stay authorized indefinitely.
    if has_client_auth {
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    } else {
        // Session resumption: without it a returning client paid for a full
        // handshake (rustls's default keeps 256 sessions; at 512 returning
        // clients 11.8% resumed, against nginx's 99%). Tickets keep no state;
        // the bounded-TTL cache serves TLS 1.2. No early data (0-RTT can be replayed).
        if edge.tls_session_tickets {
            config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
            config.send_tls13_tickets = edge.tls_tickets_per_connection;
        }
        config.session_storage = if edge.tls_session_cache > 0 {
            ExpiringSessionCache::new(edge.tls_session_cache, TLS12_SESSION_CACHE_TTL_SECS)
        } else {
            Arc::new(rustls::server::NoServerSessionStorage {})
        };
    }
    // Server order (AES-128-GCM first, from `server_provider`) instead of
    // the client's; TlsAcceptor keeps the client's order for a client that
    // puts ChaCha20 first (`client_order`).
    config.ignore_client_order = edge.tls_prefer_aes128;
    Ok(Arc::new(config))
}

/// Whether the client's first cipher suite is ChaCha20-Poly1305: a device
/// without AES instructions, whose own order the server keeps
/// (`edge.tls_prefer_aes128`).
fn prefers_chacha(hello: &rustls::server::ClientHello<'_>) -> bool {
    use rustls::CipherSuite as S;
    matches!(
        hello.cipher_suites().first(),
        Some(
            S::TLS13_CHACHA20_POLY1305_SHA256
                | S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
    )
}

/// The config a handshake goes on with: `config`, or for a client that
/// puts ChaCha20 first, `config` choosing in the client's order.
fn suite_order_for(
    config: Arc<rustls::ServerConfig>,
    chacha_first: bool,
) -> Arc<rustls::ServerConfig> {
    if !config.ignore_client_order || !chacha_first {
        return config;
    }
    let mut config = (*config).clone();
    config.ignore_client_order = false;
    Arc::new(config)
}

/// Serves one certificate for every connection.
#[derive(Debug)]
struct FixedCert {
    key: Arc<rustls::sign::CertifiedKey>,
    /// For the expiry gauge and report.
    served: Option<Served>,
}

#[cfg(test)]
impl FixedCert {
    fn new(key: Arc<rustls::sign::CertifiedKey>) -> Self {
        Self { key, served: None }
    }
}

impl Inventory for FixedCert {
    fn served(&self) -> Vec<Served> {
        self.served.iter().cloned().collect()
    }
}

impl rustls::server::ResolvesServerCert for FixedCert {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.key.clone())
    }
}

fn file_certificate(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<Arc<FixedCert>> {
    let certs = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("reading {}", cert_file.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_file)
        .with_context(|| format!("reading {}", key_file.display()))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
    let served = match certified.cert.first().map(|leaf| crate::x509::parse(leaf)) {
        Some(Ok(leaf)) => Some(Served {
            name: leaf
                .dns_names()
                .and_then(|names| names.first().map(|name| name.to_ascii_lowercase()))
                .unwrap_or_else(|| leaf.subject().to_string()),
            source: "files",
            not_before: leaf.not_before,
            not_after: leaf.not_after,
        }),
        _ => {
            tracing::warn!(cert = %cert_file.display(), "cannot read the certificate's expiry");
            None
        }
    };
    Ok(Arc::new(FixedCert {
        key: Arc::new(certified),
        served,
    }))
}

/// Validate a certificate/key pair (used by `wafi-gateway check`): a warning
/// when the certificate is expired or near it.
pub fn check_certificate_files(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<Option<String>> {
    let certificate = file_certificate(cert_file, key_file)?;
    let now = wafi_common::util::unix_now() as i64;
    Ok(certificate
        .served
        .as_ref()
        .filter(|c| observe::near_expiry(c.not_before, c.not_after, now))
        .map(|c| {
            format!(
                "certificate {} for {} {}",
                cert_file.display(),
                c.name,
                observe::expiry_phrase(c.not_after, now)
            )
        }))
}

/// The public listeners' TLS: the rustls configuration and, with ACME, the
/// certificate manager (on-demand certificates, HTTP-01 answers).
#[derive(Clone)]
pub struct TlsSetup {
    pub config: Arc<rustls::ServerConfig>,
    pub acme: Option<Arc<crate::acme::Acme>>,
    /// For the names of sites with `client_certs`: a configuration that
    /// asks for (and verifies) client certificates.
    pub client_auth: Option<ClientAuthSetup>,
}

#[derive(Clone)]
pub struct ClientAuthSetup {
    pub config: Arc<rustls::ServerConfig>,
    verifier: Arc<ClientVerifier>,
    /// Names whose handshake asks for a certificate.
    hosts: std::collections::HashSet<String>,
    /// Every site name (others go to the default site).
    known: std::collections::HashSet<String>,
    /// The default site asks for one.
    default: bool,
}

impl ClientAuthSetup {
    fn asks(&self, name: Option<&str>) -> bool {
        match name {
            Some(name) if self.known.contains(name) => self.hosts.contains(name),
            _ => self.default,
        }
    }
}

fn client_auth(
    app: &App,
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Option<ClientAuthSetup>> {
    let Some(certs) = &app.config.client_certs else {
        return Ok(None);
    };
    let sites = &app.config.sites;
    // Clients without a certificate are let through the handshake, and
    // sites decide (`required` or `optional`), as nginx's `ssl_verify_client`.
    let verifier = ClientVerifier::new(certs)?;
    verifier.watch();
    Ok(Some(ClientAuthSetup {
        config: rustls_config(resolver, Some(verifier.clone()), &app.config.edge)?,
        verifier,
        hosts: sites
            .iter()
            .filter(|s| s.client_certs.is_some())
            .flat_map(|s| s.hosts.iter().cloned())
            .collect(),
        known: sites.iter().flat_map(|s| s.hosts.iter().cloned()).collect(),
        default: sites
            .iter()
            .any(|s| s.hosts.is_empty() && s.client_certs.is_some()),
    }))
}

/// The TLS of the public listeners (certificate files or ACME, whose
/// issuance and renewal start here), or None for plain HTTP. Built once:
/// HTTP/3 uses it too.
pub fn tls_config(app: &App) -> anyhow::Result<Option<TlsSetup>> {
    Ok(match &app.config.tls {
        None => None,
        Some(Tls::Files {
            cert_file,
            key_file,
        }) => {
            tracing::info!(cert = %cert_file.display(), "TLS with certificate files");
            let resolver = file_certificate(cert_file, key_file)?;
            observe::watch(app, resolver.clone());
            Some(TlsSetup {
                config: rustls_config(resolver.clone(), None, &app.config.edge)?,
                acme: None,
                client_auth: client_auth(app, resolver)?,
            })
        }
        Some(
            tls @ Tls::Acme {
                domains, on_demand, ..
            },
        ) => {
            let groups = crate::acme::domain_groups(&app.config, domains);
            anyhow::ensure!(
                !groups.is_empty() || on_demand.is_some(),
                "ACME needs [tls] domains, sites with hosts, or on_demand"
            );
            let acme = crate::acme::Acme::new(tls, groups, app.client.clone(), app.imds.clone())?;
            acme.report_to(observe::AcmeReport::new(
                app.security.audit.clone(),
                &app.metrics.acme_issuance,
            ));
            acme.spawn();
            observe::watch(app, acme.clone());
            tracing::info!("TLS with automatic certificates");
            Some(TlsSetup {
                config: rustls_config(acme.clone(), None, &app.config.edge)?,
                client_auth: client_auth(app, acme.clone())?,
                acme: Some(acme),
            })
        }
    })
}

pub(crate) fn resumed(connection: &rustls::CommonState) -> bool {
    connection.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
}

/// TLS handshakes that read the ClientHello first: a name without a
/// certificate gets one on demand (when ACME allows it) before the
/// handshake goes on.
#[derive(Clone)]
pub struct TlsAcceptor {
    pub(super) config: Arc<rustls::ServerConfig>,
    pub(super) acme: Option<Arc<crate::acme::Acme>>,
    pub(super) client_auth: Option<ClientAuthSetup>,
    /// How long a handshake waits for an on-demand certificate; issuance
    /// goes on after that, for the client's next attempt.
    pub(super) wait: Duration,
    /// Hand finished TLS 1.3 handshakes to the kernel (`edge.ktls`).
    pub(super) ktls: bool,
}

/// `config` with its traffic secrets extractable, for kernel TLS.
pub(super) fn with_secret_extraction(
    config: &Arc<rustls::ServerConfig>,
) -> Arc<rustls::ServerConfig> {
    let mut config = (**config).clone();
    config.enable_secret_extraction = true;
    Arc::new(config)
}

/// What the handshake's configuration depends on in a ClientHello.
struct HelloFacts {
    /// The server name, lowercase (as rustls keeps it).
    name: Option<String>,
    /// An ACME validation server's (TLS-ALPN-01).
    acme_validation: bool,
    chacha_first: bool,
}

impl HelloFacts {
    fn of(hello: &rustls::server::ClientHello<'_>) -> Self {
        Self {
            name: hello.server_name().map(str::to_ascii_lowercase),
            acme_validation: hello
                .alpn()
                .is_some_and(|mut protocols| protocols.any(|p| p == crate::acme::ACME_TLS_ALPN)),
            chacha_first: prefers_chacha(hello),
        }
    }
}

impl TlsAcceptor {
    /// The configuration for a ClientHello, and whether it asks for a
    /// client certificate. A name without a certificate gets one on demand
    /// (when ACME allows it) first.
    async fn config_for(&self, hello: &HelloFacts) -> (Arc<rustls::ServerConfig>, bool) {
        if let Some(acme) = self.acme.as_ref().filter(|a| a.on_demand())
            && let (Some(name), false) = (&hello.name, hello.acme_validation)
            && acme.lookup(name).is_none()
        {
            let (acme, name) = (acme.clone(), name.clone());
            let task = tokio::spawn(async move { acme.ensure(&name).await });
            let _ = tokio::time::timeout(self.wait, task).await;
        }
        // Sites with client certificates get a handshake that asks for
        // one; the others are spared the browser's certificate prompt.
        let (config, asked) = match &self.client_auth {
            Some(auth) if auth.asks(hello.name.as_deref()) => (auth.config.clone(), true),
            _ => (self.config.clone(), false),
        };
        (suite_order_for(config, hello.chacha_first), asked)
    }

    /// The handshake on rustls's unbuffered API (`tls_stream`).
    async fn handshake(&self, mut stream: TcpStream) -> io::Result<(TlsIo, TlsInfo)> {
        let (accepted, received) = crate::tls_stream::read_client_hello(&mut stream).await?;
        let hello = HelloFacts::of(&accepted.client_hello());
        drop(accepted);
        let (config, asked) = self.config_for(&hello).await;
        let mut tls = crate::tls_stream::TlsStream::new(stream, config, received)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        tls.handshake().await?;
        let connection = tls.connection();
        let info = TlsInfo {
            server_name: hello.name,
            asked,
            client_cert: connection.peer_certificates().and_then(ClientCert::new),
            version: connection.protocol_version(),
            resumed: resumed(connection),
        };
        Ok((TlsIo::Rustls(tls), info))
    }

    /// The handshake on rustls's buffered stream, for the kernel to take
    /// over (`edge.ktls`).
    async fn kernel_handshake(&self, stream: TcpStream) -> io::Result<(TlsIo, TlsInfo)> {
        // The handshake reads one record at a time (nothing of the first
        // request is read before the hand-over).
        let stream = crate::ktls::CorkStream::new(stream, true);
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await?;
        let hello = HelloFacts::of(&start.client_hello());
        let (config, asked) = self.config_for(&hello).await;
        let tls = start.into_stream(config).await?;
        let connection = tls.get_ref().1;
        let info = TlsInfo {
            server_name: connection.server_name().map(str::to_string),
            asked,
            client_cert: connection.peer_certificates().and_then(ClientCert::new),
            version: connection.protocol_version(),
            resumed: resumed(connection),
        };
        Ok((hand_over(tls).await?, info))
    }
}

impl<S: Send + 'static> Accept<TcpStream, S> for TlsAcceptor {
    type Stream = TlsConn;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let acceptor = self.clone();
        Box::pin(async move {
            // Taken before the handshake: a list changed during it is
            // checked again.
            let revocation = acceptor.client_auth.as_ref().map(|auth| Revocation {
                seen: auth.verifier.generation(),
                verifier: auth.verifier.clone(),
            });
            let (inner, info) = if acceptor.ktls {
                acceptor.kernel_handshake(stream).await?
            } else {
                acceptor.handshake(stream).await?
            };
            Ok((
                TlsConn {
                    inner,
                    revocation: revocation.filter(|_| info.client_cert.is_some()),
                    info: Arc::new(info),
                },
                service,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kTLS acceptor on loopback, and a blocking rustls client (its own
    /// thread) that sends `first` in the same flight as its Finished, then
    /// runs `client` on the stream. Returns the server's side.
    async fn ktls_connection(
        versions: &'static [&'static rustls::SupportedProtocolVersion],
        first: &'static [u8],
        client: impl FnOnce(&mut rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>)
        + Send
        + 'static,
    ) -> (TlsConn, std::thread::JoinHandle<()>) {
        use std::io::Write;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            key,
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .unwrap();
        let config = rustls_config(
            Arc::new(FixedCert::new(Arc::new(certified))),
            None,
            &crate::config::Edge::default(),
        )
        .unwrap();
        let acceptor = TlsAcceptor {
            config: with_secret_extraction(&config),
            acme: None,
            client_auth: None,
            wait: Duration::from_secs(1),
            ktls: true,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let thread = std::thread::spawn(move || {
            let sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn = rustls::ClientConnection::new(
                Arc::new(client_config),
                "a.test".try_into().unwrap(),
            )
            .unwrap();
            // Written before the handshake ends: goes out with the Finished.
            conn.writer().write_all(first).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, sock);
            // The client's Finished and `first` leave together.
            while stream.conn.is_handshaking() {
                stream.conn.complete_io(&mut stream.sock).unwrap();
            }
            stream.conn.complete_io(&mut stream.sock).unwrap();
            client(&mut stream);
        });
        let (tcp, _) = listener.accept().await.unwrap();
        let (conn, ()) = Accept::<TcpStream, ()>::accept(&acceptor, tcp, ())
            .await
            .unwrap();
        (conn, thread)
    }

    static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    /// Whether this kernel can do TLS (the `tls` module loaded).
    fn kernel_tls_available() -> bool {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let _server = probe.accept().unwrap();
        crate::ktls::attach(std::os::fd::AsRawFd::as_raw_fd(&client)).is_ok()
    }

    #[tokio::test]
    async fn kernel_tls_carries_data_both_ways_from_the_first_flight() {
        use std::io::{Read, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let available = kernel_tls_available();
        let request: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let sent = request.clone();
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"first", move |stream| {
            stream.write_all(&sent).unwrap();
            stream.flush().unwrap();
            let mut answer = vec![0u8; 200_000];
            stream.read_exact(&mut answer).unwrap();
            assert!(answer.iter().enumerate().all(|(i, &b)| b == (i % 13) as u8));
        })
        .await;
        assert_eq!(
            conn.is_kernel(),
            available,
            "kernel TLS used when available"
        );
        let mut got = vec![0u8; 5 + request.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(
            &got[..5],
            b"first",
            "the first flight's data survives the hand-over"
        );
        assert_eq!(&got[5..], &request[..]);
        let answer: Vec<u8> = (0..200_000u32).map(|i| (i % 13) as u8).collect();
        conn.write_all(&answer).await.unwrap();
        conn.flush().await.unwrap();
        client.join().unwrap();
    }

    #[tokio::test]
    async fn kernel_tls_close_notify_both_ways() {
        use std::io::Read;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The server's close_notify reads as a clean end at the client.
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"x", |stream| {
            let mut rest = Vec::new();
            stream
                .read_to_end(&mut rest)
                .expect("a clean close_notify, not a truncation");
            assert_eq!(rest, b"bye");
        })
        .await;
        let mut first = [0u8; 1];
        conn.read_exact(&mut first).await.unwrap();
        conn.write_all(b"bye").await.unwrap();
        conn.shutdown().await.unwrap();
        client.join().unwrap();
        // The client's close_notify reads as the end of the stream.
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"x", |stream| {
            stream.conn.send_close_notify();
            stream.conn.complete_io(&mut stream.sock).unwrap();
        })
        .await;
        let mut all = Vec::new();
        conn.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"x");
        client.join().unwrap();
    }

    /// A returning client resumes its session instead of a full handshake,
    /// with tickets (TLS 1.3) and with the session cache (TLS 1.2); neither
    /// when both are off.
    /// `edge.tls_tickets_per_connection` tickets reach the client, and
    /// with `edge.tls_prefer_aes128` the server chooses AES-128-GCM for a
    /// client that lists AES-256-GCM first, but keeps the order of one that
    /// lists ChaCha20 first.
    #[test]
    fn tickets_and_suite_preference_follow_the_settings() {
        use rustls::CipherSuite as S;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![cert.cert.der().clone()],
                key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();

        /// A client session store counting the TLS 1.3 tickets it is given.
        #[derive(Debug)]
        struct Counting(
            Arc<rustls::client::ClientSessionMemoryCache>,
            Arc<AtomicUsize>,
        );
        impl rustls::client::ClientSessionStore for Counting {
            fn set_kx_hint(
                &self,
                n: rustls::pki_types::ServerName<'static>,
                g: rustls::NamedGroup,
            ) {
                self.0.set_kx_hint(n, g)
            }
            fn kx_hint(&self, n: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
                self.0.kx_hint(n)
            }
            fn set_tls12_session(
                &self,
                n: rustls::pki_types::ServerName<'static>,
                v: rustls::client::Tls12ClientSessionValue,
            ) {
                self.0.set_tls12_session(n, v)
            }
            fn tls12_session(
                &self,
                n: &rustls::pki_types::ServerName<'_>,
            ) -> Option<rustls::client::Tls12ClientSessionValue> {
                self.0.tls12_session(n)
            }
            fn remove_tls12_session(&self, n: &rustls::pki_types::ServerName<'static>) {
                self.0.remove_tls12_session(n)
            }
            fn insert_tls13_ticket(
                &self,
                n: rustls::pki_types::ServerName<'static>,
                v: rustls::client::Tls13ClientSessionValue,
            ) {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.insert_tls13_ticket(n, v)
            }
            fn take_tls13_ticket(
                &self,
                n: &rustls::pki_types::ServerName<'static>,
            ) -> Option<rustls::client::Tls13ClientSessionValue> {
                self.0.take_tls13_ticket(n)
            }
        }

        // One handshake through rustls's Acceptor and `suite_order_for`,
        // as TlsAcceptor does: the suite chosen and the tickets received.
        let handshake = |edge: &crate::config::Edge,
                         client_suites: &[rustls::SupportedCipherSuite]| {
            let server =
                rustls_config(Arc::new(FixedCert::new(certified.clone())), None, edge).unwrap();
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.cipher_suites = client_suites.to_vec();
            let tickets = Arc::new(AtomicUsize::new(0));
            let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            client.resumption = rustls::client::Resumption::store(Arc::new(Counting(
                Arc::new(rustls::client::ClientSessionMemoryCache::new(32)),
                tickets.clone(),
            )));
            let mut c =
                rustls::ClientConnection::new(Arc::new(client), "a.test".try_into().unwrap())
                    .unwrap();
            let mut acceptor = rustls::server::Acceptor::default();
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            acceptor.read_tls(&mut buf.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let config = suite_order_for(server, prefers_chacha(&accepted.client_hello()));
            let mut s = accepted.into_connection(config).unwrap();
            for _ in 0..16 {
                let mut buf = Vec::new();
                s.write_tls(&mut buf).unwrap();
                c.read_tls(&mut buf.as_slice()).unwrap();
                c.process_new_packets().unwrap();
                let mut buf = Vec::new();
                c.write_tls(&mut buf).unwrap();
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets().unwrap();
                if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() {
                    break;
                }
            }
            (
                c.negotiated_cipher_suite().unwrap().suite(),
                tickets.load(Ordering::Relaxed),
            )
        };
        use rustls::crypto::aws_lc_rs::cipher_suite::{
            TLS13_AES_128_GCM_SHA256 as A128, TLS13_AES_256_GCM_SHA384 as A256,
            TLS13_CHACHA20_POLY1305_SHA256 as CHACHA,
        };
        let openssl_order = [A256, CHACHA, A128];
        let chacha_first = [CHACHA, A256, A128];

        // Defaults: AES-128 preferred, two tickets.
        let mut edge = crate::config::Edge::default();
        assert_eq!(
            handshake(&edge, &openssl_order),
            (S::TLS13_AES_128_GCM_SHA256, 2)
        );
        edge.tls_prefer_aes128 = false;
        edge.tls_tickets_per_connection = 1;
        assert_eq!(
            handshake(&edge, &openssl_order),
            (S::TLS13_AES_256_GCM_SHA384, 1)
        );
        edge.tls_prefer_aes128 = true;
        assert_eq!(
            handshake(&edge, &chacha_first).0,
            S::TLS13_CHACHA20_POLY1305_SHA256
        );
        // A client offering no AES-128 still gets what it offers.
        assert_eq!(handshake(&edge, &[A256]).0, S::TLS13_AES_256_GCM_SHA384);
    }

    #[test]
    fn returning_clients_resume_their_sessions() {
        use rustls::HandshakeKind;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![cert.cert.der().clone()],
                key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        // Two handshakes with one client config (and its session store):
        // how the second went.
        let second = |edge: &crate::config::Edge,
                      version: &'static rustls::SupportedProtocolVersion| {
            let server =
                rustls_config(Arc::new(FixedCert::new(certified.clone())), None, edge).unwrap();
            let client = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
            );
            let mut kind = None;
            for _ in 0..2 {
                let mut c =
                    rustls::ClientConnection::new(client.clone(), "a.test".try_into().unwrap())
                        .unwrap();
                let mut s = rustls::ServerConnection::new(server.clone()).unwrap();
                for _ in 0..16 {
                    let mut buf = Vec::new();
                    c.write_tls(&mut buf).unwrap();
                    s.read_tls(&mut buf.as_slice()).unwrap();
                    s.process_new_packets().unwrap();
                    let mut buf = Vec::new();
                    s.write_tls(&mut buf).unwrap();
                    c.read_tls(&mut buf.as_slice()).unwrap();
                    c.process_new_packets().unwrap();
                    if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() {
                        break;
                    }
                }
                kind = c.handshake_kind();
            }
            kind
        };
        let on = crate::config::Edge::default();
        assert_eq!(
            second(&on, &rustls::version::TLS13),
            Some(HandshakeKind::Resumed)
        );
        assert_eq!(
            second(&on, &rustls::version::TLS12),
            Some(HandshakeKind::Resumed)
        );
        let off = crate::config::Edge {
            tls_session_tickets: false,
            tls_session_cache: 0,
            ..crate::config::Edge::default()
        };
        assert_eq!(
            second(&off, &rustls::version::TLS13),
            Some(HandshakeKind::Full)
        );
    }

    #[test]
    fn a_minimum_of_tls_13_refuses_12_clients() {
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![cert.cert.der().clone()],
                key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        // Whether a client of `version` gets a ServerHello.
        let accepted = |edge: &crate::config::Edge,
                        version: &'static rustls::SupportedProtocolVersion| {
            let server = rustls_config(Arc::new(FixedCert::new(certified.clone())), None, edge).unwrap();
            let client = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
            let name = "a.test".try_into().unwrap();
            let mut c = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
            let mut s = rustls::ServerConnection::new(server).unwrap();
            let mut hello = Vec::new();
            c.write_tls(&mut hello).unwrap();
            s.read_tls(&mut hello.as_slice()).unwrap();
            s.process_new_packets().is_ok()
        };
        let modern: crate::config::Edge = toml::from_str("tls_min_version = \"1.3\"").unwrap();
        let default = crate::config::Edge::default();
        for (edge, tls12) in [(&default, true), (&modern, false)] {
            assert_eq!(accepted(edge, &rustls::version::TLS12), tls12);
            assert!(accepted(edge, &rustls::version::TLS13));
        }
        assert!(toml::from_str::<crate::config::Edge>("tls_min_version = \"1.1\"").is_err());
    }

    #[test]
    fn mtls_never_resumes_sessions() {
        use rustls::HandshakeKind;
        use rustls::pki_types::PrivateKeyDer;

        let server_cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let server_key =
            PrivateKeyDer::from_pem_slice(server_cert.signing_key.serialize_pem().as_bytes())
                .unwrap();
        let server_certified = Arc::new(
            rustls::sign::CertifiedKey::from_der(
                vec![server_cert.cert.der().clone()],
                server_key,
                &rustls::crypto::aws_lc_rs::default_provider(),
            )
            .unwrap(),
        );
        let client_cert = rcgen::generate_simple_self_signed(vec!["c.test".to_string()]).unwrap();
        let client_key =
            PrivateKeyDer::from_pem_slice(client_cert.signing_key.serialize_pem().as_bytes())
                .unwrap();

        let mut server_roots = rustls::RootCertStore::empty();
        server_roots.add(server_cert.cert.der().clone()).unwrap();
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(client_cert.cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();

        let on = crate::config::Edge::default();
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let server = rustls_config(
                Arc::new(FixedCert::new(server_certified.clone())),
                Some(verifier.clone()),
                &on,
            )
            .unwrap();
            let client = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(server_roots.clone())
                .with_client_auth_cert(vec![client_cert.cert.der().clone()], client_key.clone_key())
                .unwrap(),
            );
            let mut kind = None;
            for _ in 0..2 {
                let mut c =
                    rustls::ClientConnection::new(client.clone(), "a.test".try_into().unwrap())
                        .unwrap();
                let mut s = rustls::ServerConnection::new(server.clone()).unwrap();
                for _ in 0..16 {
                    let mut buf = Vec::new();
                    c.write_tls(&mut buf).unwrap();
                    s.read_tls(&mut buf.as_slice()).unwrap();
                    s.process_new_packets().unwrap();
                    let mut buf = Vec::new();
                    s.write_tls(&mut buf).unwrap();
                    c.read_tls(&mut buf.as_slice()).unwrap();
                    c.process_new_packets().unwrap();
                    if !c.is_handshaking() && !s.is_handshaking() && !s.wants_write() {
                        break;
                    }
                }
                kind = c.handshake_kind();
            }
            assert_eq!(
                kind,
                Some(HandshakeKind::Full),
                "mTLS must never resume sessions ({version:?})"
            );
        }
    }

    #[tokio::test]
    async fn a_revocation_refuses_handshakes_and_open_connections() {
        use super::super::client_certs::tests::Ca;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ca = Ca::new("clients");
        let client = ca.client(5);
        let dir = wafi_common::scratch::Scratch::dir("wafi-crl-conn");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), &ca.pem).unwrap();
        std::fs::write(dir.join("ca.crl"), ca.crl(&[], (2090, 1, 1))).unwrap();
        let verifier = ClientVerifier::new(&crate::config::ClientCerts {
            ca_file: dir.join("ca.pem"),
            crl_files: vec![dir.join("ca.crl")],
        })
        .unwrap();

        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            key,
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .unwrap();
        let resolver = Arc::new(FixedCert::new(Arc::new(certified)));
        let edge = crate::config::Edge::default();
        let config = rustls_config(resolver, Some(verifier.clone()), &edge).unwrap();
        let names = std::collections::HashSet::from(["a.test".to_string()]);
        let acceptor = TlsAcceptor {
            config: config.clone(),
            acme: None,
            client_auth: Some(ClientAuthSetup {
                config,
                verifier: verifier.clone(),
                hosts: names.clone(),
                known: names,
                default: false,
            }),
            wait: Duration::from_secs(1),
            ktls: false,
        };

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![client.der.clone()],
            PrivateKeyDer::from_pem_slice(client.key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = || async {
            let client = async {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let name = "a.test".try_into().unwrap();
                connector.connect(name, tcp).await
            };
            let server = async {
                let (tcp, _) = listener.accept().await.unwrap();
                Accept::<TcpStream, ()>::accept(&acceptor, tcp, ()).await
            };
            let (client, server) = tokio::join!(client, server);
            (client, server.map(|(conn, ())| conn))
        };

        let (client_a, server_a) = connect().await;
        let (mut client_a, mut reading) = (client_a.unwrap(), server_a.unwrap());
        let (client_b, server_b) = connect().await;
        let (_client_b, mut writing) = (client_b.unwrap(), server_b.unwrap());
        let mut got = [0u8; 3];
        client_a.write_all(b"one").await.unwrap();
        reading.read_exact(&mut got).await.unwrap();
        writing.write_all(b"one").await.unwrap();

        // Another certificate's revocation leaves the connections alone.
        std::fs::write(dir.join("ca.crl"), ca.crl(&[9], (2090, 1, 1))).unwrap();
        verifier.reload();
        client_a.write_all(b"two").await.unwrap();
        reading.read_exact(&mut got).await.unwrap();
        writing.write_all(b"two").await.unwrap();

        std::fs::write(dir.join("ca.crl"), ca.crl(&[5], (2090, 1, 1))).unwrap();
        verifier.reload();
        client_a.write_all(b"six").await.unwrap();
        let denied = reading.read_exact(&mut got).await.unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        let denied = writing.write_all(b"six").await.unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert!(connect().await.1.is_err(), "a new handshake is refused");
    }

    #[test]
    fn expiring_session_cache_enforces_ttl() {
        use rustls::server::StoresServerSessions;

        let fresh = ExpiringSessionCache::new(8, 3600);
        assert!(fresh.can_cache());
        assert!(fresh.put(b"k1".to_vec(), b"payload".to_vec()));
        assert_eq!(fresh.get(b"k1"), Some(b"payload".to_vec()));
        assert_eq!(fresh.take(b"k1"), Some(b"payload".to_vec()));
        assert_eq!(fresh.get(b"k1"), None);

        let expired = ExpiringSessionCache::new(8, 0);
        assert!(expired.put(b"k2".to_vec(), b"stale".to_vec()));
        assert_eq!(expired.get(b"k2"), None);
        assert_eq!(expired.take(b"k2"), None);
    }

    #[tokio::test]
    async fn kernel_tls_refuses_a_key_update() {
        use std::io::Write;
        use tokio::io::AsyncReadExt;
        if !kernel_tls_available() {
            wafi_common::test_env::missing("no kernel TLS here (modprobe tls)");
            return;
        }
        let (mut conn, client) = ktls_connection(TLS13_ONLY, b"x", |stream| {
            stream.conn.refresh_traffic_keys().unwrap();
            let _ = stream.write_all(b"after the update");
            let _ = stream.flush();
        })
        .await;
        // Under load the client's update can arrive before the hand-over,
        // which then (rightly) stays with rustls: nothing to test this time.
        if !conn.is_kernel() {
            eprintln!("the key update came before the kernel hand-over: skipped");
            client.join().unwrap();
            return;
        }
        let mut buf = [0u8; 64];
        let mut outcome = Ok(0);
        for _ in 0..4 {
            outcome = conn.read(&mut buf).await;
            if !matches!(outcome, Ok(n) if n > 0) {
                break;
            }
        }
        assert!(
            outcome.is_err(),
            "a key update ends the connection: {outcome:?}"
        );
        client.join().unwrap();
    }

    #[tokio::test]
    async fn tls12_clients_stay_with_rustls() {
        use std::io::Read;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut conn, client) = ktls_connection(TLS12_ONLY, b"hello", |stream| {
            let mut answer = [0u8; 5];
            stream.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"world");
        })
        .await;
        assert!(!conn.is_kernel());
        let mut got = [0u8; 5];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        conn.write_all(b"world").await.unwrap();
        conn.flush().await.unwrap();
        client.join().unwrap();
    }

    #[test]
    fn x25519_shares_are_taken_without_a_retry() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            key,
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .unwrap();
        let server_config = rustls_config(
            Arc::new(FixedCert::new(Arc::new(certified))),
            None,
            &crate::config::Edge::default(),
        )
        .unwrap();
        // As OpenSSL 3.0: an X25519 share, P-384 listed too.
        let handshake = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut client = rustls::ClientConnection::new(
                Arc::new(client_config),
                "a.test".try_into().unwrap(),
            )
            .unwrap();
            let mut server = rustls::ServerConnection::new(server_config.clone()).unwrap();
            while client.is_handshaking() || server.is_handshaking() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets().unwrap();
                let mut buf = Vec::new();
                server.write_tls(&mut buf).unwrap();
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            (
                server.negotiated_key_exchange_group().unwrap().name(),
                server.handshake_kind(),
            )
        };
        assert_eq!(
            handshake(vec![kx_group::X25519, kx_group::SECP384R1]),
            (
                rustls::NamedGroup::X25519,
                Some(rustls::HandshakeKind::Full)
            )
        );
        // Post-quantum clients get the hybrid; P-384-only clients get P-256.
        assert_eq!(
            handshake(vec![kx_group::X25519MLKEM768, kx_group::X25519]).0,
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            handshake(vec![kx_group::SECP384R1, kx_group::SECP256R1]),
            (
                rustls::NamedGroup::secp256r1,
                Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
            )
        );
    }
}
