//! The listeners' certificates from files (`[tls]` `cert_file` and
//! `certificates`): chosen by server name, read again when they change, and
//! beside ACME's.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use wafi_common::current::Current;

use super::observe::{self, Inventory, Served};
use crate::acme::Acme;
use crate::config::{CertificateFiles, Tls};

/// How often the files are read again (also on SIGHUP).
const RELOAD_EVERY: Duration = Duration::from_secs(30);

/// One certificate and key, as read.
struct Loaded {
    key: Arc<CertifiedKey>,
    /// The DNS names it is chosen for (lowercase; wildcards as `*.`).
    names: Vec<String>,
    /// For the expiry gauge and report.
    served: Option<Served>,
    contents: (Vec<u8>, Vec<u8>),
}

fn read(pair: &CertificateFiles) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let file =
        |path: &Path| std::fs::read(path).with_context(|| format!("reading {}", path.display()));
    Ok((file(&pair.cert_file)?, file(&pair.key_file)?))
}

fn parse(
    pair: &CertificateFiles,
    contents: (Vec<u8>, Vec<u8>),
    source: &'static str,
) -> anyhow::Result<Loaded> {
    let certs = CertificateDer::pem_slice_iter(&contents.0)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", pair.cert_file.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&contents.1)
        .with_context(|| format!("reading {}", pair.key_file.display()))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    // Refuses a key that is not the certificate's.
    let key = CertifiedKey::from_der(certs, key, &provider).with_context(|| {
        format!(
            "{} with {}",
            pair.cert_file.display(),
            pair.key_file.display()
        )
    })?;
    let (names, served) = match key.cert.first().map(|leaf| crate::x509::parse(leaf)) {
        Some(Ok(leaf)) => {
            let names: Vec<String> = leaf
                .dns_names()
                .unwrap_or_default()
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect();
            let served = Served {
                name: names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| leaf.subject().to_string()),
                source,
                not_before: leaf.not_before,
                not_after: leaf.not_after,
            };
            (names, Some(served))
        }
        _ => {
            tracing::warn!(cert = %pair.cert_file.display(), "cannot read the certificate's names and expiry");
            (Vec::new(), None)
        }
    };
    Ok(Loaded {
        key: Arc::new(key),
        names,
        served,
        contents,
    })
}

/// The certificates in force.
struct Table {
    pairs: Vec<Arc<Loaded>>,
    /// The first pair naming each name.
    by_name: HashMap<String, Arc<CertifiedKey>>,
}

impl Table {
    fn new(pairs: Vec<Arc<Loaded>>) -> Self {
        let mut by_name = HashMap::new();
        for loaded in &pairs {
            for name in &loaded.names {
                by_name
                    .entry(name.clone())
                    .or_insert_with(|| loaded.key.clone());
            }
        }
        Self { pairs, by_name }
    }

    /// The certificate for a name (lowercase): exact, then a wildcard one.
    fn lookup(&self, name: &str) -> Option<&Arc<CertifiedKey>> {
        if let Some(key) = self.by_name.get(name) {
            return Some(key);
        }
        let (label, rest) = name.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        self.by_name.get(&format!("*.{rest}"))
    }
}

/// The certificate files of `[tls]`, the default first in `files` mode.
pub(crate) fn configured(tls: &Tls) -> Vec<CertificateFiles> {
    match tls {
        Tls::Files {
            cert_file,
            key_file,
            certificates,
        } => std::iter::once(CertificateFiles {
            cert_file: cert_file.clone(),
            key_file: key_file.clone(),
        })
        .chain(certificates.iter().cloned())
        .collect(),
        Tls::Acme { certificates, .. } => certificates.clone(),
    }
}

/// The certificates from files, and the resolver of the listeners that have
/// any.
pub(crate) struct Certificates {
    files: Vec<CertificateFiles>,
    /// Their `source` in the expiry gauge.
    source: &'static str,
    table: Current<Table>,
    reloading: Mutex<()>,
    /// Serves the names no file certificate has.
    acme: std::sync::OnceLock<Arc<Acme>>,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates")
            .field("files", &self.files)
            .finish()
    }
}

impl Certificates {
    /// Read every pair; one that cannot be used fails the start.
    pub(crate) fn load(files: Vec<CertificateFiles>) -> anyhow::Result<Arc<Self>> {
        Self::load_as(files, "files")
    }

    /// [`load`](Self::load), reported under `source`.
    pub(crate) fn load_as(
        files: Vec<CertificateFiles>,
        source: &'static str,
    ) -> anyhow::Result<Arc<Self>> {
        let pairs = files
            .iter()
            .map(|pair| Ok(Arc::new(parse(pair, read(pair)?, source)?)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut named = HashSet::new();
        for (i, (pair, loaded)) in files.iter().zip(&pairs).enumerate() {
            let chosen = loaded.names.iter().filter(|n| named.insert((*n).clone()));
            // The first pair is also the default, which needs no name.
            if chosen.count() == 0 && i > 0 {
                tracing::warn!(cert = %pair.cert_file.display(), "never chosen: it has no DNS name an earlier certificate does not have");
            }
        }
        Ok(Arc::new(Self {
            files,
            source,
            table: Current::from_pointee(Table::new(pairs)),
            reloading: Mutex::new(()),
            acme: std::sync::OnceLock::new(),
        }))
    }

    /// Serve the other names from `acme`.
    pub(crate) fn beside(&self, acme: Arc<Acme>) {
        let _ = self.acme.set(acme);
    }

    /// Whether a file certificate is for `name`.
    pub(crate) fn covers(&self, name: &str) -> bool {
        self.table.load().lookup(name).is_some()
    }

    /// `groups` without the names the files have certificates for: ACME
    /// need not (and for a private CA's names, cannot) order those.
    pub(crate) fn not_covered(&self, groups: Vec<Vec<String>>) -> Vec<Vec<String>> {
        groups
            .into_iter()
            .map(|mut group| {
                group.retain(|name| !self.covers(name));
                group
            })
            .filter(|group| !group.is_empty())
            .collect()
    }

    /// A warning for each certificate expired or near it.
    pub(crate) fn warnings(&self) -> Vec<String> {
        let now = wafi_common::util::unix_now() as i64;
        let table = self.table.load();
        self.files
            .iter()
            .zip(&table.pairs)
            .filter_map(|(pair, loaded)| Some((pair, loaded.served.as_ref()?)))
            .filter(|(_, c)| observe::near_expiry(c.not_before, c.not_after, now))
            .map(|(pair, c)| {
                format!(
                    "certificate {} for {} {}",
                    pair.cert_file.display(),
                    c.name,
                    observe::expiry_phrase(c.not_after, now)
                )
            })
            .collect()
    }

    /// Read the files again. A pair that changed and can be used replaces
    /// the one in force; one that cannot be read or used keeps it.
    pub(crate) fn reload(&self) {
        let _turn = self.reloading.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.table.load_full();
        let mut changed: Vec<&PathBuf> = Vec::new();
        let pairs = self
            .files
            .iter()
            .zip(&current.pairs)
            .map(|(pair, old)| {
                let new = read(pair).and_then(|contents| {
                    if contents == old.contents {
                        return Ok(None);
                    }
                    parse(pair, contents, self.source).map(Some)
                });
                match new {
                    Ok(Some(new)) => {
                        changed.push(&pair.cert_file);
                        Arc::new(new)
                    }
                    Ok(None) => old.clone(),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "certificate not reloaded; keeping the one in force");
                        old.clone()
                    }
                }
            })
            .collect();
        if !changed.is_empty() {
            self.table.store(Arc::new(Table::new(pairs)));
            for cert in changed {
                tracing::info!(cert = %cert.display(), "certificate reloaded");
            }
        }
    }

    /// Reads the files again every [`RELOAD_EVERY`] and on SIGHUP.
    pub(crate) fn watch(self: &Arc<Self>) {
        if self.files.is_empty() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let mut hangup = signal(SignalKind::hangup()).ok();
            let mut tick = tokio::time::interval(RELOAD_EVERY);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    () = async {
                        match &mut hangup {
                            Some(hangup) => { hangup.recv().await; }
                            None => std::future::pending().await,
                        }
                    } => {}
                }
                let Some(certificates) = weak.upgrade() else {
                    return;
                };
                let _ = tokio::task::spawn_blocking(move || certificates.reload()).await;
            }
        });
    }
}

impl Inventory for Certificates {
    fn served(&self) -> Vec<Served> {
        let mut served: Vec<Served> = self
            .table
            .load()
            .pairs
            .iter()
            .filter_map(|loaded| loaded.served.clone())
            .collect();
        if let Some(acme) = self.acme.get() {
            served.extend(acme.served());
        }
        served
    }
}

impl rustls::server::ResolvesServerCert for Certificates {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let table = self.table.load();
        let acme = self.acme.get();
        // A CA validating a challenge gets ACME's answer only.
        let validation = acme.is_some()
            && hello
                .alpn()
                .is_some_and(|mut protocols| protocols.any(|p| p == crate::acme::ACME_TLS_ALPN));
        if !validation
            && let Some(name) = hello.server_name()
            && let Some(key) = table.lookup(&name.to_ascii_lowercase())
        {
            return Some(key.clone());
        }
        let default = || table.pairs.first().map(|loaded| loaded.key.clone());
        match acme {
            // ACME's own default comes first.
            Some(acme) => acme
                .resolve(hello)
                .or_else(|| default().filter(|_| !validation)),
            None => default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A self-signed pair for `names` written to `dir`, and its DER.
    fn pair(dir: &Path, file: &str, names: &[&str]) -> (CertificateFiles, Vec<u8>) {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let generated = rcgen::generate_simple_self_signed(names).unwrap();
        let pair = CertificateFiles {
            cert_file: dir.join(format!("{file}.pem")),
            key_file: dir.join(format!("{file}.key")),
        };
        std::fs::write(&pair.cert_file, generated.cert.pem()).unwrap();
        std::fs::write(&pair.key_file, generated.signing_key.serialize_pem()).unwrap();
        (pair, generated.cert.der().to_vec())
    }

    /// The certificate a client asking for `name` is shown.
    fn served(certificates: &Arc<Certificates>, name: Option<&str>) -> Vec<u8> {
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(certificates.clone());
        #[derive(Debug)]
        struct Any;
        impl rustls::client::danger::ServerCertVerifier for Any {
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
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
        client.enable_sni = name.is_some();
        let name = name.unwrap_or("none.invalid").to_string();
        let mut c =
            rustls::ClientConnection::new(Arc::new(client), name.try_into().unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        for _ in 0..8 {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            s.read_tls(&mut buf.as_slice()).unwrap();
            s.process_new_packets().unwrap();
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            c.read_tls(&mut buf.as_slice()).unwrap();
            c.process_new_packets().unwrap();
        }
        c.peer_certificates().unwrap()[0].to_vec()
    }

    #[test]
    fn the_certificate_is_chosen_by_name() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-certificates");
        std::fs::create_dir_all(&*dir).unwrap();
        let (default, default_der) = pair(&dir, "default", &["default.test"]);
        let (wild, wild_der) = pair(&dir, "wild", &["*.b.test", "b.test"]);
        let (exact, exact_der) = pair(&dir, "exact", &["a.b.test"]);
        let (later, _) = pair(&dir, "later", &["b.test"]);
        let certificates = Certificates::load(vec![default, wild, exact, later]).unwrap();
        for (name, der) in [
            (Some("default.test"), &default_der),
            (Some("a.b.test"), &exact_der),
            (Some("A.B.test"), &exact_der),
            (Some("c.b.test"), &wild_der),
            (Some("b.test"), &wild_der),
            // Two labels under a wildcard, unknown names and no SNI: the
            // default.
            (Some("d.c.b.test"), &default_der),
            (Some("other.test"), &default_der),
            (None, &default_der),
        ] {
            assert_eq!(served(&certificates, name), *der, "{name:?}");
        }
        assert!(certificates.covers("x.b.test") && certificates.covers("*.b.test"));
        assert!(!certificates.covers("other.test"));
        assert_eq!(
            certificates.not_covered(vec![
                vec!["a.b.test".into()],
                vec!["x.test".into(), "x.b.test".into()],
            ]),
            [vec!["x.test".to_string()]]
        );
        assert_eq!(Inventory::served(&*certificates).len(), 4);
    }

    #[test]
    fn changed_files_are_read_and_a_broken_pair_keeps_the_old_one() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-certificates-reload");
        std::fs::create_dir_all(&*dir).unwrap();
        let (default, default_der) = pair(&dir, "default", &["default.test"]);
        let (other, other_der) = pair(&dir, "other", &["other.test"]);
        let certificates = Certificates::load(vec![default.clone(), other.clone()]).unwrap();

        // A key that is not the certificate's (a renewal half written).
        std::fs::write(&default.key_file, std::fs::read(&other.key_file).unwrap()).unwrap();
        // The other pair renewed at the same time is taken.
        let (_, renewed_der) = pair(&dir, "other", &["other.test", "new.test"]);
        certificates.reload();
        assert_eq!(served(&certificates, Some("default.test")), default_der);
        assert_eq!(served(&certificates, Some("other.test")), renewed_der);
        assert_eq!(served(&certificates, Some("new.test")), renewed_der);
        assert_ne!(renewed_der, other_der);

        // Gone, then whole again.
        std::fs::remove_file(&default.cert_file).unwrap();
        certificates.reload();
        assert_eq!(served(&certificates, Some("default.test")), default_der);
        let (_, renewed_default) = pair(&dir, "default", &["default.test"]);
        certificates.reload();
        assert_eq!(served(&certificates, Some("default.test")), renewed_default);
    }

    #[test]
    fn beside_acme_the_files_come_first_and_acme_has_the_rest() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-certificates-acme");
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        let (own, own_der) = pair(&dir, "own", &["own.test"]);
        // A certificate ACME issued earlier, in its cache.
        let (cached, cached_der) = pair(&dir, "cached", &["acme.test"]);
        let bundle = [
            std::fs::read(&cached.key_file).unwrap(),
            std::fs::read(&cached.cert_file).unwrap(),
        ]
        .concat();
        std::fs::write(dir.join("certs/acme.test.pem"), bundle).unwrap();
        let tls: Tls = toml::from_str(&format!(
            "mode = \"acme\"\ncache_dir = \"{}\"\ndirectory_url = \"http://127.0.0.1:1/dir\"",
            dir.display()
        ))
        .unwrap();
        let certificates = Certificates::load(vec![own]).unwrap();
        let groups = certificates.not_covered(vec![vec!["own.test".into(), "acme.test".into()]]);
        assert_eq!(groups, [vec!["acme.test".to_string()]]);
        let client = wafi_http::client::Client::new;
        let acme = Acme::new(&tls, groups, client(), client()).unwrap();
        certificates.beside(acme);
        assert_eq!(served(&certificates, Some("own.test")), own_der);
        assert_eq!(served(&certificates, Some("acme.test")), cached_der);
        // ACME's default for the rest.
        assert_eq!(served(&certificates, Some("other.test")), cached_der);
        let sources: Vec<_> = Inventory::served(&*certificates)
            .into_iter()
            .map(|c| c.source)
            .collect();
        assert_eq!(sources, ["files", "acme"]);
    }

    #[test]
    fn a_pair_that_cannot_be_used_fails_the_start() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-certificates-broken");
        std::fs::create_dir_all(&*dir).unwrap();
        let (a, _) = pair(&dir, "a", &["a.test"]);
        let (b, _) = pair(&dir, "b", &["b.test"]);
        let mixed = CertificateFiles {
            cert_file: a.cert_file.clone(),
            key_file: b.key_file,
        };
        assert!(Certificates::load(vec![mixed]).is_err());
    }
}
