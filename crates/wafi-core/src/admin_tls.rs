//! TLS for the admin listener (`[admin_tls]`), and how the gateway's own
//! commands (`xdp run`, `waf update-crs`) reach the admin API over it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Context as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;

use crate::App;
use crate::config::{CertificateFiles, Config};
use crate::edge::Certificates;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTls {
    /// The listener's certificate (chain) and key, read again when they
    /// change.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Require clients to present a certificate signed by one of these CAs
    /// (read at start). Tokens and sign-in are required as before.
    pub client_ca_file: Option<PathBuf>,
    /// What `xdp run` and `waf update-crs` present to the listener when it
    /// requires a client certificate.
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
}

impl AdminTls {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.client_cert_file.is_some() == self.client_key_file.is_some(),
            "admin_tls: client_cert_file and client_key_file go together"
        );
        anyhow::ensure!(
            self.client_cert_file.is_none() || self.client_ca_file.is_some(),
            "admin_tls: client_cert_file is for a listener with client_ca_file"
        );
        Ok(())
    }

    fn certificates(&self) -> anyhow::Result<Arc<Certificates>> {
        let pair = CertificateFiles {
            cert_file: self.cert_file.clone(),
            key_file: self.key_file.clone(),
        };
        Certificates::load_as(vec![pair], "admin").context("admin_tls")
    }

    fn client_verifier(&self) -> anyhow::Result<Option<Arc<dyn ClientCertVerifier>>> {
        let Some(file) = &self.client_ca_file else {
            return Ok(None);
        };
        let context = || format!("admin_tls.client_ca_file {}", file.display());
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(file).with_context(context)? {
            roots.add(cert.with_context(context)?)?;
        }
        let provider = crate::edge::server_provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .with_context(context)?;
        Ok(Some(verifier))
    }
}

/// Whether the admin listener is reachable from other hosts without TLS.
fn exposed(config: &Config) -> Option<String> {
    (config.admin_tls.is_none() && !config.admin_listen.ip().to_canonical().is_loopback()).then(
        || {
            format!(
                "admin_listen {} is not loopback and has no [admin_tls]: tokens and session cookies cross the network in clear unless a TLS proxy is in front",
                config.admin_listen
            )
        },
    )
}

/// The admin listener's TLS, or None for plain HTTP.
pub fn acceptor(app: &App) -> anyhow::Result<Option<tokio_rustls::TlsAcceptor>> {
    if let Some(warning) = exposed(&app.config) {
        tracing::warn!("{warning}");
    }
    let Some(tls) = &app.config.admin_tls else {
        return Ok(None);
    };
    let certificates = tls.certificates()?;
    certificates.watch();
    crate::edge::watch_certificates(app, certificates.clone());
    let mut config =
        (*crate::edge::listener_config(certificates, tls.client_verifier()?, &app.config.edge)?)
            .clone();
    config
        .alpn_protocols
        .retain(|protocol| protocol != crate::acme::ACME_TLS_ALPN);
    Ok(Some(Arc::new(config).into()))
}

/// For `check`: the files are read, and what to warn of.
pub(crate) fn check(config: &Config) -> anyhow::Result<Vec<String>> {
    let mut warnings: Vec<String> = exposed(config).into_iter().collect();
    if let Some(tls) = &config.admin_tls {
        warnings.extend(tls.certificates()?.warnings());
        tls.client_verifier()?;
        client(config, wafi_http::client::Client::builder())?;
        if tls.client_ca_file.is_some() && tls.client_cert_file.is_none() {
            warnings.push("admin_tls requires client certificates and has no client_cert_file: xdp run and waf update-crs cannot reach the admin API".into());
        }
    }
    Ok(warnings)
}

fn read_chain(file: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(file)
        .and_then(Iterator::collect)
        .with_context(|| format!("reading {}", file.display()))
}

/// Accepts exactly the certificate in the configuration's `cert_file`,
/// whatever names it has: the commands reach the listener by its address.
#[derive(Debug)]
struct Pinned {
    cert_file: PathBuf,
    leaf: Mutex<CertificateDer<'static>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut leaf = self.leaf.lock().unwrap_or_else(|e| e.into_inner());
        if *leaf != *end_entity {
            // Renewed since it was read.
            match read_chain(&self.cert_file)
                .ok()
                .and_then(|c| c.into_iter().next())
            {
                Some(renewed) if renewed == *end_entity => *leaf = renewed,
                _ => {
                    return Err(rustls::Error::General(
                        "not the certificate of admin_tls.cert_file".into(),
                    ));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client for this gateway's admin API, and the API's base URL.
pub fn client(
    config: &Config,
    builder: wafi_http::client::ClientBuilder,
) -> anyhow::Result<(wafi_http::client::Client, String)> {
    let Some(tls) = &config.admin_tls else {
        let base = format!("http://{}", config.admin_listen);
        return Ok((builder.build()?, base));
    };
    let leaf = read_chain(&tls.cert_file)?
        .into_iter()
        .next()
        .context("admin_tls.cert_file holds no certificate")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let pinned = Arc::new(Pinned {
        cert_file: tls.cert_file.clone(),
        leaf: Mutex::new(leaf),
        provider: provider.clone(),
    });
    let verified = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(pinned);
    let client_config = match (&tls.client_cert_file, &tls.client_key_file) {
        (Some(cert), Some(key)) => {
            let key = PrivateKeyDer::from_pem_file(key)
                .with_context(|| format!("reading {}", key.display()))?;
            verified.with_client_auth_cert(read_chain(cert)?, key)?
        }
        _ => verified.with_no_client_auth(),
    };
    let base = format!("https://{}", config.admin_listen);
    Ok((builder.use_preconfigured_tls(client_config).build()?, base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pin_follows_a_renewed_certificate_and_takes_no_other() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-admin-pin");
        std::fs::create_dir_all(&*dir).unwrap();
        let cert_file = dir.join("admin.pem");
        let write = || {
            let own = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
            std::fs::write(&cert_file, own.cert.pem()).unwrap();
            own.cert.der().clone()
        };
        let first = write();
        let pinned = Pinned {
            cert_file: cert_file.clone(),
            leaf: Mutex::new(first.clone()),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        };
        let accepts = |cert: &CertificateDer<'_>| {
            let name = ServerName::try_from("127.0.0.1").unwrap();
            let now = UnixTime::now();
            pinned
                .verify_server_cert(cert, &[], &name, &[], now)
                .is_ok()
        };
        assert!(accepts(&first));
        let renewed = write();
        // The listener may still serve the old one while it reloads.
        assert!(accepts(&first) && accepts(&renewed));
        assert!(!accepts(&first));
        let other = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        assert!(!accepts(other.cert.der()));
    }

    #[test]
    fn a_listener_open_to_other_hosts_without_tls_is_warned_of() {
        let mut config = Config::default();
        assert!(exposed(&config).is_none());
        config.admin_listen = "0.0.0.0:9101".parse().unwrap();
        assert!(exposed(&config).is_some_and(|w| w.contains("[admin_tls]")));
        config.admin_tls =
            Some(toml::from_str("cert_file = \"a.pem\"\nkey_file = \"a.key\"").unwrap());
        assert!(exposed(&config).is_none());
        let half = "cert_file = \"a\"\nkey_file = \"b\"\nclient_cert_file = \"c\"";
        assert!(
            toml::from_str::<AdminTls>(half)
                .unwrap()
                .validate()
                .is_err()
        );
    }
}
