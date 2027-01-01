//! Client certificates (`[client_certs]`): they chain to the CAs and are
//! checked against the revocation lists, which are read again when their
//! files change.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use wafi_common::current::Current;

/// How often the revocation list files are read again (also on SIGHUP).
const RELOAD_EVERY: Duration = Duration::from_secs(30);
/// A list this close to its next update is warned about, hourly.
const WARN_BEFORE_SECS: i64 = 24 * 3600;
const WARN_EVERY_SECS: i64 = 3600;

/// Verifies client certificates against the CAs and the revocation lists in
/// force. A client without a certificate passes; sites decide.
pub struct ClientVerifier {
    roots: Arc<rustls::RootCertStore>,
    crl_files: Vec<PathBuf>,
    /// Signature checks and CA hints, which do not depend on the lists.
    base: Arc<dyn ClientCertVerifier>,
    in_force: Current<InForce>,
    /// Raised when the lists change: open connections are judged again.
    generation: AtomicU64,
    warned: AtomicI64,
}

struct InForce {
    verifier: Arc<dyn ClientCertVerifier>,
    lists: Lists,
}

#[derive(Default)]
struct Lists {
    der: Vec<CertificateRevocationListDer<'static>>,
    /// The earliest next update among them, in Unix seconds.
    next_update: Option<i64>,
}

impl Lists {
    /// Every file must hold at least one list: an empty or wrong file would
    /// otherwise turn revocation checking off.
    fn read(files: &[PathBuf]) -> anyhow::Result<Self> {
        let mut lists = Self::default();
        for file in files {
            let context = || format!("client_certs: {}", file.display());
            let found = CertificateRevocationListDer::pem_file_iter(file)
                .with_context(context)?
                .collect::<Result<Vec<_>, _>>()
                .with_context(context)?;
            anyhow::ensure!(
                !found.is_empty(),
                "client_certs: no revocation list in {}",
                file.display()
            );
            for list in &found {
                let next = crate::x509::crl_next_update(list).with_context(context)?;
                lists.next_update = Some(lists.next_update.map_or(next, |n| n.min(next)));
            }
            lists.der.extend(found);
        }
        Ok(lists)
    }
}

impl std::fmt::Debug for ClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientVerifier")
            .field("crl_files", &self.crl_files)
            .finish_non_exhaustive()
    }
}

/// Unknown revocation status and an outdated list both refuse.
fn webpki(
    roots: Arc<rustls::RootCertStore>,
    lists: &Lists,
) -> anyhow::Result<Arc<dyn ClientCertVerifier>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider)
        .allow_unauthenticated();
    if !lists.der.is_empty() {
        builder = builder
            .with_crls(lists.der.iter().cloned())
            .enforce_revocation_expiration();
    }
    Ok(builder.build()?)
}

impl ClientVerifier {
    pub fn new(certs: &crate::config::ClientCerts) -> anyhow::Result<Arc<Self>> {
        let context = || format!("client_certs: {}", certs.ca_file.display());
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&certs.ca_file).with_context(context)? {
            roots.add(cert.with_context(context)?)?;
        }
        anyhow::ensure!(
            !roots.is_empty(),
            "client_certs: no CA in {}",
            certs.ca_file.display()
        );
        let roots = Arc::new(roots);
        let lists = Lists::read(&certs.crl_files)?;
        let verifier = Self {
            base: webpki(roots.clone(), &Lists::default())?,
            in_force: Current::from_pointee(InForce {
                verifier: webpki(roots.clone(), &lists)?,
                lists,
            }),
            roots,
            crl_files: certs.crl_files.clone(),
            generation: AtomicU64::new(0),
            warned: AtomicI64::new(0),
        };
        verifier.warn_if_outdated();
        Ok(Arc::new(verifier))
    }

    /// Reads the revocation lists again and puts them in force if they
    /// changed. Files that cannot be used leave the lists in force as they
    /// are (which go on to expire).
    pub fn reload(&self) {
        let read = Lists::read(&self.crl_files).and_then(|lists| {
            if lists.der == self.in_force.load().lists.der {
                return Ok(None);
            }
            let verifier = webpki(self.roots.clone(), &lists)?;
            Ok(Some(InForce { verifier, lists }))
        });
        match read {
            Ok(Some(next)) => {
                self.in_force.store(Arc::new(next));
                self.generation.fetch_add(1, Ordering::Release);
                self.warned.store(0, Ordering::Relaxed);
                tracing::info!("client certificate revocation lists reloaded");
            }
            Ok(None) => {}
            Err(e) => tracing::error!(
                error = %format!("{e:#}"),
                "client certificate revocation lists not reloaded; those in force stay"
            ),
        }
        self.warn_if_outdated();
    }

    fn warn_if_outdated(&self) {
        let Some(next) = self.in_force.load().lists.next_update else {
            return;
        };
        let now = i64::try_from(UnixTime::now().as_secs()).unwrap_or(i64::MAX);
        let left = next.saturating_sub(now);
        if left > WARN_BEFORE_SECS
            || now.saturating_sub(self.warned.load(Ordering::Relaxed)) < WARN_EVERY_SECS
        {
            return;
        }
        self.warned.store(now, Ordering::Relaxed);
        if left <= 0 {
            tracing::error!(
                "a client certificate revocation list is past its next update: \
                 the certificates it covers are refused until it is replaced"
            );
        } else {
            tracing::warn!(
                hours = left / 3600,
                "a client certificate revocation list nears its next update, \
                 after which the certificates it covers are refused"
            );
        }
    }

    /// Reads the lists again every [`RELOAD_EVERY`] and on SIGHUP, while the
    /// verifier is in use. Needs a Tokio runtime.
    pub(crate) fn watch(self: &Arc<Self>) {
        if self.crl_files.is_empty() {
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
                let Some(verifier) = weak.upgrade() else {
                    return;
                };
                let _ = tokio::task::spawn_blocking(move || verifier.reload()).await;
            }
        });
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Whether a chain (leaf first) is accepted now.
    pub(crate) fn accepts(&self, chain: &[CertificateDer<'_>]) -> bool {
        chain.split_first().is_some_and(|(leaf, intermediates)| {
            self.verify_client_cert(leaf, intermediates, UnixTime::now())
                .is_ok()
        })
    }
}

impl ClientCertVerifier for ClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.base.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.base.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.base.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.in_force
            .load()
            .verifier
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.base.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.base.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.base.supported_verify_schemes()
    }
}

/// Loads `[client_certs]` as the gateway would, for `check`.
pub fn check_client_certs(certs: &crate::config::ClientCerts) -> anyhow::Result<String> {
    let verifier = ClientVerifier::new(certs)?;
    let lists = &verifier.in_force.load().lists;
    let now = i64::try_from(UnixTime::now().as_secs()).unwrap_or(i64::MAX);
    Ok(format!(
        "client certificates: CAs {}, {} revocation list(s){}",
        certs.ca_file.display(),
        lists.der.len(),
        if lists.next_update.is_some_and(|next| next <= now) {
            " (WARNING: one is past its next update; its certificates are refused)"
        } else {
            ""
        }
    ))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams,
        ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, RevocationReason,
        RevokedCertParams, SerialNumber,
    };

    pub(in crate::edge) struct Ca {
        pub pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    pub(in crate::edge) struct Leaf {
        pub der: CertificateDer<'static>,
        pub key: KeyPair,
    }

    impl Ca {
        pub fn new(name: &str) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            let pem = params.self_signed(&key).unwrap().pem();
            Self {
                pem,
                issuer: Issuer::new(params, key),
            }
        }

        pub fn client(&self, serial: u8) -> Leaf {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["alice".to_string()]).unwrap();
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            params.serial_number = Some(SerialNumber::from(vec![serial]));
            Leaf {
                der: params.signed_by(&key, &self.issuer).unwrap().der().clone(),
                key,
            }
        }

        /// A list revoking `serials`, valid until `next_update`.
        pub fn crl(&self, serials: &[u8], next_update: (i32, u8, u8)) -> String {
            let date = rcgen::date_time_ymd;
            CertificateRevocationListParams {
                this_update: date(2020, 1, 1),
                next_update: date(next_update.0, next_update.1, next_update.2),
                crl_number: SerialNumber::from(vec![1]),
                issuing_distribution_point: None,
                revoked_certs: serials
                    .iter()
                    .map(|&serial| RevokedCertParams {
                        serial_number: SerialNumber::from(vec![serial]),
                        revocation_time: date(2020, 1, 1),
                        reason_code: Some(RevocationReason::KeyCompromise),
                        invalidity_date: None,
                    })
                    .collect(),
                key_identifier_method: KeyIdMethod::Sha256,
            }
            .signed_by(&self.issuer)
            .unwrap()
            .pem()
            .unwrap()
        }
    }

    const FUTURE: (i32, u8, u8) = (2090, 1, 1);

    struct Files {
        dir: wafi_common::scratch::Scratch,
        certs: crate::config::ClientCerts,
    }

    fn files(ca_pem: &str, crl: Option<&str>) -> Files {
        let dir = wafi_common::scratch::Scratch::dir("wafi-crl");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), ca_pem).unwrap();
        let crl_files = crl
            .map(|crl| {
                std::fs::write(dir.join("ca.crl"), crl).unwrap();
                dir.join("ca.crl")
            })
            .into_iter()
            .collect();
        let certs = crate::config::ClientCerts {
            ca_file: dir.join("ca.pem"),
            crl_files,
        };
        Files { dir, certs }
    }

    #[test]
    fn refuses_revoked_unknown_and_outdated() {
        let ca = Ca::new("one");
        let (good, revoked) = (ca.client(1), ca.client(2));
        let f = files(&ca.pem, Some(&ca.crl(&[2], FUTURE)));
        let verifier = ClientVerifier::new(&f.certs).unwrap();
        assert!(verifier.accepts(std::slice::from_ref(&good.der)));
        assert!(!verifier.accepts(std::slice::from_ref(&revoked.der)));

        // A CA with no list: the status of its certificates is unknown.
        let other = Ca::new("two");
        let stranger = other.client(1);
        let f = files(
            &format!("{}{}", ca.pem, other.pem),
            Some(&ca.crl(&[], FUTURE)),
        );
        let verifier = ClientVerifier::new(&f.certs).unwrap();
        assert!(verifier.accepts(std::slice::from_ref(&good.der)));
        assert!(!verifier.accepts(std::slice::from_ref(&stranger.der)));

        // A list past its next update.
        let f = files(&ca.pem, Some(&ca.crl(&[], (2021, 1, 1))));
        let verifier = ClientVerifier::new(&f.certs).unwrap();
        assert!(!verifier.accepts(std::slice::from_ref(&good.der)));
        let summary = check_client_certs(&f.certs).unwrap();
        assert!(summary.contains("past its next update"), "{summary}");

        // Without lists nothing is checked for revocation.
        let f = files(&ca.pem, None);
        let verifier = ClientVerifier::new(&f.certs).unwrap();
        assert!(verifier.accepts(std::slice::from_ref(&revoked.der)));
    }

    #[test]
    fn a_file_without_a_list_is_refused() {
        let ca = Ca::new("one");
        for content in ["", "not a list", ca.pem.as_str()] {
            let f = files(&ca.pem, Some(content));
            let error = ClientVerifier::new(&f.certs).unwrap_err();
            assert!(
                format!("{error:#}").contains("no revocation list"),
                "{error:#}"
            );
        }
        let truncated = &ca.crl(&[], FUTURE)[..60];
        let f = files(&ca.pem, Some(truncated));
        assert!(ClientVerifier::new(&f.certs).is_err());
    }

    #[test]
    fn reloads_changed_lists_and_keeps_them_when_the_new_file_is_broken() {
        let ca = Ca::new("one");
        let client = ca.client(7);
        let chain = std::slice::from_ref(&client.der);
        let f = files(&ca.pem, Some(&ca.crl(&[], FUTURE)));
        let verifier = ClientVerifier::new(&f.certs).unwrap();
        verifier.reload();
        assert_eq!(verifier.generation(), 0, "unchanged files");
        assert!(verifier.accepts(chain));

        std::fs::write(f.dir.join("ca.crl"), ca.crl(&[7], FUTURE)).unwrap();
        verifier.reload();
        assert_eq!(verifier.generation(), 1);
        assert!(!verifier.accepts(chain));

        for broken in ["", "garbage"] {
            std::fs::write(f.dir.join("ca.crl"), broken).unwrap();
            verifier.reload();
            assert_eq!(verifier.generation(), 1);
            assert!(!verifier.accepts(chain), "the revocation stays in force");
        }
        std::fs::remove_file(f.dir.join("ca.crl")).unwrap();
        verifier.reload();
        assert!(!verifier.accepts(chain));
    }
}
