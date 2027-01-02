//! Principals from identities the gateway did not authenticate itself: what
//! a `forward_auth` service answered (`principal_header`) and a verified
//! client certificate (`client_cert_principal`). An authenticator's own
//! principal comes first; the API checks, quotas and upstreams see these as
//! they see that one.

use std::sync::Arc;

use wafi_http::router::Request;
use wafi_http_types::{HeaderMap, HeaderValue};

use crate::config::CertificateName;
use crate::edge::TlsInfo;
use crate::ext::{PRINCIPAL_HEADER, PRINCIPAL_NAME_HEADER, Principal, VerifiedAuthMethod};
use crate::forward_auth::Caller;

/// Whether the connection presented a certificate the edge verified.
pub(super) fn has_client_cert(req: &Request) -> bool {
    req.extensions()
        .get::<Arc<TlsInfo>>()
        .is_some_and(|tls| tls.client_cert.is_some())
}

/// The principal of `id`, named in the identity headers too.
fn principal(
    headers: &mut HeaderMap,
    prefix: &str,
    id: &str,
    scopes: Vec<String>,
    method: VerifiedAuthMethod,
) -> Principal {
    let principal = Principal {
        id: format!("{prefix}:{id}"),
        name: id.to_owned(),
        scopes,
        claims: [("sub".to_owned(), id.to_owned())].into(),
        auth_method: Some(method),
        data: Arc::new(()),
    };
    if let (Ok(id), Ok(name)) = (
        HeaderValue::from_str(&principal.id),
        HeaderValue::from_str(&principal.name),
    ) {
        headers.insert(PRINCIPAL_HEADER, id);
        headers.insert(PRINCIPAL_NAME_HEADER, name);
    }
    principal
}

/// The caller a `forward_auth` answer named.
pub(super) fn forwarded(headers: &mut HeaderMap, caller: Caller) -> Principal {
    principal(
        headers,
        "fwd",
        &caller.id,
        caller.scopes,
        VerifiedAuthMethod::Other,
    )
}

/// The certificate's `name`, if it has one the identity headers can carry.
fn certificate_name(der: &[u8], name: CertificateName) -> Option<String> {
    let certificate = crate::x509::parse(der).ok()?;
    let found = match name {
        CertificateName::SanUri => certificate.uri_names()?.first().map(ToString::to_string),
        CertificateName::SanDns => certificate.dns_names()?.first().map(ToString::to_string),
        CertificateName::SanEmail => certificate.email_names()?.first().map(ToString::to_string),
        CertificateName::Subject => Some(certificate.principal_subject().to_owned()),
    }?;
    (!found.is_empty() && found.len() <= 256 && !found.chars().any(char::is_control))
        .then_some(found)
}

/// The principal of the connection's verified certificate, if it has the
/// configured name.
pub(super) fn certificate(req: &mut Request, name: CertificateName) -> Option<Principal> {
    let tls = Arc::clone(req.extensions().get::<Arc<TlsInfo>>()?);
    let leaf = tls.client_cert.as_ref()?.chain.first()?;
    let found = certificate_name(leaf, name)?;
    Some(principal(
        req.headers_mut(),
        "cert",
        &found,
        Vec::new(),
        VerifiedAuthMethod::ClientCertificate,
    ))
}
