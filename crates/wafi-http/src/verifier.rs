//! The platform's certificate verifier, shared. Building one loads and
//! parses the system's root store (112 certificates on Ubuntu, 2 to 5 ms);
//! each of the gateway's TLS clients (upstreams, Redis, gRPC, TCP upstreams,
//! plugin calls) built its own, four of them at start-up. They share one now,
//! built when the first of them asks.

use std::sync::{Arc, OnceLock};

/// The platform verifier with aws-lc's default provider, built once. An
/// error (no usable root store) goes to the caller and nothing is kept, so
/// the next caller tries again.
pub fn platform() -> Result<Arc<rustls_platform_verifier::Verifier>, rustls::Error> {
    static VERIFIER: OnceLock<Arc<rustls_platform_verifier::Verifier>> = OnceLock::new();
    if let Some(verifier) = VERIFIER.get() {
        return Ok(Arc::clone(verifier));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(rustls_platform_verifier::Verifier::new(provider)?);
    Ok(Arc::clone(VERIFIER.get_or_init(|| verifier)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_client_gets_the_same_verifier() {
        let first = super::platform().expect("the system root store loads");
        let second = super::platform().unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &second));
    }
}
