//! Identity headers: the request headers by which an authenticating proxy,
//! a gateway or a framework in front of an application tells it who the
//! user is, or that a request is the application's own (Apache's
//! `Remote-User`, oauth2-proxy's `X-Forwarded-User`, Kong's
//! `X-Consumer-Username`, Next.js's `X-Middleware-Subrequest`, ...). They
//! are set by that proxy, never by a client: an application behind a
//! misconfigured proxy (or none) takes one sent by a client as proof of
//! identity.
//!
//! One list serves two places:
//! - the proxy removes these headers from every client request before it
//!   goes upstream, on every HTTP version and WebSocket upgrades
//!   ([`crate::site_proxy::strip_client_headers_for_dispatch`]); WaFi's
//!   own `forward_auth` and `upstream_auth` set theirs after that;
//! - API protection's `trusted_header_spoofing` check refuses a request
//!   that carries one.
//!
//! A site behind another authenticating proxy names the headers that proxy
//! sets in `trusted_identity_headers`: those are neither removed nor
//! refused.
//!
//! A name matches in any case, and with `_` for `-`: CGI, WSGI and Rack
//! applications read `X-Forwarded-User` and `X_Forwarded_User` as the same
//! variable (`HTTP_X_FORWARDED_USER`), so a client could pass the identity
//! under the other spelling (Django's CVE-2015-0219). An underscore
//! spelling is never trusted: the proxy a site trusts sends the standard
//! one.

use wafi_http_types::{HeaderMap, HeaderName};

/// Identity headers by exact name (lowercase).
pub const NAMES: &[&str] = &[
    // Apache `REMOTE_USER` as a header, Authelia, Authentik, Grafana and
    // Gitea's reverse-proxy authentication.
    "remote-user",
    "remote-groups",
    "remote-email",
    "remote-name",
    "x-remote-user",
    "x-webauth-user",
    // oauth2-proxy.
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-preferred-username",
    "x-forwarded-groups",
    "x-forwarded-access-token",
    // Kong.
    "x-credential-identifier",
    // Google Identity-Aware Proxy.
    "x-goog-iap-jwt-assertion",
    // Next.js marks its middleware's own subrequests with it.
    "x-middleware-subrequest",
    // Cloudflare Access.
    "cf-access-jwt-assertion",
    "cf-access-authenticated-user-email",
];

/// Identity headers by prefix (lowercase): every header whose name starts
/// with one.
pub const PREFIXES: &[&str] = &[
    // oauth2-proxy (`X-Auth-Request-User`, `-Email`, `-Groups`, ...).
    "x-auth-request-",
    // Kong (`X-Consumer-Id`, `X-Consumer-Username`,
    // `X-Authenticated-Userid`, `X-Authenticated-Scope`, ...).
    "x-consumer-",
    "x-authenticated-",
    // Azure App Service authentication (`X-MS-Client-Principal`, `-Id`,
    // `-Name`, `-Idp`).
    "x-ms-client-principal",
    // Google Identity-Aware Proxy (`X-Goog-Authenticated-User-Email`, `-Id`).
    "x-goog-authenticated-user-",
    // AWS Application Load Balancer authentication (`X-Amzn-Oidc-Data`,
    // `-Identity`, `-Accesstoken`).
    "x-amzn-oidc-",
    // Pomerium (`X-Pomerium-Jwt-Assertion`, `X-Pomerium-Claim-Email`, ...).
    "x-pomerium-",
    // authentik's proxy outpost (`X-authentik-username`, `-groups`, ...).
    "x-authentik-",
    // Vouch Proxy (`X-Vouch-User`, `X-Vouch-Idp-Claims-*`).
    "x-vouch-",
    // Tailscale Serve (`Tailscale-User-Login`, `-Name`, `-Profile-Pic`).
    "tailscale-user-",
];

/// The shortest name [`NAMES`] and [`PREFIXES`] match (`x-vouch-`).
const MIN_LEN: usize = 8;

/// Whether `name` (in any case, `_` read as `-`) is an identity header.
#[inline]
pub fn is_identity_header(name: &str) -> bool {
    let b = name.as_bytes();
    // Most headers fail here: every entry starts with `remote-`, `cf-`,
    // `tailscale-` or `x-` and a third byte among these (checked in the
    // tests).
    if b.len() < MIN_LEN {
        return false;
    }
    match b[0] | 0x20 {
        b'r' if b[1] | 0x20 == b'e' => {}
        b'c' if b[1] | 0x20 == b'f' => {}
        b't' if b[1] | 0x20 == b'a' => {}
        b'x' if matches!(b[1], b'-' | b'_')
            && matches!(
                b[2] | 0x20,
                b'r' | b'w' | b'f' | b'c' | b'g' | b'm' | b'a' | b'p' | b'v'
            ) => {}
        _ => return false,
    }
    NAMES.iter().any(|n| same_name(b, n.as_bytes()))
        || PREFIXES
            .iter()
            .any(|p| b.len() >= p.len() && same_name(&b[..p.len()], p.as_bytes()))
}

/// `name` spells `entry` (lowercase, `-`): in any case, `_` for `-`.
#[inline]
pub(crate) fn same_name(name: &[u8], entry: &[u8]) -> bool {
    name.len() == entry.len()
        && name.iter().zip(entry).all(|(&c, &e)| {
            let c = if c == b'_' {
                b'-'
            } else {
                c.to_ascii_lowercase()
            };
            c == e
        })
}

/// Remove `name` under every spelling a CGI application reads as it (any
/// case, `_` and `-` alike), so that what the gateway then sets, or leaves
/// out, under `name` is all a backend sees.
pub(crate) fn remove_spellings(headers: &mut HeaderMap, name: &str) {
    let fold = |c: u8| match c {
        b'_' => b'-',
        c => c.to_ascii_lowercase(),
    };
    let found: Vec<HeaderName> = headers
        .keys()
        .filter(|k| {
            let k = k.as_str().as_bytes();
            k.len() == name.len() && k.iter().zip(name.bytes()).all(|(&a, b)| fold(a) == fold(b))
        })
        .cloned()
        .collect();
    for name in &found {
        headers.remove(name);
    }
}

/// Whether `name` is an identity header that `trusted` does not name.
#[inline]
pub fn is_untrusted(name: &str, trusted: &[HeaderName]) -> bool {
    is_identity_header(name)
        && !trusted
            .iter()
            .any(|t| t.as_str().eq_ignore_ascii_case(name))
}

/// Whether `headers` carry an identity header that `trusted` does not name.
#[inline]
pub fn any_untrusted(headers: &HeaderMap, trusted: &[HeaderName]) -> bool {
    headers.keys().any(|n| is_untrusted(n.as_str(), trusted))
}

/// Remove the identity headers `trusted` does not name; whether any was.
pub fn strip_untrusted(headers: &mut HeaderMap, trusted: &[HeaderName]) -> bool {
    let found: Vec<HeaderName> = headers
        .keys()
        .filter(|n| is_untrusted(n.as_str(), trusted))
        .cloned()
        .collect();
    for name in &found {
        headers.remove(name);
    }
    !found.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_http_types::HeaderValue;

    #[test]
    fn every_listed_name_and_prefix_matches_in_any_case() {
        for name in NAMES {
            assert!(is_identity_header(name), "{name}");
            assert!(is_identity_header(&name.to_ascii_uppercase()), "{name}");
            assert!(name.len() >= MIN_LEN, "{name}");
        }
        for prefix in PREFIXES {
            for name in [prefix.to_string(), format!("{prefix}user")] {
                assert!(is_identity_header(&name), "{name}");
                assert!(is_identity_header(&name.to_ascii_uppercase()), "{name}");
            }
            assert!(prefix.len() >= MIN_LEN, "{prefix}");
        }
        for entry in NAMES.iter().chain(PREFIXES) {
            let underscored = entry.replace('-', "_");
            assert!(is_identity_header(&underscored), "{underscored}");
        }
        for name in [
            "X-Auth-Request-User",
            "X-Consumer-Username",
            "X-Authenticated-Userid",
            "X-MS-CLIENT-PRINCIPAL-NAME",
            "X-Goog-Authenticated-User-Email",
            "X-Amzn-Oidc-Data",
            "Remote-User",
            "X-Pomerium-Jwt-Assertion",
            "X-authentik-username",
            "X-Vouch-User",
            "Tailscale-User-Login",
            "Cf-Access-Authenticated-User-Email",
        ] {
            assert!(is_identity_header(name), "{name}");
        }
    }

    /// CGI, WSGI and Rack read `_` as `-` (Django's CVE-2015-0219): the
    /// underscore spellings are identity headers too, and never trusted.
    #[test]
    fn underscore_spellings_are_identity_headers_and_never_trusted() {
        for name in [
            "X_Forwarded_User",
            "remote_user",
            "X-Forwarded_Email",
            "x_auth_request_user",
            "X_MS_CLIENT_PRINCIPAL_NAME",
            "Cf_Access_Jwt_Assertion",
            "Tailscale_User_Login",
        ] {
            assert!(is_identity_header(name), "{name}");
        }
        let trusted = [HeaderName::from_static("x-forwarded-user")];
        assert!(!is_untrusted("X-Forwarded-User", &trusted));
        assert!(is_untrusted("x_forwarded_user", &trusted));
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-user", HeaderValue::from_static("proxy"));
        headers.append("x_forwarded_user", HeaderValue::from_static("client"));
        assert!(strip_untrusted(&mut headers, &trusted));
        let left: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        assert_eq!(left, ["x-forwarded-user"]);
    }

    #[test]
    fn other_headers_are_not_identity_headers() {
        for name in [
            "",
            "x",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-request-id",
            "x-remote-addr",
            "x-real-ip",
            "remote-addr",
            "authorization",
            "cookie",
            "user-agent",
            "x-auth-token",
            "x-consumer",
            "x-goog-api-key",
            "x-amzn-trace-id",
            "x-ms-request-id",
            "x-middleware-prefetch",
            "x-forwarded-user-agent",
            "x_forwarded_for",
            "cf-connecting-ip",
            "cf-ray",
            "cf-access-client-id",
            "content-type",
            "transfer-encoding",
            "tailscale",
            "x-vouch",
            "x-pomerium",
        ] {
            assert!(!is_identity_header(name), "{name}");
        }
    }

    #[test]
    fn strips_all_but_the_trusted() {
        let mut headers = HeaderMap::new();
        for name in [
            "remote-user",
            "x-forwarded-user",
            "x-forwarded-email",
            "x-auth-request-groups",
            "x-amzn-oidc-identity",
            "x-forwarded-for",
            "accept",
        ] {
            headers.append(HeaderName::from_static(name), HeaderValue::from_static("v"));
        }
        headers.append("remote-user", HeaderValue::from_static("second"));
        let trusted = [HeaderName::from_static("x-forwarded-email")];
        assert!(any_untrusted(&headers, &trusted));
        assert!(strip_untrusted(&mut headers, &trusted));
        let mut left: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["accept", "x-forwarded-email", "x-forwarded-for"]);
        assert!(!any_untrusted(&headers, &trusted));
        assert!(!strip_untrusted(&mut headers, &trusted));
    }
}
