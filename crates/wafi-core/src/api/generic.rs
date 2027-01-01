//! Contract-free API checks: what holds for any API, so they run on every
//! site with API protection (`[sites.<name>.api]`), with or without a
//! contract (docs/security/api-contract.md, "Checks without a contract").
//!
//! Each check states one rule that no legitimate client breaks, whatever
//! the API:
//! - [`DeviationKind::UnsignedToken`]: a JSON Web Token without a signature
//!   (`alg: none`, or an empty signature part) is not a credential
//!   (RFC 8725 §2.1, §3.1); a client sending one is forging identity.
//! - [`DeviationKind::TrustedHeaderSpoofing`]: the headers by which an
//!   authenticating proxy tells the application who the user is (Apache's
//!   `Remote-User`, oauth2-proxy's `X-Forwarded-User`, Kong's
//!   `X-Consumer-Username`, ...) or by which a framework marks its own
//!   internal subrequests (Next.js's `X-Middleware-Subrequest`) are set by
//!   that proxy or framework, never by a client.
//! - [`DeviationKind::AnonymousPrivilegeWrite`]: a write that carries no
//!   credential at all does not grant a privileged role
//!   (`"role": "administrator"`, `"is_admin": true`); that is mass
//!   assignment (OWASP API3) by an anonymous caller. A contract marking the
//!   property `readOnly` is the stronger check; this one needs none.

use wafi_http_types::HeaderName;

use super::{ContractDeviation, DeviationKind};

/// Body properties that grant a role or privilege (compared lowercase).
const ROLE_PROPERTIES: &[&str] = &[
    "role",
    "roles",
    "user_role",
    "userrole",
    "access_level",
    "user_level",
    "userlevel",
    "account_type",
    "user_type",
    "usertype",
    "capabilities",
    "permissions",
];

/// Boolean flags that grant a privilege when true (compared lowercase).
const PRIVILEGE_FLAGS: &[&str] = &[
    "admin",
    "is_admin",
    "isadmin",
    "superuser",
    "is_superuser",
    "issuperuser",
    "is_staff",
    "isstaff",
];

/// Values of a role property that are privileged (compared lowercase).
const PRIVILEGED_ROLES: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "superuser",
    "super_admin",
    "superadmin",
    "super-admin",
    "sysadmin",
    "owner",
];

/// The longest header or query value the token check decodes: a JWT in a
/// header is far smaller; longer values are not tokens worth decoding.
const MAX_TOKEN_LEN: usize = 16 * 1024;

/// JSON nesting the privilege check follows (deeper values are not read).
const MAX_DEPTH: usize = 32;

/// The contract-free checks of a request's head (method, query, headers):
/// unsigned tokens and spoofed trusted headers. `headers` are the
/// request's, names in any case. The trusted headers are the identity
/// headers the proxy removes before forwarding ([`crate::identity_headers`],
/// one list), but those the site keeps (`trusted`: its
/// `trusted_identity_headers`, set by another authenticating proxy in
/// front of it).
pub fn check_head(
    query: &str,
    headers: &[(String, String)],
    trusted: &[HeaderName],
) -> Vec<ContractDeviation> {
    let mut out = Vec::new();
    if let Some(name) = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .find(|k| crate::identity_headers::is_untrusted(k, trusted))
    {
        out.push(ContractDeviation::new(
            DeviationKind::TrustedHeaderSpoofing,
            403,
            format!(
                "header {:?} is set by an authenticating proxy, not by clients",
                name.to_ascii_lowercase()
            ),
        ));
    }
    if let Some(place) = unsigned_token(query, headers) {
        out.push(ContractDeviation::new(
            DeviationKind::UnsignedToken,
            401,
            format!("unsigned JSON Web Token in {place}"),
        ));
    }
    out
}

/// Where the request carries an unsigned JSON Web Token, if it does: a
/// header's value (after an authentication scheme such as `Bearer`), a
/// cookie's, or a query parameter's.
fn unsigned_token(query: &str, headers: &[(String, String)]) -> Option<String> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("cookie") {
            for pair in value.split(';') {
                if let Some((cookie, v)) = pair.split_once('=')
                    && is_unsigned_jwt(v.trim().trim_matches('"'))
                {
                    return Some(format!("cookie {:?}", cookie.trim()));
                }
            }
            continue;
        }
        let v = value.trim();
        // `Bearer <token>`, or any other scheme, or the token alone.
        let token = v.split_once(' ').map_or(v, |(_, t)| t.trim_start());
        if is_unsigned_jwt(token) {
            return Some(format!("header {:?}", name.to_ascii_lowercase()));
        }
    }
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        // Decoded first: the application reads `%65yJ...` as `eyJ...`.
        if is_unsigned_jwt(&super::bola::decode_query_component(v)) {
            return Some(format!(
                "query parameter {:?}",
                super::bola::decode_query_component(k)
            ));
        }
    }
    None
}

/// Whether `s` is a JWS in compact form (three base64url parts, a JSON
/// object header with an `alg`) that is not signed: `alg` is `none` in any
/// case, or the signature part is empty. The header is decoded as JWT
/// libraries (jsonwebtoken, PyJWT, jose) decode it, whatever its first
/// characters: white space before or inside the object (`{ "alg"`,
/// `\n{"alg"`), padding (`=`) and non-zero unused bits in the last
/// character are accepted.
fn is_unsigned_jwt(s: &str) -> bool {
    if s.len() > MAX_TOKEN_LEN {
        return false;
    }
    let mut parts = s.split('.').map(|p| p.trim_end_matches('='));
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let b64url = |p: &str| {
        p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if payload.is_empty() || !b64url(header) || !b64url(payload) || !b64url(signature) {
        return false;
    }
    let Some(bytes) = decode_lenient(header) else {
        return false;
    };
    // Not a JSON object: not worth parsing.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return false;
    }
    let Ok(wafi_common::json::Value::Object(jose)) =
        wafi_common::json::from_slice::<wafi_common::json::Value>(&bytes)
    else {
        return false;
    };
    let Some(alg) = jose.get("alg").and_then(|a| a.as_str()) else {
        return false;
    };
    alg.eq_ignore_ascii_case("none") || signature.is_empty()
}

/// Unpadded base64url (alphabet already checked), with the unused low bits
/// of a last partial character ignored, as lenient decoders do: `eyJ9` and
/// `e30` decode, and so does `e31`. A length of 1 mod 4 is no encoding.
fn decode_lenient(part: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let unused = match part.len() % 4 {
        0 => return wafi_common::base64::decode_url(part).ok(),
        2 => 4,
        3 => 2,
        _ => return None,
    };
    let (head, last) = part.as_bytes().split_at(part.len() - 1);
    let value = ALPHABET.iter().position(|&c| c == last[0])?;
    let mut canonical = head.to_vec();
    canonical.push(ALPHABET[value & !((1 << unused) - 1)]);
    wafi_common::base64::decode_url(&canonical).ok()
}

/// Whether the request carries anything that could be a credential: an
/// `Authorization` or `Cookie` header, a header named like a token or key
/// (`X-API-Key`, `X-Auth-Token`, ...), or a query parameter named so
/// (`access_token`, `api_key`). Deliberately broad: the privilege check
/// below concerns callers with none.
pub fn carries_credentials<'a>(
    header_names: impl IntoIterator<Item = &'a str>,
    query: &str,
) -> bool {
    let credential_name = |n: &str| {
        let n = n.to_ascii_lowercase();
        n == "authorization"
            || n == "cookie"
            || ["token", "auth", "key", "session", "secret", "signature"]
                .iter()
                .any(|w| n.contains(w))
    };
    header_names.into_iter().any(credential_name)
        || query.split('&').any(|pair| {
            let k = pair.split_once('=').map_or(pair, |(k, _)| k);
            !k.is_empty() && credential_name(&super::bola::decode_query_component(k))
        })
}

/// The contract-free check of a request's body: a write (`POST`, `PUT`,
/// `PATCH`) by a caller with no credential (`carries_credentials` false)
/// that sets a role property to a privileged role, or a privilege flag to
/// true, in a JSON or form body (at any depth).
pub fn check_body(
    method: &str,
    carries_credentials: bool,
    content_type: Option<&str>,
    body: &[u8],
) -> Option<ContractDeviation> {
    if carries_credentials
        || !matches!(
            method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        )
    {
        return None;
    }
    let body = body.trim_ascii();
    // Escapes (`%61dmin`, `\u0061dmin`) are read by the application as the
    // letters they encode: a body with any is always parsed.
    let escaped = body.iter().any(|&b| b == b'%' || b == b'\\');
    if body.is_empty() || (!escaped && !mentions_privilege(body)) {
        return None;
    }
    let media = content_type
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    let json = media == "application/json"
        || media.ends_with("+json")
        || (media.is_empty() && matches!(body.first(), Some(b'{' | b'[')));
    let form = media == "application/x-www-form-urlencoded" || (media.is_empty() && !json);
    let found = if json {
        json_privilege(body)
    } else if form {
        form_privilege(body)
    } else {
        None
    };
    found.map(|property| {
        ContractDeviation::new(
            DeviationKind::AnonymousPrivilegeWrite,
            403,
            format!("a request without credentials sets the privileged property {property:?}"),
        )
    })
}

/// A cheap filter on a body without escapes: whether it holds a word
/// every privileged role or flag contains (most bodies do not, and are not
/// parsed).
fn mentions_privilege(body: &[u8]) -> bool {
    const STEMS: &[&[u8]] = &[b"admin", b"root", b"superuser", b"owner", b"staff"];
    STEMS.iter().any(|stem| {
        body.windows(stem.len())
            .any(|w| w.eq_ignore_ascii_case(stem))
    })
}

/// Whether property `name` set to `value` grants a privilege.
fn grants_privilege(name: &str, value: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let value = value.trim();
    if ROLE_PROPERTIES.contains(&name.as_str()) {
        return PRIVILEGED_ROLES
            .iter()
            .any(|r| r.eq_ignore_ascii_case(value));
    }
    PRIVILEGE_FLAGS.contains(&name.as_str()) && (value.eq_ignore_ascii_case("true") || value == "1")
}

/// The innermost name of a form key (`data[user][role]` -> `role`,
/// `roles[]` -> `roles`).
fn form_leaf(key: &str) -> &str {
    let mut leaf = key;
    for part in key.split(['[', ']']) {
        if !part.is_empty() {
            leaf = part;
        }
    }
    leaf
}

/// The privileged property a form body sets, if any.
fn form_privilege(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    text.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        let key = super::bola::decode_query_component(k);
        let leaf = form_leaf(&key);
        grants_privilege(leaf, &super::bola::decode_query_component(v)).then(|| leaf.to_string())
    })
}

/// The privileged property a JSON body sets, if any: every member is
/// visited as read, so a duplicate key cannot hide one (a JSON parser
/// keeping the last of two `role` members would see only the second).
fn json_privilege(body: &[u8]) -> Option<String> {
    use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct Walk<'a> {
        depth: usize,
        /// The member name the value being read belongs to.
        name: Option<String>,
        found: &'a mut Option<String>,
    }

    impl Walk<'_> {
        fn scalar(&mut self, value: &str) {
            if self.found.is_none()
                && let Some(name) = &self.name
                && grants_privilege(name, value)
            {
                *self.found = Some(name.clone());
            }
        }
    }

    impl<'de> DeserializeSeed<'de> for Walk<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Walk<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(mut self, v: bool) -> Result<(), E> {
            self.scalar(if v { "true" } else { "false" });
            Ok(())
        }
        fn visit_u64<E>(mut self, v: u64) -> Result<(), E> {
            self.scalar(&v.to_string());
            Ok(())
        }
        fn visit_i64<E>(mut self, v: i64) -> Result<(), E> {
            self.scalar(&v.to_string());
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(mut self, v: &str) -> Result<(), E> {
            self.scalar(v);
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            if self.depth >= MAX_DEPTH {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(());
            }
            // An array's elements belong to the array's member (`"roles":
            // ["administrator"]`).
            while seq
                .next_element_seed(Walk {
                    depth: self.depth + 1,
                    name: self.name.clone(),
                    found: &mut *self.found,
                })?
                .is_some()
            {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                if self.depth < MAX_DEPTH {
                    map.next_value_seed(Walk {
                        depth: self.depth + 1,
                        name: Some(key),
                        found: &mut *self.found,
                    })?;
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(())
        }
    }

    let mut found = None;
    // A body that is not JSON is not this check's to judge (the contract's
    // schema, the WAF's `REQBODY_ERROR`); what was read before the error
    // still counts.
    let _ = wafi_common::json::from_slice_seed(
        body,
        Walk {
            depth: 0,
            name: None,
            found: &mut found,
        },
    );
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn b64(s: &str) -> String {
        wafi_common::base64::encode_url(s.as_bytes())
    }

    fn jwt(header: &str, signature: &str) -> String {
        format!("{}.{}.{signature}", b64(header), b64(r#"{"sub":"admin"}"#))
    }

    fn kinds(devs: &[ContractDeviation]) -> Vec<DeviationKind> {
        devs.iter().map(|d| d.kind).collect()
    }

    #[test]
    fn unsigned_tokens_are_refused_wherever_they_come() {
        let none = jwt(r#"{"alg":"none","typ":"JWT"}"#, "");
        let none_case = jwt(r#"{"alg":"nOnE"}"#, "c2ln");
        let empty_sig = jwt(r#"{"alg":"HS256"}"#, "");
        for (q, h) in [
            ("", headers(&[("Authorization", &format!("Bearer {none}"))])),
            ("", headers(&[("authorization", &none_case)])),
            (
                "",
                headers(&[("Cookie", &format!("a=1; session={empty_sig}"))]),
            ),
            ("", headers(&[("X-Access-Token", &none)])),
            ("", headers(&[("Cookie", &format!("jwt=\"{none}\""))])),
            // Padded, as lenient decoders accept it.
            (
                "",
                headers(&[("Authorization", &format!("Bearer {none}="))]),
            ),
            (&*format!("page=2&access_token={none}"), headers(&[])),
            // Percent-encoded, as the application decodes it.
            (&*format!("t=%65{}", &none[1..]), headers(&[])),
        ] {
            assert_eq!(
                kinds(&check_head(q, &h, &[])),
                [DeviationKind::UnsignedToken],
                "{q} {h:?}"
            );
        }
    }

    /// JWT libraries read a header with white space before or inside the
    /// object, and one whose last character has non-zero unused bits; so
    /// does the check.
    #[test]
    fn unsigned_tokens_are_refused_however_their_header_is_written() {
        // `{"alg":"none"}` is 14 bytes, 19 characters: the last has two
        // unused bits, here set.
        let canonical = jwt(r#"{"alg":"none"}"#, "");
        let (header, rest) = canonical.split_once('.').unwrap();
        assert_eq!(header.len() % 4, 3);
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = header.as_bytes()[header.len() - 1];
        let at = ALPHABET.iter().position(|&c| c == last).unwrap();
        assert_eq!(at & 3, 0);
        let non_canonical = format!(
            "{}{}.{rest}",
            &header[..header.len() - 1],
            ALPHABET[at | 3] as char
        );
        assert!(wafi_common::base64::decode_url(non_canonical.split('.').next().unwrap()).is_err());
        for token in [
            jwt(r#" {"alg":"none"}"#, ""),
            jwt("\n{\"alg\":\"none\"}", ""),
            jwt("\r\n\t{ \"alg\" : \"NONE\" }", "c2ln"),
            jwt(r#"{ "typ": "JWT", "alg": "none" }"#, ""),
            non_canonical,
        ] {
            assert_eq!(
                kinds(&check_head(
                    "",
                    &headers(&[("Authorization", &format!("Bearer {token}"))]),
                    &[]
                )),
                [DeviationKind::UnsignedToken],
                "{token}"
            );
        }
    }

    /// Only a JSON object naming no signature counts: signed tokens, however
    /// their header is written, and three-part values that are not JWTs pass.
    #[test]
    fn signed_and_garbage_three_part_values_pass() {
        for value in [
            jwt(r#"{"alg":"HS256","typ":"JWT"}"#, "c2lnbmF0dXJl"),
            jwt(" \n{ \"alg\": \"ES256\" }", "c2lnbmF0dXJl"),
            // Not an object, or no `alg`.
            jwt(r#"[{"alg":"none"}]"#, ""),
            jwt(r#""none""#, ""),
            jwt(r#"{"typ":"JWT"}"#, ""),
            jwt(r#"{"alg":"none""#, ""),
            "www.example.com".to_string(),
            "1.2.3".to_string(),
            "abc.def.ghi".to_string(),
            "v1.2.0-rc1".to_string(),
            "a.b.c.d".to_string(),
            "x.y.".to_string(),
        ] {
            for (q, h) in [
                (
                    "",
                    headers(&[("Authorization", &format!("Bearer {value}"))]),
                ),
                ("", headers(&[("X-Version", value.as_str())])),
                ("", headers(&[("Cookie", &format!("v={value}"))])),
                (&*format!("next={value}"), headers(&[])),
            ] {
                assert!(check_head(q, &h, &[]).is_empty(), "{q} {h:?}");
            }
        }
    }

    #[test]
    fn signed_tokens_and_other_values_pass() {
        let signed = jwt(r#"{"alg":"RS256","kid":"k1"}"#, "c2lnbmF0dXJl");
        for (q, h) in [
            (
                "",
                headers(&[("Authorization", &format!("Bearer {signed}"))]),
            ),
            (
                "",
                headers(&[("Cookie", &format!("session={signed}; theme=dark"))]),
            ),
            // Two parts is not a JWS.
            (
                "",
                headers(&[(
                    "Authorization",
                    "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.xyz456abc789efg123",
                )]),
            ),
            // Not a JOSE header.
            ("", headers(&[("Authorization", "Bearer eyJhbGci.e30.")])),
            ("", headers(&[("Authorization", "Basic dXNlcjpwYXNz")])),
            ("q=eyJ&next=1", headers(&[("Accept", "application/json")])),
        ] {
            assert!(check_head(q, &h, &[]).is_empty(), "{q} {h:?}");
        }
    }

    #[test]
    fn trusted_proxy_headers_from_clients_are_refused() {
        for name in [
            "X-Remote-User",
            "Remote-User",
            "x-webauth-user",
            "X-Middleware-Subrequest",
        ] {
            let devs = check_head("", &headers(&[("Host", "a"), (name, "admin")]), &[]);
            assert_eq!(
                kinds(&devs),
                [DeviationKind::TrustedHeaderSpoofing],
                "{name}"
            );
            assert_eq!(devs[0].status, 403);
        }
        assert!(
            check_head(
                "",
                &headers(&[
                    ("User-Agent", "curl/8"),
                    ("X-Request-Id", "1"),
                    ("X-User-Agent", "x"),
                    ("X-Forwarded-For", "203.0.113.1"),
                ]),
                &[]
            )
            .is_empty()
        );
    }

    #[test]
    fn identity_headers_by_prefix_are_refused_and_trusted_ones_pass() {
        for name in [
            "X-Auth-Request-User",
            "X-Consumer-Username",
            "X-Authenticated-Userid",
            "X-MS-Client-Principal-Name",
            "X-Goog-Authenticated-User-Email",
            "X-Amzn-Oidc-Identity",
        ] {
            let devs = check_head("", &headers(&[(name, "admin")]), &[]);
            assert_eq!(
                kinds(&devs),
                [DeviationKind::TrustedHeaderSpoofing],
                "{name}"
            );
        }
        // A site behind another authenticating proxy trusts what it sets,
        // and only that.
        let trusted = [HeaderName::from_static("x-forwarded-user")];
        let sent = headers(&[("X-Forwarded-User", "alice")]);
        assert!(check_head("", &sent, &trusted).is_empty());
        let sent = headers(&[("X-Forwarded-User", "alice"), ("Remote-User", "admin")]);
        assert_eq!(
            kinds(&check_head("", &sent, &trusted)),
            [DeviationKind::TrustedHeaderSpoofing]
        );
    }

    #[test]
    fn credentials_are_recognised_broadly() {
        assert!(carries_credentials(["Host", "Cookie"], ""));
        assert!(carries_credentials(["authorization"], ""));
        assert!(carries_credentials(["X-API-Key"], ""));
        assert!(carries_credentials(["x-pmf-token"], ""));
        assert!(carries_credentials(["Host"], "access_token=abc"));
        assert!(carries_credentials(["Host"], "api%5Fkey=abc"));
        assert!(!carries_credentials(
            ["Host", "Content-Type", "Accept"],
            "page=1&q=x"
        ));
    }

    #[test]
    fn anonymous_privileged_writes_are_refused() {
        let json = Some("application/json");
        let form = Some("application/x-www-form-urlencoded");
        for (ct, body) in [
            (json, &br#"{"username":"eve","role":"administrator"}"#[..]),
            (json, br#"{"user":{"profile":{"is_admin":true}}}"#),
            (json, br#"{"roles":["user","ADMIN"]}"#),
            (json, br#"{"isAdmin":1}"#),
            // The first of two duplicate members counts too.
            (json, br#"{"role":"admin","role":"user"}"#),
            (
                Some("application/vnd.api+json"),
                br#"{"data":{"attributes":{"user_level":"Owner"}}}"#,
            ),
            (form, b"username=eve&role=administrator"),
            (
                form,
                b"action=save_user&data%5Buser%5D%5Brole%5D=administrator",
            ),
            (form, b"user_type=super_admin"),
            (None, br#"{"role":"root"}"#),
            (None, b"name=x&is_superuser=true"),
            // Escaped, as the application reads them.
            (form, b"username=eve&role=%61dministrator"),
            (form, b"username=eve&r%6Fle=administrator"),
            (json, br#"{"role":"\u0061dministrator"}"#),
            (json, br#"{"r\u006fle":"administrator"}"#),
        ] {
            let dev = check_body("POST", false, ct, body)
                .unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(body)));
            assert_eq!(dev.kind, DeviationKind::AnonymousPrivilegeWrite);
            assert_eq!(dev.status, 403);
        }
        assert!(check_body("PATCH", false, json, br#"{"is_staff":"true"}"#).is_some());
    }

    #[test]
    fn ordinary_and_authenticated_writes_pass() {
        let json = Some("application/json");
        let form = Some("application/x-www-form-urlencoded");
        for (method, creds, ct, body) in [
            // Self-registration with an ordinary role.
            ("POST", false, form, &b"username=eve&role=subscriber"[..]),
            (
                "POST",
                false,
                json,
                br#"{"role":"customer","is_admin":false}"#,
            ),
            // An administrator, signed in, creating another.
            (
                "POST",
                true,
                json,
                br#"{"username":"bob","role":"administrator"}"#,
            ),
            // Reads, and properties that only mention the words.
            ("GET", false, json, br#"{"role":"admin"}"#),
            (
                "POST",
                false,
                json,
                br#"{"comment":"role: admin","admin_note":"x"}"#,
            ),
            ("POST", false, json, br#"{"type":"admin","admin":"yes"}"#),
            ("POST", false, Some("text/plain"), b"role=administrator"),
            (
                "POST",
                false,
                Some("multipart/form-data; boundary=x"),
                b"role=administrator",
            ),
            ("POST", false, json, b"{not json"),
            ("POST", false, json, b""),
        ] {
            assert!(
                check_body(method, creds, ct, body).is_none(),
                "{method} {}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn deep_json_is_bounded() {
        let mut body = String::new();
        for _ in 0..200 {
            body.push_str(r#"{"a":"#);
        }
        body.push_str(r#"{"role":"admin"}"#);
        for _ in 0..200 {
            body.push('}');
        }
        // The parser's own depth limit refuses it; nothing is found below
        // the walk's depth limit, and nothing panics.
        assert!(check_body("POST", false, Some("application/json"), body.as_bytes()).is_none());
        let wide = format!(r#"[{}{{"role":"admin"}}]"#, "1,".repeat(10_000));
        assert!(check_body("POST", false, Some("application/json"), wide.as_bytes()).is_some());
    }
}
