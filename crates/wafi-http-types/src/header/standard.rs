//! The standard header names (the `http` crate's list, RFC 9110 and the
//! registries it follows): an index each, so that a standard name is a
//! byte, compared and hashed without its text. Generated from that list;
//! keep it sorted as it is.

use super::name::HeaderName;

/// A standard header, by its index in `NAMES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(super) enum StandardHeader {
    Accept,
    AcceptCharset,
    AcceptEncoding,
    AcceptLanguage,
    AcceptRanges,
    AccessControlAllowCredentials,
    AccessControlAllowHeaders,
    AccessControlAllowMethods,
    AccessControlAllowOrigin,
    AccessControlExposeHeaders,
    AccessControlMaxAge,
    AccessControlRequestHeaders,
    AccessControlRequestMethod,
    Age,
    Allow,
    AltSvc,
    Authorization,
    CacheControl,
    CacheStatus,
    CdnCacheControl,
    Connection,
    ContentDisposition,
    ContentEncoding,
    ContentLanguage,
    ContentLength,
    ContentLocation,
    ContentRange,
    ContentSecurityPolicy,
    ContentSecurityPolicyReportOnly,
    ContentType,
    Cookie,
    Dnt,
    Date,
    Etag,
    Expect,
    Expires,
    Forwarded,
    From,
    Host,
    IfMatch,
    IfModifiedSince,
    IfNoneMatch,
    IfRange,
    IfUnmodifiedSince,
    LastModified,
    Link,
    Location,
    MaxForwards,
    Origin,
    Pragma,
    ProxyAuthenticate,
    ProxyAuthorization,
    PublicKeyPins,
    PublicKeyPinsReportOnly,
    Range,
    Referer,
    ReferrerPolicy,
    Refresh,
    RetryAfter,
    SecWebSocketAccept,
    SecWebSocketExtensions,
    SecWebSocketKey,
    SecWebSocketProtocol,
    SecWebSocketVersion,
    Server,
    SetCookie,
    StrictTransportSecurity,
    Te,
    Trailer,
    TransferEncoding,
    UserAgent,
    Upgrade,
    UpgradeInsecureRequests,
    Vary,
    Via,
    Warning,
    WwwAuthenticate,
    XContentTypeOptions,
    XDnsPrefetchControl,
    XFrameOptions,
    XXssProtection,
}

/// The number of standard headers.
pub(super) const COUNT: usize = 81;

/// Each standard header's name, lowercase, by index.
const NAMES: [&str; COUNT] = [
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "access-control-request-headers",
    "access-control-request-method",
    "age",
    "allow",
    "alt-svc",
    "authorization",
    "cache-control",
    "cache-status",
    "cdn-cache-control",
    "connection",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-security-policy",
    "content-security-policy-report-only",
    "content-type",
    "cookie",
    "dnt",
    "date",
    "etag",
    "expect",
    "expires",
    "forwarded",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "origin",
    "pragma",
    "proxy-authenticate",
    "proxy-authorization",
    "public-key-pins",
    "public-key-pins-report-only",
    "range",
    "referer",
    "referrer-policy",
    "refresh",
    "retry-after",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-protocol",
    "sec-websocket-version",
    "server",
    "set-cookie",
    "strict-transport-security",
    "te",
    "trailer",
    "transfer-encoding",
    "user-agent",
    "upgrade",
    "upgrade-insecure-requests",
    "vary",
    "via",
    "warning",
    "www-authenticate",
    "x-content-type-options",
    "x-dns-prefetch-control",
    "x-frame-options",
    "x-xss-protection",
];

/// The index of the standard name these lowercase bytes are, if any (the
/// reference `find_any_case` is tested against).
#[cfg(test)]
pub(super) fn find(lower: &[u8]) -> Option<u8> {
    StandardHeader::from_lowercase(lower).map(|s| s as u8)
}

/// The longest standard name.
const LONGEST: usize = 35;
/// Each name padded to whole words, for compares a word at a time.
const PADDED: usize = 40;

/// Each standard name padded with zeros, and with 0x20 where it has a
/// letter: input `x` matches at a byte iff `x | mask == name`, so a
/// letter in either case and every other byte exactly.
const FOLDED: [([u8; PADDED], [u8; PADDED]); COUNT] = {
    let mut out = [([0u8; PADDED], [0u8; PADDED]); COUNT];
    let mut i = 0;
    while i < COUNT {
        let name = NAMES[i].as_bytes();
        assert!(name.len() <= LONGEST && name.len() >= 2);
        let mut j = 0;
        while j < name.len() {
            out[i].0[j] = name[j];
            if name[j].is_ascii_lowercase() {
                out[i].1[j] = 0x20;
            }
            j += 1;
        }
        i += 1;
    }
    out
};

/// Slots of the table below: 81 names in 512, found at the first slot
/// or close after it (at most the third), and a name that is not
/// standard mostly meets an empty slot at once (in 256 slots, clusters
/// made `x-forwarded-for` probe 7).
const SLOTS: usize = 512;

/// Where a name of `len` bytes with these first and last bytes (case
/// folded) is looked for first.
#[inline(always)]
const fn slot(len: usize, first: u8, last: u8) -> usize {
    (len.wrapping_mul(37) ^ (first as usize).wrapping_mul(9) ^ (last as usize).wrapping_mul(3))
        % SLOTS
}

/// The standard names by `slot`, open addressed (index + 1; 0 is empty).
const TABLE: [u8; SLOTS] = {
    let mut t = [0u8; SLOTS];
    let mut i = 0;
    while i < COUNT {
        let name = NAMES[i].as_bytes();
        let mut at = slot(name.len(), name[0], name[name.len() - 1]);
        while t[at] != 0 {
            at = (at + 1) % SLOTS;
        }
        t[at] = i as u8 + 1;
        i += 1;
    }
    t
};

/// The index of the standard name `text` is in any case, if any: `None`
/// for anything else, valid or not. No copy is folded: the length and the
/// first and last bytes pick a slot, and the one candidate there (rarely
/// two) is compared a word at a time, letters in either case. (Matching
/// a folded copy against a `match` on the names, a tree on length and
/// bytes, cost about 120 instructions a name; a perfect hash over the
/// folded copy measured slower still: the copy was the cost.)
#[inline]
pub(super) fn find_any_case(text: &[u8]) -> Option<u8> {
    let len = text.len();
    if !(2..=LONGEST).contains(&len) {
        return None;
    }
    let mut at = slot(len, text[0] | 0x20, text[len - 1] | 0x20);
    loop {
        let entry = TABLE[at];
        if entry == 0 {
            return None;
        }
        let i = entry as usize - 1;
        if NAMES[i].len() == len && eq_folded(text, &FOLDED[i].0, &FOLDED[i].1) {
            return Some(i as u8);
        }
        at = (at + 1) % SLOTS;
    }
}

/// Whether `text` (2 to `LONGEST` bytes) is `name` with its letters in
/// any case.
#[inline(always)]
fn eq_folded(text: &[u8], name: &[u8; PADDED], mask: &[u8; PADDED]) -> bool {
    let n = text.len();
    let word = |s: &[u8], at: usize| u64::from_le_bytes(s[at..at + 8].try_into().expect("8"));
    if n < 8 {
        let mut diff = 0u8;
        for j in 0..n {
            diff |= (text[j] | mask[j]) ^ name[j];
        }
        return diff == 0;
    }
    // Whole words, then the last 8 bytes (overlapping the words before).
    let mut diff = 0u64;
    let mut at = 0;
    while at + 8 <= n {
        diff |= (word(text, at) | word(mask, at)) ^ word(name, at);
        at += 8;
    }
    let last = n - 8;
    diff |= (word(text, last) | word(mask, last)) ^ word(name, last);
    diff == 0
}

/// A standard name's lowercase text, by index.
#[inline]
pub(super) fn name_at(index: u8) -> &'static str {
    NAMES[index as usize]
}

impl StandardHeader {
    /// The lowercase name.
    #[inline]
    pub(super) const fn as_str(self) -> &'static str {
        NAMES[self as usize]
    }

    /// The standard header these lowercase bytes name, if any.
    pub(super) const fn from_lowercase(name: &[u8]) -> Option<StandardHeader> {
        Some(match name {
            b"accept" => StandardHeader::Accept,
            b"accept-charset" => StandardHeader::AcceptCharset,
            b"accept-encoding" => StandardHeader::AcceptEncoding,
            b"accept-language" => StandardHeader::AcceptLanguage,
            b"accept-ranges" => StandardHeader::AcceptRanges,
            b"access-control-allow-credentials" => StandardHeader::AccessControlAllowCredentials,
            b"access-control-allow-headers" => StandardHeader::AccessControlAllowHeaders,
            b"access-control-allow-methods" => StandardHeader::AccessControlAllowMethods,
            b"access-control-allow-origin" => StandardHeader::AccessControlAllowOrigin,
            b"access-control-expose-headers" => StandardHeader::AccessControlExposeHeaders,
            b"access-control-max-age" => StandardHeader::AccessControlMaxAge,
            b"access-control-request-headers" => StandardHeader::AccessControlRequestHeaders,
            b"access-control-request-method" => StandardHeader::AccessControlRequestMethod,
            b"age" => StandardHeader::Age,
            b"allow" => StandardHeader::Allow,
            b"alt-svc" => StandardHeader::AltSvc,
            b"authorization" => StandardHeader::Authorization,
            b"cache-control" => StandardHeader::CacheControl,
            b"cache-status" => StandardHeader::CacheStatus,
            b"cdn-cache-control" => StandardHeader::CdnCacheControl,
            b"connection" => StandardHeader::Connection,
            b"content-disposition" => StandardHeader::ContentDisposition,
            b"content-encoding" => StandardHeader::ContentEncoding,
            b"content-language" => StandardHeader::ContentLanguage,
            b"content-length" => StandardHeader::ContentLength,
            b"content-location" => StandardHeader::ContentLocation,
            b"content-range" => StandardHeader::ContentRange,
            b"content-security-policy" => StandardHeader::ContentSecurityPolicy,
            b"content-security-policy-report-only" => {
                StandardHeader::ContentSecurityPolicyReportOnly
            }
            b"content-type" => StandardHeader::ContentType,
            b"cookie" => StandardHeader::Cookie,
            b"dnt" => StandardHeader::Dnt,
            b"date" => StandardHeader::Date,
            b"etag" => StandardHeader::Etag,
            b"expect" => StandardHeader::Expect,
            b"expires" => StandardHeader::Expires,
            b"forwarded" => StandardHeader::Forwarded,
            b"from" => StandardHeader::From,
            b"host" => StandardHeader::Host,
            b"if-match" => StandardHeader::IfMatch,
            b"if-modified-since" => StandardHeader::IfModifiedSince,
            b"if-none-match" => StandardHeader::IfNoneMatch,
            b"if-range" => StandardHeader::IfRange,
            b"if-unmodified-since" => StandardHeader::IfUnmodifiedSince,
            b"last-modified" => StandardHeader::LastModified,
            b"link" => StandardHeader::Link,
            b"location" => StandardHeader::Location,
            b"max-forwards" => StandardHeader::MaxForwards,
            b"origin" => StandardHeader::Origin,
            b"pragma" => StandardHeader::Pragma,
            b"proxy-authenticate" => StandardHeader::ProxyAuthenticate,
            b"proxy-authorization" => StandardHeader::ProxyAuthorization,
            b"public-key-pins" => StandardHeader::PublicKeyPins,
            b"public-key-pins-report-only" => StandardHeader::PublicKeyPinsReportOnly,
            b"range" => StandardHeader::Range,
            b"referer" => StandardHeader::Referer,
            b"referrer-policy" => StandardHeader::ReferrerPolicy,
            b"refresh" => StandardHeader::Refresh,
            b"retry-after" => StandardHeader::RetryAfter,
            b"sec-websocket-accept" => StandardHeader::SecWebSocketAccept,
            b"sec-websocket-extensions" => StandardHeader::SecWebSocketExtensions,
            b"sec-websocket-key" => StandardHeader::SecWebSocketKey,
            b"sec-websocket-protocol" => StandardHeader::SecWebSocketProtocol,
            b"sec-websocket-version" => StandardHeader::SecWebSocketVersion,
            b"server" => StandardHeader::Server,
            b"set-cookie" => StandardHeader::SetCookie,
            b"strict-transport-security" => StandardHeader::StrictTransportSecurity,
            b"te" => StandardHeader::Te,
            b"trailer" => StandardHeader::Trailer,
            b"transfer-encoding" => StandardHeader::TransferEncoding,
            b"user-agent" => StandardHeader::UserAgent,
            b"upgrade" => StandardHeader::Upgrade,
            b"upgrade-insecure-requests" => StandardHeader::UpgradeInsecureRequests,
            b"vary" => StandardHeader::Vary,
            b"via" => StandardHeader::Via,
            b"warning" => StandardHeader::Warning,
            b"www-authenticate" => StandardHeader::WwwAuthenticate,
            b"x-content-type-options" => StandardHeader::XContentTypeOptions,
            b"x-dns-prefetch-control" => StandardHeader::XDnsPrefetchControl,
            b"x-frame-options" => StandardHeader::XFrameOptions,
            b"x-xss-protection" => StandardHeader::XXssProtection,
            _ => return None,
        })
    }
}

/// `accept`
pub const ACCEPT: HeaderName = HeaderName::from_standard(StandardHeader::Accept);
/// `accept-charset`
pub const ACCEPT_CHARSET: HeaderName = HeaderName::from_standard(StandardHeader::AcceptCharset);
/// `accept-encoding`
pub const ACCEPT_ENCODING: HeaderName = HeaderName::from_standard(StandardHeader::AcceptEncoding);
/// `accept-language`
pub const ACCEPT_LANGUAGE: HeaderName = HeaderName::from_standard(StandardHeader::AcceptLanguage);
/// `accept-ranges`
pub const ACCEPT_RANGES: HeaderName = HeaderName::from_standard(StandardHeader::AcceptRanges);
/// `access-control-allow-credentials`
pub const ACCESS_CONTROL_ALLOW_CREDENTIALS: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlAllowCredentials);
/// `access-control-allow-headers`
pub const ACCESS_CONTROL_ALLOW_HEADERS: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlAllowHeaders);
/// `access-control-allow-methods`
pub const ACCESS_CONTROL_ALLOW_METHODS: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlAllowMethods);
/// `access-control-allow-origin`
pub const ACCESS_CONTROL_ALLOW_ORIGIN: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlAllowOrigin);
/// `access-control-expose-headers`
pub const ACCESS_CONTROL_EXPOSE_HEADERS: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlExposeHeaders);
/// `access-control-max-age`
pub const ACCESS_CONTROL_MAX_AGE: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlMaxAge);
/// `access-control-request-headers`
pub const ACCESS_CONTROL_REQUEST_HEADERS: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlRequestHeaders);
/// `access-control-request-method`
pub const ACCESS_CONTROL_REQUEST_METHOD: HeaderName =
    HeaderName::from_standard(StandardHeader::AccessControlRequestMethod);
/// `age`
pub const AGE: HeaderName = HeaderName::from_standard(StandardHeader::Age);
/// `allow`
pub const ALLOW: HeaderName = HeaderName::from_standard(StandardHeader::Allow);
/// `alt-svc`
pub const ALT_SVC: HeaderName = HeaderName::from_standard(StandardHeader::AltSvc);
/// `authorization`
pub const AUTHORIZATION: HeaderName = HeaderName::from_standard(StandardHeader::Authorization);
/// `cache-control`
pub const CACHE_CONTROL: HeaderName = HeaderName::from_standard(StandardHeader::CacheControl);
/// `cache-status`
pub const CACHE_STATUS: HeaderName = HeaderName::from_standard(StandardHeader::CacheStatus);
/// `cdn-cache-control`
pub const CDN_CACHE_CONTROL: HeaderName =
    HeaderName::from_standard(StandardHeader::CdnCacheControl);
/// `connection`
pub const CONNECTION: HeaderName = HeaderName::from_standard(StandardHeader::Connection);
/// `content-disposition`
pub const CONTENT_DISPOSITION: HeaderName =
    HeaderName::from_standard(StandardHeader::ContentDisposition);
/// `content-encoding`
pub const CONTENT_ENCODING: HeaderName = HeaderName::from_standard(StandardHeader::ContentEncoding);
/// `content-language`
pub const CONTENT_LANGUAGE: HeaderName = HeaderName::from_standard(StandardHeader::ContentLanguage);
/// `content-length`
pub const CONTENT_LENGTH: HeaderName = HeaderName::from_standard(StandardHeader::ContentLength);
/// `content-location`
pub const CONTENT_LOCATION: HeaderName = HeaderName::from_standard(StandardHeader::ContentLocation);
/// `content-range`
pub const CONTENT_RANGE: HeaderName = HeaderName::from_standard(StandardHeader::ContentRange);
/// `content-security-policy`
pub const CONTENT_SECURITY_POLICY: HeaderName =
    HeaderName::from_standard(StandardHeader::ContentSecurityPolicy);
/// `content-security-policy-report-only`
pub const CONTENT_SECURITY_POLICY_REPORT_ONLY: HeaderName =
    HeaderName::from_standard(StandardHeader::ContentSecurityPolicyReportOnly);
/// `content-type`
pub const CONTENT_TYPE: HeaderName = HeaderName::from_standard(StandardHeader::ContentType);
/// `cookie`
pub const COOKIE: HeaderName = HeaderName::from_standard(StandardHeader::Cookie);
/// `dnt`
pub const DNT: HeaderName = HeaderName::from_standard(StandardHeader::Dnt);
/// `date`
pub const DATE: HeaderName = HeaderName::from_standard(StandardHeader::Date);
/// `etag`
pub const ETAG: HeaderName = HeaderName::from_standard(StandardHeader::Etag);
/// `expect`
pub const EXPECT: HeaderName = HeaderName::from_standard(StandardHeader::Expect);
/// `expires`
pub const EXPIRES: HeaderName = HeaderName::from_standard(StandardHeader::Expires);
/// `forwarded`
pub const FORWARDED: HeaderName = HeaderName::from_standard(StandardHeader::Forwarded);
/// `from`
pub const FROM: HeaderName = HeaderName::from_standard(StandardHeader::From);
/// `host`
pub const HOST: HeaderName = HeaderName::from_standard(StandardHeader::Host);
/// `if-match`
pub const IF_MATCH: HeaderName = HeaderName::from_standard(StandardHeader::IfMatch);
/// `if-modified-since`
pub const IF_MODIFIED_SINCE: HeaderName =
    HeaderName::from_standard(StandardHeader::IfModifiedSince);
/// `if-none-match`
pub const IF_NONE_MATCH: HeaderName = HeaderName::from_standard(StandardHeader::IfNoneMatch);
/// `if-range`
pub const IF_RANGE: HeaderName = HeaderName::from_standard(StandardHeader::IfRange);
/// `if-unmodified-since`
pub const IF_UNMODIFIED_SINCE: HeaderName =
    HeaderName::from_standard(StandardHeader::IfUnmodifiedSince);
/// `last-modified`
pub const LAST_MODIFIED: HeaderName = HeaderName::from_standard(StandardHeader::LastModified);
/// `link`
pub const LINK: HeaderName = HeaderName::from_standard(StandardHeader::Link);
/// `location`
pub const LOCATION: HeaderName = HeaderName::from_standard(StandardHeader::Location);
/// `max-forwards`
pub const MAX_FORWARDS: HeaderName = HeaderName::from_standard(StandardHeader::MaxForwards);
/// `origin`
pub const ORIGIN: HeaderName = HeaderName::from_standard(StandardHeader::Origin);
/// `pragma`
pub const PRAGMA: HeaderName = HeaderName::from_standard(StandardHeader::Pragma);
/// `proxy-authenticate`
pub const PROXY_AUTHENTICATE: HeaderName =
    HeaderName::from_standard(StandardHeader::ProxyAuthenticate);
/// `proxy-authorization`
pub const PROXY_AUTHORIZATION: HeaderName =
    HeaderName::from_standard(StandardHeader::ProxyAuthorization);
/// `public-key-pins`
pub const PUBLIC_KEY_PINS: HeaderName = HeaderName::from_standard(StandardHeader::PublicKeyPins);
/// `public-key-pins-report-only`
pub const PUBLIC_KEY_PINS_REPORT_ONLY: HeaderName =
    HeaderName::from_standard(StandardHeader::PublicKeyPinsReportOnly);
/// `range`
pub const RANGE: HeaderName = HeaderName::from_standard(StandardHeader::Range);
/// `referer`
pub const REFERER: HeaderName = HeaderName::from_standard(StandardHeader::Referer);
/// `referrer-policy`
pub const REFERRER_POLICY: HeaderName = HeaderName::from_standard(StandardHeader::ReferrerPolicy);
/// `refresh`
pub const REFRESH: HeaderName = HeaderName::from_standard(StandardHeader::Refresh);
/// `retry-after`
pub const RETRY_AFTER: HeaderName = HeaderName::from_standard(StandardHeader::RetryAfter);
/// `sec-websocket-accept`
pub const SEC_WEBSOCKET_ACCEPT: HeaderName =
    HeaderName::from_standard(StandardHeader::SecWebSocketAccept);
/// `sec-websocket-extensions`
pub const SEC_WEBSOCKET_EXTENSIONS: HeaderName =
    HeaderName::from_standard(StandardHeader::SecWebSocketExtensions);
/// `sec-websocket-key`
pub const SEC_WEBSOCKET_KEY: HeaderName =
    HeaderName::from_standard(StandardHeader::SecWebSocketKey);
/// `sec-websocket-protocol`
pub const SEC_WEBSOCKET_PROTOCOL: HeaderName =
    HeaderName::from_standard(StandardHeader::SecWebSocketProtocol);
/// `sec-websocket-version`
pub const SEC_WEBSOCKET_VERSION: HeaderName =
    HeaderName::from_standard(StandardHeader::SecWebSocketVersion);
/// `server`
pub const SERVER: HeaderName = HeaderName::from_standard(StandardHeader::Server);
/// `set-cookie`
pub const SET_COOKIE: HeaderName = HeaderName::from_standard(StandardHeader::SetCookie);
/// `strict-transport-security`
pub const STRICT_TRANSPORT_SECURITY: HeaderName =
    HeaderName::from_standard(StandardHeader::StrictTransportSecurity);
/// `te`
pub const TE: HeaderName = HeaderName::from_standard(StandardHeader::Te);
/// `trailer`
pub const TRAILER: HeaderName = HeaderName::from_standard(StandardHeader::Trailer);
/// `transfer-encoding`
pub const TRANSFER_ENCODING: HeaderName =
    HeaderName::from_standard(StandardHeader::TransferEncoding);
/// `user-agent`
pub const USER_AGENT: HeaderName = HeaderName::from_standard(StandardHeader::UserAgent);
/// `upgrade`
pub const UPGRADE: HeaderName = HeaderName::from_standard(StandardHeader::Upgrade);
/// `upgrade-insecure-requests`
pub const UPGRADE_INSECURE_REQUESTS: HeaderName =
    HeaderName::from_standard(StandardHeader::UpgradeInsecureRequests);
/// `vary`
pub const VARY: HeaderName = HeaderName::from_standard(StandardHeader::Vary);
/// `via`
pub const VIA: HeaderName = HeaderName::from_standard(StandardHeader::Via);
/// `warning`
pub const WARNING: HeaderName = HeaderName::from_standard(StandardHeader::Warning);
/// `www-authenticate`
pub const WWW_AUTHENTICATE: HeaderName = HeaderName::from_standard(StandardHeader::WwwAuthenticate);
/// `x-content-type-options`
pub const X_CONTENT_TYPE_OPTIONS: HeaderName =
    HeaderName::from_standard(StandardHeader::XContentTypeOptions);
/// `x-dns-prefetch-control`
pub const X_DNS_PREFETCH_CONTROL: HeaderName =
    HeaderName::from_standard(StandardHeader::XDnsPrefetchControl);
/// `x-frame-options`
pub const X_FRAME_OPTIONS: HeaderName = HeaderName::from_standard(StandardHeader::XFrameOptions);
/// `x-xss-protection`
pub const X_XSS_PROTECTION: HeaderName = HeaderName::from_standard(StandardHeader::XXssProtection);

/// Every standard name, for tests.
#[cfg(test)]
pub(super) const NAMES_FOR_TESTS: [&str; COUNT] = NAMES;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_standard_name_is_found_by_its_index() {
        for (i, name) in NAMES.iter().enumerate() {
            assert_eq!(find(name.as_bytes()), Some(i as u8), "{name}");
        }
        assert_eq!(find(b"x-custom"), None);
    }

    #[test]
    fn any_case_lookup_agrees_with_the_lowercase_match_on_every_one_byte_change() {
        for name in NAMES {
            let upper = name.to_ascii_uppercase();
            assert_eq!(find_any_case(upper.as_bytes()), find(name.as_bytes()));
            for at in 0..name.len() {
                for b in 0..=255u8 {
                    let mut text = name.as_bytes().to_vec();
                    text[at] = b;
                    let lower = text.to_ascii_lowercase();
                    assert_eq!(find_any_case(&text), find(&lower), "{name} {at} {b:#x}");
                }
            }
            // One byte longer or shorter, at either end.
            let n = name.as_bytes();
            for text in [&n[1..], &n[..n.len() - 1]] {
                assert_eq!(find_any_case(text), find(text));
            }
            let longer = [n, b"s"].concat();
            assert_eq!(find_any_case(&longer), find(&longer));
        }
        for text in [&b""[..], b"a", b"x-custom", &[b'a'; 36], &[b'a'; 300]] {
            assert_eq!(find_any_case(text), None);
        }
    }
}
