//! ACME Renewal Information (RFC 9773): the name a CA knows a certificate
//! by, the window it suggests renewing in, and when to renew.

use std::time::Duration;

use serde::Deserialize;
use wafi_common::codec::base64;

/// How often a CA that gives no `Retry-After` is asked again, and the
/// bounds its `Retry-After` is held to.
const CHECK_DEFAULT: i64 = 6 * 3600;
const CHECK_MIN: i64 = 600;
const CHECK_MAX: i64 = 86_400;

/// A certificate's identifier (RFC 9773 §4.1): the authority key identifier
/// and the serial number, each base64url, joined by a dot.
pub fn cert_id(leaf: &[u8]) -> Option<String> {
    let certificate = crate::x509::parse(leaf).ok()?;
    let (key_id, serial) = certificate.key_id_and_serial()?;
    Some(format!(
        "{}.{}",
        base64::encode_url(key_id),
        base64::encode_url(serial)
    ))
}

/// The CA's suggested renewal window, Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

impl Window {
    /// A `renewalInfo` response body.
    pub fn parse(body: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Suggested {
            start: String,
            end: String,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Body {
            suggested_window: Suggested,
        }
        let body: Body = wafi_common::json::from_slice(body).ok()?;
        let start = rfc3339(&body.suggested_window.start)?;
        let end = rfc3339(&body.suggested_window.end)?;
        (end > start).then_some(Self { start, end })
    }

    /// A time in the window, `random` choosing where.
    pub fn pick(&self, random: u64) -> i64 {
        let span = self.end.saturating_sub(self.start).unsigned_abs();
        self.start
            .saturating_add(i64::try_from(random % span.max(1)).unwrap_or(0))
    }
}

/// When to ask a CA again, from its `Retry-After`.
pub fn next_check(now: i64, retry_after: Option<Duration>) -> i64 {
    let after = retry_after.map_or(CHECK_DEFAULT, |d| {
        i64::try_from(d.as_secs()).unwrap_or(CHECK_MAX)
    });
    now.saturating_add(after.clamp(CHECK_MIN, CHECK_MAX))
}

/// When a certificate is to be renewed: at the time picked from the CA's
/// window (`suggested`), else with a third of the lifetime left (30 days of
/// Let's Encrypt's 90; two of a 6-day certificate). A suggestion is held to
/// a sixth of the lifetime before expiry, so that a wrong window cannot
/// let a certificate lapse, and to a little after issue, so that it cannot
/// have a new certificate replaced over and over.
pub fn renew_at(not_before: i64, not_after: i64, suggested: Option<i64>) -> i64 {
    let lifetime = not_after.saturating_sub(not_before).max(0);
    let Some(at) = suggested else {
        return not_after.saturating_sub(lifetime / 3);
    };
    let earliest = not_before.saturating_add((lifetime / 10).min(3600));
    let latest = not_after.saturating_sub(lifetime / 6);
    at.max(earliest).min(latest)
}

/// An RFC 3339 date-time as Unix seconds (fractions dropped).
pub fn rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = b.get(range)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, d| n * 10 + i64::from(d - b'0')))
    };
    let is = |i: usize, c: u8| b.get(i).is_some_and(|x| x.eq_ignore_ascii_case(&c));
    if !(is(4, b'-') && is(7, b'-') && is(10, b'T') && is(13, b':') && is(16, b':')) {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut at = 19;
    if is(at, b'.') {
        let fraction = b[at + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if fraction == 0 {
            return None;
        }
        at += 1 + fraction;
    }
    let offset = match b.get(at..)? {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (h, m) = (digits(at + 1..at + 3)?, digits(at + 4..at + 6)?);
            if h > 23 || m > 59 {
                return None;
            }
            let seconds = h * 3600 + m * 60;
            if *sign == b'+' { seconds } else { -seconds }
        }
        _ => return None,
    };
    Some(
        crate::x509::days_from_civil(year, month, day) * 86_400
            + hour * 3600
            + minute * 60
            + second
            - offset,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_windows() {
        assert_eq!(rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339("2025-01-02T04:00:00Z"), Some(1_735_790_400));
        assert_eq!(rfc3339("2025-01-02T05:30:00.25+01:30"), Some(1_735_790_400));
        assert_eq!(rfc3339("2025-01-02T03:00:00-01:00"), Some(1_735_790_400));
        for bad in [
            "",
            "2025-01-02",
            "2025-13-02T04:00:00Z",
            "2025-01-02T04:00:00",
            "2025-01-02T04:00:00.Z",
            "2025-01-02T04:00:00Zx",
            "2025-01-02T04:00:00+0100",
            "+025-01-02T04:00:00Z",
        ] {
            assert_eq!(rfc3339(bad), None, "{bad:?}");
        }
        let window = Window::parse(
            br#"{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"},"explanationURL":"https://ca/x"}"#,
        )
        .unwrap();
        assert_eq!(window.pick(0), window.start);
        assert!((window.start..window.end).contains(&window.pick(u64::MAX)));
        // An empty or backwards window is no window.
        assert_eq!(
            Window::parse(
                br#"{"suggestedWindow":{"start":"2025-01-03T04:00:00Z","end":"2025-01-02T04:00:00Z"}}"#
            ),
            None
        );
        assert_eq!(Window::parse(b"{}"), None);
    }

    #[test]
    fn renewal_follows_the_ca_within_bounds() {
        let (start, day) = (1_000_000, 86_400);
        let end = start + 90 * day;
        assert_eq!(renew_at(start, end, None), start + 60 * day);
        // Earlier (a revocation) and later than the default are followed.
        assert_eq!(renew_at(start, end, Some(start + day)), start + day);
        assert_eq!(
            renew_at(start, end, Some(start + 70 * day)),
            start + 70 * day
        );
        // Not past a sixth of the lifetime left, nor right after issue.
        assert_eq!(renew_at(start, end, Some(end + day)), end - 15 * day);
        assert_eq!(renew_at(start, end, Some(0)), start + 3600);
    }

    #[test]
    fn retry_after_is_bounded() {
        assert_eq!(next_check(0, None), CHECK_DEFAULT);
        assert_eq!(next_check(0, Some(Duration::from_secs(1))), CHECK_MIN);
        assert_eq!(next_check(0, Some(Duration::from_secs(7200))), 7200);
        assert_eq!(
            next_check(0, Some(Duration::from_secs(u64::MAX))),
            CHECK_MAX
        );
    }

    #[test]
    fn a_certificate_is_named_by_key_identifier_and_serial() {
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let mut leaf = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap();
        leaf.use_authority_key_identifier_extension = true;
        leaf.serial_number = Some(rcgen::SerialNumber::from_slice(&[0x00, 0x87, 0x65]));
        let cert = leaf
            .signed_by(&rcgen::KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        let id = cert_id(cert.der()).unwrap();
        let (key_id, serial) = id.split_once('.').unwrap();
        assert!(base64::decode_url(key_id).unwrap().len() >= 20);
        // The INTEGER's contents as encoded, its leading zero included.
        assert_eq!(base64::decode_url(serial).unwrap(), [0x00, 0x87, 0x65]);
        // Without an authority key identifier there is no name.
        let plain = rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        assert_eq!(cert_id(plain.cert.der()), None);
        assert_eq!(cert_id(b"junk"), None);
    }
}
