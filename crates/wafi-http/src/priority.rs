//! RFC 9218 extensible priorities: a response's urgency and whether it is
//! useful in parts, from the `priority` request header, the origin's
//! `priority` response header and HTTP/2's PRIORITY_UPDATE.

use wafi_http_types::HeaderName;

pub(crate) static PRIORITY: HeaderName = HeaderName::from_static("priority");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    /// 0 (most urgent) to 7.
    pub urgency: u8,
    /// Worth sending in parts alongside others of the same urgency, rather
    /// than one at a time.
    pub incremental: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

impl Priority {
    /// These priorities with the members of a `priority` field value over
    /// them (RFC 9218 §4, a structured dictionary). Unknown members and
    /// invalid values are ignored, as the RFC asks.
    #[must_use]
    pub fn merge(mut self, value: &[u8]) -> Self {
        for member in value.split(|&b| b == b',') {
            let member = member.split(|&b| b == b';').next().unwrap_or_default();
            match member.trim_ascii() {
                [b'u', b'=', digit @ b'0'..=b'7'] => self.urgency = digit - b'0',
                b"i" | b"i=?1" => self.incremental = true,
                b"i=?0" => self.incremental = false,
                _ => {}
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_merge_and_junk_is_ignored() {
        let p = |v: &str| Priority::default().merge(v.as_bytes());
        let urgent = Priority {
            urgency: 0,
            incremental: true,
        };
        assert_eq!(p("u=0, i"), urgent);
        assert_eq!(p(" i=?1 ,u=0;x=1"), urgent);
        assert_eq!(
            p("u=7").merge(b"i=?0"),
            Priority {
                urgency: 7,
                incremental: false
            }
        );
        for junk in [
            "u=8", "u=-1", "u=\"1\"", "U=1", "i=?2", "x", "", ",,,", "u=11",
        ] {
            assert_eq!(p(junk), Priority::default(), "{junk:?}");
        }
    }
}
