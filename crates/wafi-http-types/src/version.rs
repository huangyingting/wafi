//! The protocol version of a request or response, as `http::Version`.

use std::fmt;

/// An HTTP version.
#[derive(PartialEq, PartialOrd, Copy, Clone, Eq, Ord, Hash)]
pub struct Version(Http);

#[derive(PartialEq, PartialOrd, Copy, Clone, Eq, Ord, Hash)]
enum Http {
    Http09,
    Http10,
    Http11,
    H2,
    H3,
}

impl Version {
    /// HTTP/0.9
    pub const HTTP_09: Version = Version(Http::Http09);
    /// HTTP/1.0
    pub const HTTP_10: Version = Version(Http::Http10);
    /// HTTP/1.1
    pub const HTTP_11: Version = Version(Http::Http11);
    /// HTTP/2
    pub const HTTP_2: Version = Version(Http::H2);
    /// HTTP/3
    pub const HTTP_3: Version = Version(Http::H3);
}

impl Default for Version {
    fn default() -> Version {
        Version::HTTP_11
    }
}

/// `HTTP/1.1`, `HTTP/2.0` and so on, as `http` prints them.
impl fmt::Debug for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Http::Http09 => "HTTP/0.9",
            Http::Http10 => "HTTP/1.0",
            Http::Http11 => "HTTP/1.1",
            Http::H2 => "HTTP/2.0",
            Http::H3 => "HTTP/3.0",
        })
    }
}
