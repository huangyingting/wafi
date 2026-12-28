//! The port of an authority, as `http::uri::Port`.

use std::fmt;

use super::{ErrorKind, InvalidUri};

/// A port: its number and the text it was written as.
pub struct Port<T> {
    port: u16,
    repr: T,
}

impl<T> Port<T> {
    /// The port number.
    pub const fn as_u16(&self) -> u16 {
        self.port
    }
}

impl<T: AsRef<str>> Port<T> {
    /// A port from its decimal text (`u16`'s parse: digits, an optional
    /// leading `+`).
    pub(crate) fn from_str(repr: T) -> Result<Self, InvalidUri> {
        match repr.as_ref().parse::<u16>() {
            Ok(port) => Ok(Port { port, repr }),
            Err(_) => Err(ErrorKind::InvalidPort.into()),
        }
    }

    /// The port as written.
    pub fn as_str(&self) -> &str {
        self.repr.as_ref()
    }
}

impl<T: fmt::Debug> fmt::Debug for Port<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Port").field(&self.port).finish()
    }
}

impl<T> fmt::Display for Port<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.port, f)
    }
}

impl<T> From<Port<T>> for u16 {
    fn from(port: Port<T>) -> Self {
        port.port
    }
}

impl<T: AsRef<str>> AsRef<str> for Port<T> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<T, U> PartialEq<Port<U>> for Port<T> {
    fn eq(&self, other: &Port<U>) -> bool {
        self.port == other.port
    }
}

impl<T> PartialEq<u16> for Port<T> {
    fn eq(&self, other: &u16) -> bool {
        self.port == *other
    }
}

impl<T> PartialEq<Port<T>> for u16 {
    fn eq(&self, other: &Port<T>) -> bool {
        *self == other.port
    }
}
