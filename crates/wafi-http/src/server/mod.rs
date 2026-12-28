//! Connection drivers: sockets on one side, the codecs of `crate::proto`
//! on the other, requests handed to a handler as `http::Request<Body>`.
//! HTTP/3 lives here (`h3`); HTTP/1.1 and HTTP/2 (`crate::h1::server`,
//! `crate::h2::server`) are to move here too.

pub mod h3;
