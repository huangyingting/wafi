//! Connection drivers: sockets on one side, the codecs of `crate::proto`
//! on the other, requests handed to a handler as `wafi_http_types::Request<Body>` in
//! the same shape for every version (`h1`, `h2`, `h3`).

pub mod h1;
pub mod h2;
pub mod h3;
pub mod stall;
