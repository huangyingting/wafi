//! Protocol codecs with no I/O: bytes in, structures or errors out, every
//! one bounded and fuzzable (`fuzz/`). The connection drivers that move
//! bytes between sockets and these codecs live in `crate::server` and
//! `crate::client`.
//!
//! `h1`: HTTP/1.1 request and status lines, field blocks, chunked coding.
//! `h2`: HTTP/2 frames and HPACK. `h3`: QUIC varints, HTTP/3 frames and
//! stream types, QPACK. `huffman`: the Huffman code HPACK and QPACK share.

pub mod h1;
pub mod h2;
pub mod h3;
pub mod huffman;
