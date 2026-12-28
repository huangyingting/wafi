//! Protocol codecs with no I/O: bytes in, structures or errors out, every
//! one bounded and fuzzable (`fuzz/fuzz_targets/h3_*.rs`). The connection
//! drivers that move bytes between sockets and these codecs live in
//! `crate::server`.
//!
//! Layout (HTTP/1.1 and HTTP/2 move here after the http-types switch):
//! `proto::h3` (QUIC varints, HTTP/3 frames and stream types, QPACK).
//! Huffman coding is HPACK's (`crate::h2::hpack`), shared with QPACK; it
//! is to move to `proto::huffman`.

pub mod h3;
