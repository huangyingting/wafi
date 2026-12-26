//! `wafi_common::sha256` against `sha2` 0.10.9: the digest of a message,
//! whole and fed in pieces, the comparison tests/sha256.rs and the
//! differential fuzz target make. No deliberate difference.

use sha2::Digest as _;
use wafi_common::sha256::Sha256;

use crate::same;

/// `data` hashed by both, ours also in pieces of `piece` bytes.
pub fn compare(data: &[u8], piece: usize) -> Result<(), String> {
    let theirs: [u8; 32] = sha2::Sha256::digest(data).into();
    same("digest", Sha256::digest(data), theirs)?;
    let mut hash = Sha256::new();
    for part in data.chunks(piece.max(1)) {
        hash.update(part);
    }
    same("digest in pieces", hash.finalize(), theirs)
}
