//! `wafi_common::sha256` against sha2 0.10.9 (which it replaced): random
//! messages of every length around the block and padding boundaries and
//! beyond, hashed whole and fed in random pieces, on every path the CPU
//! has (run again with `WAFI_SIMD=portable` for the portable rounds).

use wafi_compare::{bytes, each};

#[test]
fn digests_are_alike() {
    each(
        "sha256",
        20_000,
        |rng, i| {
            let len = match i % 4 {
                0 => rng.usize(..200),
                1 => 64 * rng.usize(..8) + rng.usize(54..=66) % 64,
                2 => rng.usize(..5_000),
                _ => rng.usize(..70_000),
            };
            (bytes(rng, len), rng.usize(1..200))
        },
        |(data, piece)| wafi_compare::diff::sha256::compare(data, *piece),
    );
}
