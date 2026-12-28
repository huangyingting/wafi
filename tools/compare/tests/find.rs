//! `wafi_common::find` against memchr 2.8.4 (which it replaced): byte
//! searches forward and back for one, two and three bytes, the iterators,
//! and byte-string searches forward, back and repeated, on random bytes
//! of small alphabets (so matches and near misses are common), with
//! needles cut from the haystack or made up, on every vector path the CPU
//! has.

use wafi_common::find::{self, Path};
use wafi_compare::{Rng, each, same};

fn bytes(rng: &mut Rng, len: usize, alphabet: &[u8]) -> Vec<u8> {
    (0..len).map(|_| alphabet[rng.usize(..alphabet.len())]).collect()
}

const ALPHABETS: [&[u8]; 4] = [b"ab", b"abc", b"abcdefghij\0\xff", b"aaaaaaab"];

fn case(rng: &mut Rng) -> (Vec<u8>, Vec<u8>) {
    let alphabet = ALPHABETS[rng.usize(..ALPHABETS.len())];
    let len = match rng.u8(..10) {
        0 => rng.usize(..5000),
        1..=3 => rng.usize(..300),
        _ => rng.usize(..80),
    };
    let hay = bytes(rng, len, alphabet);
    let m = match rng.u8(..10) {
        0 => rng.usize(..40),
        _ => rng.usize(..8),
    };
    let needle = if rng.bool() && hay.len() > m {
        let at = rng.usize(..hay.len() - m);
        hay[at..at + m].to_vec()
    } else {
        bytes(rng, m, alphabet)
    };
    (hay, needle)
}

#[test]
fn bytes_are_found_alike() {
    each(
        "find bytes",
        100_000,
        |rng, _| case(rng),
        |(hay, needle)| {
            let (a, b, c) = (
                needle.first().copied().unwrap_or(b'a'),
                needle.get(1).copied().unwrap_or(b'z'),
                needle.get(2).copied().unwrap_or(0),
            );
            for path in Path::all() {
                same("byte", path.forward([a], hay), memchr::memchr(a, hay))?;
                same("byte_rev", path.reverse([a], hay), memchr::memrchr(a, hay))?;
                same("byte2", path.forward([a, b], hay), memchr::memchr2(a, b, hay))?;
                same("byte3", path.forward([a, b, c], hay), memchr::memchr3(a, b, c, hay))?;
                same("byte2_rev", path.reverse([a, b], hay), memchr::memrchr2(a, b, hay))?;
                same("count", path.count([a], hay), memchr::memchr_iter(a, hay).count())?;
            }
            same(
                "byte_iter",
                find::byte_iter(a, hay).collect::<Vec<_>>(),
                memchr::memchr_iter(a, hay).collect(),
            )?;
            same(
                "byte2_iter",
                find::byte2_iter(a, b, hay).collect::<Vec<_>>(),
                memchr::memchr2_iter(a, b, hay).collect(),
            )
        },
    );
}

#[test]
fn strings_are_found_alike() {
    each(
        "find strings",
        200_000,
        |rng, _| case(rng),
        |(hay, needle)| {
            same("sub", find::sub(hay, needle), memchr::memmem::find(hay, needle))?;
            same("sub_rev", find::sub_rev(hay, needle), memchr::memmem::rfind(hay, needle))?;
            same(
                "finder",
                find::Finder::new(needle).find(hay),
                memchr::memmem::Finder::new(needle).find(hay),
            )?;
            same(
                "sub_iter",
                find::sub_iter(hay, needle).collect::<Vec<_>>(),
                memchr::memmem::find_iter(hay, needle).collect(),
            )
        },
    );
}
