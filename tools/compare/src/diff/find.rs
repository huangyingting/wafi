//! `wafi_common::find` against memchr 2.8.4: one input split into a
//! needle and a haystack, every search compared, on every vector path.
//! The comparison the differential fuzz target makes. No deliberate
//! difference.

use wafi_common::find::{self, Path};

use crate::same;

/// `data`'s first byte is the needle's length (mod 32); the needle
/// follows, then the haystack.
pub fn compare(data: &[u8]) -> Result<(), String> {
    let Some((&n, rest)) = data.split_first() else {
        return Ok(());
    };
    let n = usize::from(n % 32).min(rest.len());
    let (needle, hay) = rest.split_at(n);
    let a = needle.first().copied().unwrap_or(0);
    let b = needle.get(1).copied().unwrap_or(b'a');
    let c = needle.get(2).copied().unwrap_or(b' ');
    for path in Path::all() {
        same("byte", path.forward([a], hay), memchr::memchr(a, hay))?;
        same("byte_rev", path.reverse([a], hay), memchr::memrchr(a, hay))?;
        same("byte2", path.forward([a, b], hay), memchr::memchr2(a, b, hay))?;
        same("byte3", path.forward([a, b, c], hay), memchr::memchr3(a, b, c, hay))?;
        same("count", path.count([a], hay), memchr::memchr_iter(a, hay).count())?;
    }
    same("sub", find::sub(hay, needle), memchr::memmem::find(hay, needle))?;
    same("sub_rev", find::sub_rev(hay, needle), memchr::memmem::rfind(hay, needle))?;
    same(
        "sub_iter",
        find::sub_iter(hay, needle).collect::<Vec<_>>(),
        memchr::memmem::find_iter(hay, needle).collect(),
    )
}
