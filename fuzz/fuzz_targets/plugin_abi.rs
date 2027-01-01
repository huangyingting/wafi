//! The header pairs a Proxy-Wasm plugin hands the host
//! (`wafi_wasm::abi::decode_pairs`). No panic; what decodes is no larger than
//! the input, and encodes to something that decodes the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_wasm::abi::{decode_pairs, encode_pairs};

fuzz_target!(|data: &[u8]| {
    let Some(pairs) = decode_pairs(data) else {
        return;
    };
    let held: usize = pairs.iter().map(|(k, v)| k.len() + v.len() + 10).sum();
    assert!(
        pairs.is_empty() || held <= data.len(),
        "{held} from {}",
        data.len()
    );
    assert_eq!(decode_pairs(&encode_pairs(&pairs)), Some(pairs));
});
