//! Bounded summaries of object IDs: keyed hashes, the HyperLogLog, the
//! provenance Bloom filter and the per-endpoint baseline.

use super::fold_id_name;
use super::issued_pair;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

/// Deterministic cross-node 64-bit cryptographic hash (domain-separated SHA-256)
/// used for distributed Redis BOLA keys and shared HyperLogLog element hashes
/// so all gateway replicas behind a load balancer aggregate into the same key.
pub(crate) fn cluster_hash(parts: &[&[u8]]) -> u64 {
    let mut h = wafi_common::sha256::Sha256::new();
    h.update(b"wafi-bola-v1\0");
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    let digest = h.finalize();
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Process-local keyed 64-bit hash so raw object IDs and session tokens are
/// never stored and cannot be precomputed for local hash-collision DoS.
pub(crate) fn keyed_hash(parts: &[&[u8]]) -> u64 {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    let mut h = STATE.get_or_init(RandomState::new).build_hasher();
    for p in parts {
        h.write_usize(p.len());
        h.write(p);
    }
    h.finish()
}

/// Secondary independent 64-bit hash for Kirsch-Mitzenmacher Bloom double
/// hashing.
#[inline]
pub(super) fn keyed_hash_alt(parts: &[&[u8]]) -> u64 {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    let mut h = STATE.get_or_init(RandomState::new).build_hasher();
    for p in parts {
        h.write_usize(p.len());
        h.write(p);
    }
    h.finish()
}

/// 64-register (`p = 6`, 64 bytes) HyperLogLog cardinality estimator with
/// LinearCounting small-range correction.
///
/// ~10–13% RSE up to millions of distinct items, using exactly 64 bytes and
/// zero heap allocations. Small counts are close, not exact: two items that
/// share a register count as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiniHll {
    pub(super) registers: [u8; 64],
}

/// As 128 hex digits, for the state kept across restarts.
impl serde::Serialize for MiniHll {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = String::with_capacity(2 * Self::M);
        for register in self.registers {
            text.push(char::from_digit(u32::from(register >> 4), 16).unwrap_or('0'));
            text.push(char::from_digit(u32::from(register & 15), 16).unwrap_or('0'));
        }
        s.serialize_str(&text)
    }
}

impl<'de> serde::Deserialize<'de> for MiniHll {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let digits: Vec<u8> = text
            .chars()
            .filter_map(|c| c.to_digit(16).map(|d| d as u8))
            .collect();
        if digits.len() != 2 * Self::M || text.len() != 2 * Self::M {
            return Err(serde::de::Error::custom("not a sketch"));
        }
        let mut registers = [0; 64];
        for (register, &[high, low]) in registers.iter_mut().zip(digits.as_chunks::<2>().0) {
            *register = high << 4 | low;
        }
        Ok(Self { registers })
    }
}

impl Default for MiniHll {
    fn default() -> Self {
        Self { registers: [0; 64] }
    }
}

impl MiniHll {
    pub(super) const M: usize = 64;
    pub(super) const M_F64: f64 = 64.0;
    pub(super) const ALPHA_64: f64 = 0.709;

    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let idx = (hash & 0x3f) as usize;
        let w = hash >> 6;
        let rho = if w == 0 {
            59u8
        } else {
            ((w << 6).leading_zeros() as u8) + 1
        };
        if rho > self.registers[idx] {
            self.registers[idx] = rho;
        }
    }

    #[inline]
    pub fn insert_bytes(&mut self, bytes: &[u8]) {
        self.insert_hash(keyed_hash(&[bytes]));
    }

    #[inline]
    pub fn merge(&mut self, other: &Self) {
        for (a, &b) in self.registers.iter_mut().zip(other.registers.iter()) {
            if b > *a {
                *a = b;
            }
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.registers.fill(0);
    }

    pub fn estimate(&self) -> u64 {
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.registers {
            if r == 0 {
                zeros += 1;
            }
            sum += 2.0f64.powi(-(i32::from(r)));
        }
        if zeros == Self::M {
            return 0;
        }
        let raw = Self::ALPHA_64 * Self::M_F64 * Self::M_F64 / sum;
        let est = if raw <= 2.5 * Self::M_F64 && zeros > 0 {
            Self::M_F64 * (Self::M_F64 / (zeros as f64)).ln()
        } else {
            raw
        };
        est.round().max(1.0) as u64
    }
}

/// Compact 128-byte (1024-bit, `k = 4`) Bloom filter tracking object IDs
/// issued to a single session in prior responses.
///
/// At 100 distinct issued objects, false-positive rate is ~1.5% with zero heap
/// allocations and zero raw ID retention.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvenanceBloom {
    pub(super) bits: [u64; 16],
}

impl ProvenanceBloom {
    #[inline]
    pub(super) fn positions(h1: u64, h2: u64) -> [usize; 4] {
        let step = h2 | 1;
        [
            (h1 & 1023) as usize,
            (h1.wrapping_add(step) & 1023) as usize,
            (h1.wrapping_add(step.wrapping_mul(2)) & 1023) as usize,
            (h1.wrapping_add(step.wrapping_mul(3)) & 1023) as usize,
        ]
    }

    /// The filter Redis holds as the bit string `bytes` (`SETBIT` order:
    /// offset 0 is the top bit of the first byte).
    pub(crate) fn from_bit_string(bytes: &[u8]) -> Self {
        let mut bloom = Self::default();
        for (at, byte) in bytes.iter().take(128).enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    let position = at * 8 + bit;
                    bloom.bits[position >> 6] |= 1u64 << (position & 63);
                }
            }
        }
        bloom
    }

    /// The offsets of the bits set.
    pub(crate) fn positions_set(&self) -> Vec<u16> {
        (0..1024u16)
            .filter(|&p| self.bits[usize::from(p >> 6)] & (1u64 << (p & 63)) != 0)
            .collect()
    }

    #[inline]
    pub fn insert_pair(&mut self, h1: u64, h2: u64) {
        for bit in Self::positions(h1, h2) {
            self.bits[bit >> 6] |= 1u64 << (bit & 63);
        }
    }

    #[inline]
    pub fn contains_pair(&self, h1: u64, h2: u64) -> bool {
        Self::positions(h1, h2)
            .into_iter()
            .all(|bit| (self.bits[bit >> 6] & (1u64 << (bit & 63))) != 0)
    }

    #[inline]
    pub fn insert_object(&mut self, slot_name: &str, value: &[u8]) {
        let (h1, h2) = issued_pair(&fold_id_name(slot_name), value);
        self.insert_pair(h1, h2);
    }

    #[inline]
    pub fn contains_object(&self, slot_name: &str, value: &[u8]) -> bool {
        let (h1, h2) = issued_pair(&fold_id_name(slot_name), value);
        self.contains_pair(h1, h2)
    }

    #[inline]
    pub fn clear(&mut self) {
        self.bits.fill(0);
    }
}

/// Online Welford mean/variance tracker for one endpoint's per-actor distinct
/// IDs per window (used for adaptive outlier detection).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct EndpointBaseline {
    pub(super) samples: u64,
    pub(super) mean: f64,
    pub(super) m2: f64,
}

impl EndpointBaseline {
    pub fn record(&mut self, distinct_ids: u64) {
        let x = distinct_ids as f64;
        self.samples = self.samples.saturating_add(1);
        let n = self.samples as f64;
        let delta = x - self.mean;
        self.mean += delta / n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    pub fn std_dev(&self) -> f64 {
        if self.samples < 2 {
            0.0
        } else {
            (self.m2 / (self.samples - 1) as f64).max(0.0).sqrt()
        }
    }

    /// Adaptive outlier ceiling: `max(mean + sigma * max(std, 1.0), mean * 3.0, 4.0)`.
    pub fn outlier_threshold(&self, min_samples: u64, sigma: f64) -> Option<u64> {
        if self.samples < min_samples {
            return None;
        }
        let std = self.std_dev().max(1.0);
        let bound = (self.mean + sigma * std)
            .max(self.mean * 3.0)
            .max(4.0)
            .ceil() as u64;
        Some(bound)
    }
}

/// Distinct IDs an entry counts exactly before it relies on the sketch.
pub(super) const EXACT_IDS: usize = 32;

/// The distinct IDs of one window. The sketch alone would let a threshold of
/// 5 pass 5 IDs about one time in seven (two of them sharing a register).
#[derive(Clone, Debug, Default)]
pub(super) struct Distinct {
    /// Up to `EXACT_IDS + 1`: one more than that means "ask the sketch".
    pub(super) first: Vec<u32>,
    pub(super) sketch: MiniHll,
}

impl Distinct {
    pub(super) fn insert(&mut self, hash: u64) {
        self.sketch.insert_hash(hash);
        let short = (hash >> 32) as u32;
        if self.first.len() <= EXACT_IDS && !self.first.contains(&short) {
            self.first.push(short);
        }
    }

    pub(super) fn count(&self) -> u64 {
        let first = self.first.len() as u64;
        if first <= EXACT_IDS as u64 {
            first
        } else {
            first.max(self.sketch.estimate())
        }
    }

    pub(super) fn clear(&mut self) {
        self.first.clear();
        self.sketch.clear();
    }
}
