//! Security meters: token buckets against frame floods, the HTTP/2
//! fingerprint, and the streams closed recently.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use super::{FINGERPRINT_MAX_SETTINGS_LEN, H2ServerHooks, RECENTLY_CLOSED_CAP};

// ---------------------------------------------------------------------------
// Security Meters & Fingerprinting
// ---------------------------------------------------------------------------

pub(super) struct TokenBucket {
    tokens: f64,
    burst: f64,
    per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    pub(super) fn new(burst: f64, per_sec: f64) -> Self {
        let burst = if burst.is_finite() && burst > 0.0 {
            burst
        } else {
            0.0
        };
        let per_sec = if per_sec.is_finite() && per_sec > 0.0 {
            per_sec
        } else {
            0.0
        };
        Self {
            tokens: burst,
            burst,
            per_sec,
            last: Instant::now(),
        }
    }

    #[inline]
    pub(super) fn take(&mut self) -> bool {
        self.take_n(1.0)
    }

    #[inline]
    pub(super) fn take_n(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        if self.per_sec > 0.0 {
            self.tokens = (self.tokens + elapsed * self.per_sec).min(self.burst);
        }
        if self.tokens < cost {
            return false;
        }
        self.tokens -= cost;
        true
    }
}

/// Akamai-style H2 fingerprint extractor matching `crates/wafi-core/src/edge.rs`:
/// `SETTINGS|WINDOW_UPDATE` (e.g. `1:65536;2:0;4:6291456|15663105`, or `...|00`
/// if the first `HEADERS` arrives without a prior connection `WINDOW_UPDATE`).
#[derive(Default)]
pub(super) struct H2FingerprintExtractor {
    pub(super) settings: Option<String>,
    window: Option<u32>,
    pub(super) done: bool,
}

impl H2FingerprintExtractor {
    pub(super) fn on_settings_payload(&mut self, raw_payload: &[u8], hooks: &impl H2ServerHooks) {
        if self.done || self.settings.is_some() || raw_payload.len() > FINGERPRINT_MAX_SETTINGS_LEN
        {
            return;
        }
        let mut out = String::with_capacity(raw_payload.len() * 2);
        for (idx, chunk) in raw_payload.as_chunks::<6>().0.iter().enumerate() {
            if idx > 0 {
                out.push(';');
            }
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{id}:{val}");
        }
        self.settings = Some(out);
        if self.window.is_some() {
            self.finish(hooks);
        }
    }

    pub(super) fn on_conn_window_update(&mut self, increment: u32, hooks: &impl H2ServerHooks) {
        if self.done || self.window.is_some() {
            return;
        }
        self.window = Some(increment);
        if self.settings.is_some() {
            self.finish(hooks);
        }
    }

    pub(super) fn on_first_headers(&mut self, hooks: &impl H2ServerHooks) {
        if !self.done {
            self.finish(hooks);
        }
    }

    fn finish(&mut self, hooks: &impl H2ServerHooks) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(settings) = self.settings.take() {
            let fp = match self.window {
                Some(w) => format!("{settings}|{w}"),
                None => format!("{settings}|00"),
            };
            hooks.on_h2_fingerprint(&fp);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClosedReason {
    /// Server sent `RST_STREAM` on a stream that never had an open request body
    /// (e.g. refused stream or invalid initial headers).
    ServerReset,
    /// Server sent `RST_STREAM` while client was still sending request body/trailers.
    ServerResetReceiving,
    /// Client sent `RST_STREAM`.
    ClientReset,
    /// Client sent `END_STREAM` and the stream completed cleanly.
    RemoteEnded,
}

/// Bounded ring + map of recently closed stream IDs.
pub(super) struct RecentlyClosed {
    order: VecDeque<u32>,
    reasons: HashMap<u32, ClosedReason>,
}

impl RecentlyClosed {
    pub(super) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            reasons: HashMap::new(),
        }
    }

    pub(super) fn insert(&mut self, stream_id: u32, reason: ClosedReason) {
        if let Some(existing) = self.reasons.get_mut(&stream_id) {
            *existing = reason;
            return;
        }
        if self.order.len() >= RECENTLY_CLOSED_CAP
            && let Some(oldest) = self.order.pop_front()
        {
            self.reasons.remove(&oldest);
        }
        self.order.push_back(stream_id);
        self.reasons.insert(stream_id, reason);
    }

    #[inline]
    pub(super) fn get(&self, stream_id: u32) -> Option<ClosedReason> {
        self.reasons.get(&stream_id).copied()
    }
}
