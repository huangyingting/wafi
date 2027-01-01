//! A Redis that accepts but does not answer costs every request that needs
//! it the operation timeout. After operations time out in a row the circuit
//! opens: Redis is not waited for (local state is used at once) until a
//! background probe gets an answer.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use tokio::sync::Notify;
use wafi_common::metrics::IntGauge;

/// Timeouts in a row that open the circuit.
const TRIP_AFTER: u32 = 3;

pub(crate) struct Circuit {
    timeouts: AtomicU32,
    open: AtomicBool,
    /// A probe task runs: without one the circuit stays closed.
    probed: AtomicBool,
    tripped: Notify,
    pub(crate) gauge: IntGauge,
}

impl Default for Circuit {
    fn default() -> Self {
        Self {
            timeouts: AtomicU32::new(0),
            open: AtomicBool::new(false),
            probed: AtomicBool::new(false),
            tripped: Notify::new(),
            gauge: IntGauge::new("redis_circuit_open", "1 while Redis is not waited for")
                .expect("a valid metric"),
        }
    }
}

impl Circuit {
    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed)
    }

    /// An operation was answered.
    pub(crate) fn answered(&self) {
        // Written only when it changes: every operation comes here.
        if self.timeouts.load(Ordering::Relaxed) != 0 {
            self.timeouts.store(0, Ordering::Relaxed);
        }
    }

    /// An operation got no answer in time. True when this opened the
    /// circuit.
    pub(crate) fn timed_out(&self) -> bool {
        let timeouts = self.timeouts.fetch_add(1, Ordering::Relaxed) + 1;
        let trips = timeouts >= TRIP_AFTER
            && self.probed.load(Ordering::Relaxed)
            && !self.open.swap(true, Ordering::Relaxed);
        if trips {
            self.gauge.set(1);
            self.tripped.notify_one();
        }
        trips
    }

    pub(crate) fn close(&self) {
        self.timeouts.store(0, Ordering::Relaxed);
        self.open.store(false, Ordering::Relaxed);
        self.gauge.set(0);
    }

    /// For the probe task: wait until the circuit is open.
    pub(crate) async fn tripped(&self) {
        self.probed.store(true, Ordering::Relaxed);
        while !self.is_open() {
            self.tripped.notified().await;
        }
    }
}
