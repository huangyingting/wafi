//! The logging phase (phase 5), a transaction's last: run once it is done
//! with, when the rules give it anything to do ([`Waf::logs`]). The guard
//! keeps each request's transaction until the response is known
//! ([`PendingHead::finish`]); one dropped before that logs what it knows, a
//! refusal's status or 200.

use std::ops::{Deref, DerefMut};

use wafi_http_types::HeaderMap;
use wafi_modsec::engine::Transaction;

use super::{PendingHead, Waf};

/// A request's transaction, logged when dropped.
pub(crate) struct Tx {
    inner: Transaction,
    /// Cleared for a transaction another one replaced, so that a request is
    /// logged once.
    pub(super) logs: bool,
}

impl Tx {
    pub(super) fn new(inner: Transaction, logs: bool) -> Self {
        Self { inner, logs }
    }
}

impl Deref for Tx {
    type Target = Transaction;

    fn deref(&self) -> &Transaction {
        &self.inner
    }
}

impl DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut Transaction {
        &mut self.inner
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        if self.logs
            && let Err(e) = self.inner.process_logging()
        {
            tracing::warn!(error = %e, "WAF logging phase failed");
        }
    }
}

impl Waf {
    /// Whether the rules have anything for the logging phase to do.
    pub fn logs(&self) -> bool {
        self.logs
    }

    /// Load for checking rules, not serving: nothing is logged.
    pub(crate) fn quiet(mut self) -> Self {
        self.logs = false;
        self
    }
}

impl PendingHead {
    /// The request is answered: the transaction still kept for it takes the
    /// response's status and headers, and ends.
    pub(crate) fn finish(&self, version: &str, status: u16, headers: &HeaderMap) {
        let Ok(mut slot) = self.0.lock() else {
            return;
        };
        let Some((_, tx, _)) = slot.as_mut() else {
            return;
        };
        if !tx.logs {
            return;
        }
        tx.set_response_status(status, version);
        for (name, value) in headers {
            // Only what the log records: a header it cannot take is left out.
            let _ = tx.add_response_header_bytes(name.as_str().as_bytes(), value.as_bytes());
        }
        let kept = slot.take();
        drop(slot);
        drop(kept);
    }
}
