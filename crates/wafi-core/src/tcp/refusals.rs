//! What layer 4 refuses (`[[tcp]]`, `[[udp]]`) goes to the security log
//! (source `l4`), and a TCP client's refusals count toward its reputation and
//! the automatic ban, as refused HTTP requests do. The events of one listener
//! are bounded a second; signals and strikes are not.

use std::net::IpAddr;
use std::sync::Mutex;

use crate::security::Security;
use crate::security::audit::SecurityEvent;

/// Events recorded a second for one listener; the rest are counted into the
/// next one's detail.
const EVENTS_PER_SECOND: u32 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A command, statement or connection against the listener's policy.
    Policy,
    /// The server refused the client's credentials.
    AuthFailed,
    /// Over a rate or connection limit.
    RateLimited,
    /// Refused without counting against the client: already banned, or what
    /// is wrong may not be the client's doing.
    Note,
}

impl Kind {
    fn signal(self) -> Option<&'static str> {
        match self {
            Kind::Policy => Some("l4_refused"),
            Kind::AuthFailed => Some("l4_auth_failure"),
            Kind::RateLimited => Some("rate_limited"),
            Kind::Note => None,
        }
    }

    fn strikes(self) -> bool {
        matches!(self, Kind::Policy | Kind::AuthFailed)
    }
}

#[derive(Default)]
struct Budget {
    second: u64,
    used: u32,
    dropped: u64,
}

impl Budget {
    /// Whether an event may be recorded at `now`; if so, how many were not
    /// since the last one that was.
    fn take(&mut self, now: u64) -> Option<u64> {
        if now != self.second {
            (self.second, self.used) = (now, 0);
        }
        if self.used == EVENTS_PER_SECOND {
            self.dropped += 1;
            return None;
        }
        self.used += 1;
        Some(std::mem::take(&mut self.dropped))
    }
}

/// One listener's refusals.
pub(crate) struct Refusals {
    /// `tcp` or `udp`.
    transport: &'static str,
    listener: String,
    budget: Mutex<Budget>,
}

impl Refusals {
    pub(crate) fn new(transport: &'static str, listener: &str) -> Self {
        Self {
            transport,
            listener: listener.to_string(),
            budget: Mutex::default(),
        }
    }

    /// Records the event, within the listener's budget. This alone is what a
    /// datagram gets: its source may be forged, and must not ban whom it
    /// names.
    pub(crate) fn record(
        &self,
        security: &Security,
        ip: IpAddr,
        kind: Kind,
        protocol: &str,
        reason: &str,
    ) {
        let now = wafi_common::util::unix_now();
        let Some(dropped) = self
            .budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(now as u64)
        else {
            return;
        };
        let mut detail = format!("{} listener {}", self.transport, self.listener);
        if dropped > 0 {
            detail.push_str(&format!("; {dropped} more not recorded"));
        }
        security.audit.record(SecurityEvent {
            ts: now,
            action: if kind == Kind::RateLimited {
                "rate_limit".into()
            } else {
                "block".into()
            },
            source: "l4".into(),
            rule: Some(format!("{protocol}:{reason}")),
            client_ip: ip.to_string(),
            detail: Some(detail),
            ..Default::default()
        });
    }

    /// [`record`](Self::record), then the reputation signal and the strike:
    /// for a TCP client, whose address its handshake proved.
    pub(crate) async fn count(
        &self,
        security: &Security,
        ip: IpAddr,
        kind: Kind,
        protocol: &str,
        reason: &str,
    ) {
        self.record(security, ip, kind, protocol, reason);
        if let Some(signal) = kind.signal() {
            security.signal(ip, signal).await;
        }
        if kind.strikes()
            && let Some(ban) = security.strike(ip).await
        {
            security.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "ban".into(),
                source: "auto_ban".into(),
                client_ip: ip.to_string(),
                detail: Some(ban.reason),
                ..Default::default()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_bounded_a_second_and_the_rest_counted() {
        let mut budget = Budget::default();
        for _ in 0..EVENTS_PER_SECOND {
            assert_eq!(budget.take(7), Some(0));
        }
        assert_eq!(budget.take(7), None);
        assert_eq!(budget.take(7), None);
        assert_eq!(budget.take(8), Some(2));
        assert_eq!(budget.take(8), Some(0));
    }
}
