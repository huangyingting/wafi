//! The change log behind the summary (`client_scripts`, #80): every alert of
//! the last 31 days, bounded per site, kept in
//! `<state_dir>/client_script_changes.json` and shared through Redis
//! (`csl:<site>`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use wafi_common::json;
use wafi_common::logging::civil;

use super::monitor::{load, store};
use super::{texts, truncate};
use crate::security::audit::SecurityEvent;
use crate::security::shared::{Shared, attempt};

/// Changes kept per site.
const MAX_CHANGES: usize = 1000;
/// Days a change is kept, and the most a summary covers.
pub const MAX_DAYS: u64 = 31;
const MAX_DETAIL: usize = 2048;

/// One alert.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Change {
    pub ts: u64,
    /// The audit event's rule.
    pub rule: String,
    pub page: String,
    pub detail: String,
}

impl Change {
    pub fn of(event: &SecurityEvent) -> Self {
        Self {
            ts: event.ts as u64,
            rule: event.rule.clone().unwrap_or_default(),
            page: event.path.clone(),
            detail: truncate(event.detail.as_deref().unwrap_or(""), MAX_DETAIL),
        }
    }
}

#[derive(Default)]
pub struct ChangeLog {
    sites: Mutex<BTreeMap<String, VecDeque<Change>>>,
    path: Option<PathBuf>,
    dirty: AtomicBool,
}

impl ChangeLog {
    pub fn open(state_dir: Option<&Path>) -> Self {
        let path = state_dir.map(|d| d.join("client_script_changes.json"));
        Self {
            sites: Mutex::new(path.as_deref().map(load).unwrap_or_default()),
            path,
            dirty: AtomicBool::new(false),
        }
    }

    pub fn add(&self, site: &str, change: Change) {
        let mut sites = self.sites.lock().unwrap();
        let log = sites.entry(site.to_string()).or_default();
        let oldest = change.ts.saturating_sub(MAX_DAYS * 86_400);
        while log.len() >= MAX_CHANGES || log.front().is_some_and(|c| c.ts < oldest) {
            log.pop_front();
        }
        log.push_back(change);
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// The site's changes since `from`, newest first, with the other
    /// instances' when shared.
    pub async fn since(&self, site: &str, from: u64, shared: Option<&Shared>) -> Vec<Change> {
        let mut found: BTreeSet<Change> = self
            .sites
            .lock()
            .unwrap()
            .get(site)
            .map(|log| log.iter().cloned().collect())
            .unwrap_or_default();
        if let Some(shared) = shared
            && let Some(remote) = attempt(shared, "client_scripts", async {
                let conn = shared.conn().await?;
                let key = shared.key_for(&format!("csl:{site}"));
                let last = (MAX_CHANGES - 1).to_string();
                conn.cmd(&[b"LRANGE", key.as_bytes(), b"0", last.as_bytes()])
                    .await
            })
            .await
        {
            found.extend(
                texts(remote)
                    .iter()
                    .filter_map(|c| json::from_str::<Change>(c).ok()),
            );
        }
        found
            .into_iter()
            .rev()
            .filter(|c| c.ts >= from)
            .take(MAX_CHANGES)
            .collect()
    }

    pub fn save(&self) {
        if let Some(path) = &self.path
            && self.dirty.swap(false, Ordering::Relaxed)
        {
            store(path, &*self.sites.lock().unwrap());
        }
    }
}

/// Add `change` to the log the instances share.
pub(super) async fn share(shared: &Shared, site: &str, change: &Change) -> anyhow::Result<()> {
    let conn = shared.conn().await?;
    let key = shared.key_for(&format!("csl:{site}"));
    let text = json::to_string(change)?;
    conn.cmd(&[b"LPUSH", key.as_bytes(), text.as_bytes()])
        .await?;
    let last = (MAX_CHANGES - 1).to_string();
    conn.cmd(&[b"LTRIM", key.as_bytes(), b"0", last.as_bytes()])
        .await?;
    let ttl = (MAX_DAYS * 86_400).to_string();
    conn.cmd(&[b"EXPIRE", key.as_bytes(), ttl.as_bytes()])
        .await?;
    Ok(())
}

/// `ts` as `2026-12-31T23:59:59Z`.
pub fn time(ts: u64) -> String {
    let (year, month, day) = civil((ts / 86_400) as i64);
    let s = ts % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// The changes of each site as CSV. Values come from clients and upstreams:
/// one a spreadsheet would read as a formula is prefixed with `'`.
pub fn csv(sites: &[(&str, Vec<Change>)]) -> String {
    let mut out = String::from("time,site,rule,page,detail\r\n");
    for (site, changes) in sites {
        for c in changes {
            let time = time(c.ts);
            for (i, value) in [&time, *site, &c.rule, &c.page, &c.detail]
                .into_iter()
                .enumerate()
            {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
                    out.push('\'');
                }
                out.push_str(&value.replace('"', "\"\""));
                out.push('"');
            }
            out.push_str("\r\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(ts: u64, detail: &str) -> Change {
        Change {
            ts,
            rule: "client_script_new".into(),
            page: "/pay".into(),
            detail: detail.into(),
        }
    }

    #[tokio::test]
    async fn the_log_is_bounded_and_survives_a_restart() {
        let dir = wafi_common::scratch::Scratch::dir("client-script-changes");
        let log = ChangeLog::open(Some(&dir));
        log.add("shop", change(10, "expired"));
        let day = 86_400;
        for i in 0..MAX_CHANGES as u64 + 5 {
            log.add("shop", change(100 * day + i, "kept"));
        }
        let all = log.since("shop", 0, None).await;
        assert_eq!(all.len(), MAX_CHANGES);
        assert!(all.iter().all(|c| c.detail == "kept"));
        assert_eq!(
            all[0].ts,
            100 * day + MAX_CHANGES as u64 + 4,
            "newest first"
        );
        assert_eq!(log.since("shop", all[0].ts, None).await.len(), 1);
        log.save();
        let again = ChangeLog::open(Some(&dir));
        assert_eq!(again.since("shop", 0, None).await, all);
        assert!(again.since("other", 0, None).await.is_empty());
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let mut c = change(1_798_761_599, "url=https://a.test/x,\"y\"");
        c.page = "=HYPERLINK(1)".into();
        assert_eq!(
            csv(&[("shop", vec![c])]),
            "time,site,rule,page,detail\r\n\"2026-12-31T23:59:59Z\",\"shop\",\
             \"client_script_new\",\"'=HYPERLINK(1)\",\"url=https://a.test/x,\"\"y\"\"\"\r\n"
        );
    }
}
