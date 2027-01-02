//! The security layer's background work: shared-state sync, attack watching,
//! policy versions and patches.

use super::PolicyProvenance;
use super::Security;
use super::audit::SecurityEvent;
use super::client_scripts;
use super::collections;
use super::feeds::Feeds;
use super::fingerprint;
use super::patches;
use super::policy::Policy;
use super::save_provenance;
use super::shared;
use super::state;
use super::under_attack;
use super::volumetric;
use super::waf_tuning;
use crate::waf::Waf;
use anyhow::Context;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

impl Security {
    /// Background work: reload on file changes, refresh feeds, expire state,
    /// persist enforcement, watch for attacks.
    pub fn spawn_tasks(self: &Arc<Self>, client: wafi_http::client::Client) {
        if self.state.shared.is_some() {
            self.spawn_sync();
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            let mut n: u64 = 0;
            loop {
                tick.tick().await;
                n += 1;
                let paths: Vec<PathBuf> = this
                    .fingerprint
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|f| f.0.clone())
                    .collect();
                let current = tokio::task::spawn_blocking(move || fingerprint(&paths))
                    .await
                    .unwrap_or_default();
                if current != *this.fingerprint.lock().unwrap() {
                    tracing::info!("security policy files changed; reloading");
                    let _ = this.reload(false).await;
                }
                if n.is_multiple_of(5) {
                    this.state.sweep();
                    let (rules, events) = this.state.take_evictions();
                    let scores = this.reputation.take_evictions();
                    for (table, evicted) in
                        [("rule", rules), ("event", events), ("reputation", scores)]
                    {
                        this.metrics
                            .counter_evictions
                            .with_label_values(&[table])
                            .inc_by(evicted);
                    }
                    this.state.persist().await;
                    if let Some(rep) = &this.policy.load().reputation {
                        this.reputation.sweep(rep.half_life_ms());
                    }
                    this.distinct.sweep(state::now());
                    this.metrics
                        .counter_evictions
                        .with_label_values(&["path"])
                        .inc_by(this.distinct.take_evictions());
                    let now = state::now();
                    this.stuffing.sweep(now);
                    if this.patches.load().patches.iter().any(|p| !p.live(now)) {
                        this.refresh_patches().await;
                    }
                    this.gauges();
                }
                if n % 15 == 1 {
                    this.feeds.refresh_due(&client).await;
                }
                if n.is_multiple_of(30) {
                    this.persist_api_state().await;
                }
            }
        });
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                this.client_scripts.sweep();
                this.metrics
                    .counter_evictions
                    .with_label_values(&["report"])
                    .inc_by(this.client_scripts.take_evictions());
                if let Some(shared) = &this.state.shared {
                    this.client_scripts.flush(shared).await;
                }
            }
        });
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                client_scripts::run(&this, state::now()).await;
            }
        });
        let this = self.clone();
        tokio::spawn(async move { this.watch_attacks().await });
        if let Some(config) = self.config.volumetric.clone() {
            let this = self.clone();
            tokio::spawn(async move { this.watch_link(config).await });
        }
        if self.distribution.is_some() {
            let this = self.clone();
            let every = self
                .state
                .shared
                .as_ref()
                .map_or(Duration::from_secs(30), |s| s.resync());
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                loop {
                    tick.tick().await;
                    this.sync_policy().await;
                }
            });
        }
    }

    /// Write what each site's API protection has learned
    /// (`<state_dir>/api-state/`), unless a successor has taken over.
    pub async fn persist_api_state(&self) {
        if self.state.retired() {
            return;
        }
        let apis: Vec<_> = self
            .policy
            .load()
            .sites
            .iter()
            .filter_map(|(name, site)| Some((name.clone(), site.api.clone()?)))
            .collect();
        let written = tokio::task::spawn_blocking(move || {
            for (site, api) in apis {
                if let Err(e) = api.save_state() {
                    tracing::warn!(site, error = %format!("{e:#}"), "could not save the API state");
                }
            }
        })
        .await;
        if let Err(e) = written {
            tracing::warn!(error = %e, "saving the API state failed");
        }
    }

    /// Read the patches again (from Redis, or this instance's file) and
    /// put them in force; the WAF is reloaded when SecLang patches changed.
    pub async fn refresh_patches(self: &Arc<Self>) {
        let held = self.patches.load().patches.clone();
        let all = match self.patch_store.load_keeping(&held, state::now()).await {
            Ok(all) => all,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "virtual patches unavailable");
                return;
            }
        };
        let set = match patches::PatchSet::compile(all, &self.config, state::now()) {
            Ok(set) => set,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "virtual patches not applied");
                return;
            }
        };
        let waf_changed = set.seclang != self.patches.load().seclang;
        let count = set.patches.len();
        self.patches.store(Arc::new(set));
        tracing::info!(patches = count, "virtual patches in force");
        if waf_changed {
            let _ = self.reload(false).await;
        }
    }

    /// Check a patch with the others: its conditions, and for SecLang, that
    /// the WAF loads with it.
    pub async fn validate_patch(&self, patch: &patches::Patch) -> anyhow::Result<()> {
        patch.validate()?;
        let mut all = self.patches.load().patches.clone();
        all.retain(|p| p.id != patch.id);
        all.push(patch.clone());
        let set = patches::PatchSet::compile(all, &self.config, state::now())?;
        if patch.seclang.is_some()
            && let Some(waf) = self.config.waf.clone()
        {
            let policy = self.policy.load_full();
            let config = self.config.clone();
            tokio::task::spawn_blocking(move || {
                let tuning = waf_tuning::render(&policy, &set.seclang)?;
                Waf::load(&waf, config.largest_body_limit(), &tuning)
                    .context("loading WAF rules with the patch")
            })
            .await
            .context("validation task failed")??;
        }
        Ok(())
    }

    /// Check a policy text submitted via HTTP API the way a reload would
    /// (rules, IP lists, geo databases, the WAF with its tuning), without
    /// touching anything — rejecting any new/altered host filesystem paths,
    /// redirected token files, or private/internal SSRF feed URLs.
    pub async fn validate_policy(&self, text: &str) -> anyhow::Result<()> {
        let config = self.config.clone();
        let text = text.to_string();
        let trusted = self.trusted_refs.lock().unwrap().clone();
        tokio::task::spawn_blocking(move || {
            let file = Policy::parse(&text)?;
            file.validate_remote_submission(&trusted)?;
            let policy = Policy::compile_with_trusted_feeds(
                file,
                &Feeds::new(None),
                &config,
                Some(&trusted.feed_urls),
                None,
            )?;
            let tuning = waf_tuning::render(&policy, "")?;
            if let Some(waf) = &config.waf {
                Waf::load(waf, config.largest_body_limit(), &tuning)
                    .context("loading WAF rules")?;
            }
            Ok(())
        })
        .await
        .context("validation task failed")?
    }

    /// Apply a published version here: validated, provenance persisted, written
    /// over the policy file, and reloaded under `reload_lock`; reported either way.
    pub async fn apply_version(self: &Arc<Self>, version: u64) -> anyhow::Result<()> {
        let distribution = self
            .distribution
            .as_ref()
            .context("no policy file to distribute to")?;
        let result = async {
            let found = distribution
                .get(version)
                .await?
                .with_context(|| format!("no policy version {version}"))?;
            let text = found.text.clone().context("the version has no text")?;
            let _guard = self.reload_lock.lock().await;
            self.validate_policy(&text).await?;
            let digest: [u8; 32] = wafi_common::sha256::Sha256::digest(text.as_bytes());
            let trusted_snapshot = self.trusted_refs.lock().unwrap().clone();
            let prov = PolicyProvenance {
                api_policy_sha256: digest,
                trusted_refs: trusted_snapshot,
            };
            save_provenance(self.provenance_file.as_ref(), &prov)?;
            if let Some(edited) = distribution.edited_since_applied() {
                tracing::warn!(
                    version,
                    edited,
                    "the policy file was edited after version {edited} was applied; replacing it"
                );
            }
            let prev_hash = *self.last_api_policy_hash.lock().unwrap();
            *self.last_api_policy_hash.lock().unwrap() = Some(digest);
            if let Err(e) = distribution.write(&text) {
                *self.last_api_policy_hash.lock().unwrap() = prev_hash;
                return Err(e);
            }
            self.reload_locked(false).await?;
            distribution.remember(&found);
            Ok(())
        }
        .await;
        match &result {
            Ok(()) => tracing::info!(version, "policy version applied"),
            Err(e) => {
                tracing::error!(version, error = %format!("{e:#}"), "policy version not applied")
            }
        }
        distribution
            .report(
                Some(version),
                result.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")),
            )
            .await;
        result
    }

    /// Apply the version this instance's channel points at, if it runs
    /// another; report to the others.
    pub async fn sync_policy(self: &Arc<Self>) {
        let Some(distribution) = &self.distribution else {
            return;
        };
        let wanted = match distribution.pointers().await {
            Ok(pointers) => distribution.wanted(&pointers),
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "policy versions unavailable");
                return;
            }
        };
        let applied = distribution
            .applied
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|s| s.version);
        match wanted {
            // A new process: a version applied before is not written again,
            // so that a later edit of the file stands.
            Some(version) if applied.is_none() && distribution.applied_before(version).await => {
                if distribution.edited_since_applied().is_some() {
                    tracing::warn!(
                        version,
                        "the policy file was edited after this version was applied; the edit stays until another version is published"
                    );
                }
                distribution.report(Some(version), Ok(())).await;
            }
            Some(version) if Some(version) != applied => {
                let _ = self.apply_version(version).await;
            }
            _ => distribution.heartbeat().await,
        }
    }

    /// Gauges of what is enforced.
    pub(super) fn gauges(&self) {
        let bans = self.state.bans();
        let nets = bans.iter().filter(|b| b.prefix_len.is_some()).count();
        for (kind, n) in [
            ("bans", bans.len() - nets),
            ("net_bans", nets),
            ("throttles", self.state.throttles().len()),
            ("ja4_bans", self.state.ja4_bans().len()),
            ("asn_flags", self.state.asn_flags().len()),
        ] {
            self.metrics
                .entries
                .with_label_values(&[kind])
                .set(n as i64);
        }
        self.metrics.clients.set(self.reputation.len() as i64);
    }

    /// The under-attack mode's automatic trigger, once a second.
    pub(super) async fn watch_attacks(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut monitor = under_attack::Monitor::default();
        let (mut requests, mut refusals) = (0u64, 0u64);
        loop {
            tick.tick().await;
            let (r, f) = (self.requests.total(), self.refusals.total());
            let (rps, refused) = (r.saturating_sub(requests), f.saturating_sub(refusals));
            (requests, refusals) = (r, f);
            let mode = self.state.under_attack();
            self.metrics.under_attack.set(i64::from(mode.is_some()));
            let policy = self.policy.load_full();
            let Some(trigger) = &policy.under_attack.auto else {
                continue;
            };
            let ratio = if rps == 0 {
                0.0
            } else {
                refused as f64 / rps as f64
            };
            let now = state::now();
            match monitor.observe(
                trigger,
                now,
                rps as f64,
                ratio,
                mode.is_some(),
                mode.as_ref().is_some_and(|m| m.auto),
            ) {
                Some(true) => {
                    let reason = format!("auto: {rps} requests/s, {:.0}% refused", ratio * 100.0);
                    tracing::warn!(%reason, "under attack: mode on");
                    self.set_under_attack(Some((policy.under_attack.default_secs, reason)), true)
                        .await;
                }
                Some(false) => {
                    tracing::info!("attack over: under-attack mode off");
                    self.set_under_attack(None, true).await;
                }
                None => {}
            }
        }
    }

    /// The network link, once a second: rates for the metrics, and a flood
    /// filling it audited (and the under-attack mode turned on).
    pub(super) async fn watch_link(self: Arc<Self>, config: volumetric::VolumetricConfig) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let started = std::time::Instant::now();
        let mut watch = volumetric::Watch::default();
        let mut previous: Option<volumetric::Sample> = None;
        let capacity = config.capacity_mbps as f64 * 1_000_000.0;
        loop {
            tick.tick().await;
            let at = started.elapsed().as_secs_f64();
            let sample = match volumetric::read(&config.statistics_dir, &config.interface, at) {
                Ok(sample) => sample,
                Err(e) => {
                    tracing::debug!(error = %e, interface = %config.interface, "interface counters unavailable");
                    continue;
                }
            };
            let Some(before) = previous.replace(sample) else {
                continue;
            };
            let rates = volumetric::rates(&before, &sample);
            let utilization = rates.bits_per_second / capacity;
            self.metrics.nic_rx_bits.set(rates.bits_per_second as i64);
            self.metrics
                .nic_rx_packets
                .set(rates.packets_per_second as i64);
            self.metrics
                .nic_rx_dropped
                .set(rates.dropped_per_second as i64);
            self.metrics
                .nic_utilization
                .set((utilization * 100.0) as i64);
            if !watch.observe(&config, utilization, state::now()) {
                continue;
            }
            let detail = format!(
                "{:.0}% of the link ({:.0} Mbit/s, {:.0} packets/s, {:.0} dropped/s)",
                utilization * 100.0,
                rates.bits_per_second / 1e6,
                rates.packets_per_second,
                rates.dropped_per_second
            );
            tracing::error!(%detail, "volumetric attack suspected: see docs/security/ddos-runbook.md");
            self.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "detect".into(),
                source: "volumetric_suspected".into(),
                detail: Some(detail.clone()),
                ..Default::default()
            });
            if config.under_attack && self.state.under_attack().is_none() {
                let secs = self.policy.load().under_attack.default_secs;
                self.set_under_attack(Some((secs, format!("volumetric: {detail}"))), true)
                    .await;
            }
        }
    }

    /// Turn the under-attack mode on for `secs` (with a reason), or off;
    /// audited.
    pub async fn set_under_attack(&self, on: Option<(u64, String)>, auto: bool) {
        let now = state::now();
        let mode = on.map(|(secs, reason)| state::UnderAttack {
            since: now,
            until: now + secs.max(1),
            reason,
            auto,
        });
        let event = SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: if mode.is_some() { "on" } else { "off" }.into(),
            source: "under_attack".into(),
            detail: mode.as_ref().map(|m| m.reason.clone()),
            ..Default::default()
        };
        self.state.set_under_attack(mode).await;
        self.audit.record(event);
    }

    /// Keep the local state in step with Redis: pub/sub updates, and a full
    /// refresh at once and every `resync_secs` in case a message was missed
    /// (which also uploads what only this instance knows, e.g. from its
    /// state files). Changes Redis did not take are written again meanwhile.
    pub(super) fn spawn_sync(self: &Arc<Self>) {
        if let Some(shared) = &self.state.shared
            && let Some(every) = shared.collections_sync()
        {
            collections::spawn(Arc::clone(shared), every);
        }
        let this = self.clone();
        tokio::spawn(async move {
            let shared = this.state.shared.clone().expect("checked");
            // Waiting changes are tried again sooner than a full refresh.
            let step = shared.resync().min(Duration::from_secs(5));
            let every = shared.resync().as_secs().div_ceil(step.as_secs());
            let mut tick = tokio::time::interval(step);
            let mut n: u64 = 0;
            loop {
                tick.tick().await;
                shared.flush().await;
                if n.is_multiple_of(every) {
                    this.resync(&shared).await;
                    this.sync_patches().await;
                }
                n += 1;
            }
        });
        // While Redis does not answer it is probed here; once it does, what
        // was missed is read and what waited is written.
        let this = self.clone();
        tokio::spawn(async move {
            let shared = this.state.shared.clone().expect("checked");
            loop {
                shared.recovered().await;
                shared.flush().await;
                this.resync(&shared).await;
            }
        });
        let this = self.clone();
        tokio::spawn(async move {
            let shared = this.state.shared.clone().expect("checked");
            loop {
                match shared.subscribe().await {
                    Ok(mut pubsub) => {
                        // Catch up on anything missed while disconnected.
                        this.resync(&shared).await;
                        let renew = tokio::time::Instant::now() + Duration::from_secs(45 * 60);
                        loop {
                            let next = if shared.renews() {
                                match tokio::time::timeout_at(renew, pubsub.next()).await {
                                    Ok(next) => next,
                                    Err(_) => break, // renew credentials
                                }
                            } else {
                                pubsub.next().await
                            };
                            let Some(message) = next else { break };
                            match wafi_common::json::from_slice::<shared::Message>(&message) {
                                Ok(shared::Message::Score { ip, value, at }) => {
                                    this.reputation.set(ip, value, at)
                                }
                                Ok(shared::Message::Patches) => {
                                    let this = this.clone();
                                    tokio::spawn(async move { this.refresh_patches().await });
                                }
                                Ok(shared::Message::Policy { stage, .. }) => {
                                    if this.distribution.as_ref().is_some_and(|d| d.takes(stage)) {
                                        let this = this.clone();
                                        tokio::spawn(async move { this.sync_policy().await });
                                    }
                                }
                                Ok(shared::Message::ApiContract { site }) => {
                                    let _ = this.api_contract_tx.send(site);
                                }
                                Ok(shared::Message::ClientScriptsCleared { site }) => {
                                    this.client_scripts.forget(&site)
                                }
                                Ok(change) => {
                                    shared.superseded(&change);
                                    this.state.apply(change);
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "ignoring a malformed state message")
                                }
                            }
                        }
                    }
                    Err(e) => {
                        shared.errors.inc();
                        tracing::warn!(error = %format!("{e:#}"), "Redis subscription failed; retrying");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        });
    }

    /// Replace the local state with Redis's, with the changes it has not
    /// taken yet and what it lost: entries this instance holds that are
    /// gone from Redis without having been removed (it restarted empty, was
    /// flushed, or failed over to a server behind) stay, and are written back.
    pub(super) async fn resync(&self, shared: &shared::Shared) {
        if let Some(mut snapshot) = self
            .state
            .settled(|| shared::attempt(shared, "sync", shared.snapshot(state::now())))
            .await
        {
            shared.overlay(&mut snapshot);
            let lost = snapshot.keep_lost(&self.state.snapshot(), state::now());
            self.state.replace(snapshot);
            if !lost.is_empty() {
                tracing::warn!(
                    entries = lost.len(),
                    "Redis lacks enforcement entries made here and not removed: kept, and written back"
                );
                shared.write_back(lost).await;
            }
        }
    }

    /// Put the shared virtual patches in force when they differ from those
    /// here: at startup, and after a missed announcement.
    pub(super) async fn sync_patches(self: &Arc<Self>) {
        let now = state::now();
        let Ok(mut all) = self.patch_store.load().await else {
            return;
        };
        all.retain(|p| p.live(now));
        let held = wafi_common::json::to_string(&self.patches.load().patches).ok();
        if wafi_common::json::to_string(&all).ok() != held {
            self.refresh_patches().await;
        }
    }
}
