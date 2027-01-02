//! Security layer in front of routing: address bans, request rules (IP sets,
//! geography, paths, headers, rate limits), automatic bans, per-site CRS
//! tuning and a security audit log. The policy file and WAF rules reload
//! while the gateway runs.

mod circuit;
mod client_ip;
mod enforcement;
mod observation;
mod tasks;
pub use client_ip::ClientIp;

pub mod alerting;
pub mod analytics;
pub mod antivirus;
pub mod audit;
pub mod behavior;
pub mod bots;
pub mod challenge;
pub mod client_scripts;
pub mod collections;
pub mod consistency;
pub mod counter;
pub mod detectors;
pub mod distribution;
pub mod export;
pub mod feeds;
pub mod geo;
pub mod ipset;
#[allow(unsafe_code)]
pub mod ja4;
pub mod leaked;
pub mod logins;
pub mod patches;
pub mod policy;
pub mod profiles;
pub mod reputation;
pub mod rule_stats;
pub mod shared;
pub mod state;
pub mod stuffing;
pub mod under_attack;
pub mod volumetric;
pub mod waf_tuning;

use std::net::IpAddr;
use std::path::PathBuf;

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use anyhow::Context;
use wafi_common::current::{Current, CurrentOption};
use wafi_http_types::HeaderMap;

use self::audit::{AuditLog, SecurityEvent};
use self::bots::{Dns, DnsChecks};
use self::challenge::Challenger;
use self::feeds::Feeds;
use self::geo::GeoInfo;
use self::ja4::Ja4Registry;
use self::policy::{Action, Facts, Policy, PolicyFile};
use self::state::State;
use crate::config::Config;
use crate::metrics::Metrics;
use crate::waf::Waf;

/// What the edge learned about a request, available to later stages as a
/// request extension.
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub request_id: String,
    pub ip: IpAddr,
    pub geo: GeoInfo,
    pub host: String,
    pub site: Option<String>,
    /// An allow rule matched: no WAF inspection.
    pub skip_waf: bool,
    /// JA4 fingerprint of the TLS connection.
    pub ja4: Option<Arc<str>>,
    /// HTTP/2 fingerprint of the connection (when the policy uses it).
    pub h2: Option<Arc<str>>,
    /// The request's trace (tracing on).
    pub trace_id: Option<String>,
    /// A tap site's mirrored request: judged, never refused or counted.
    pub tap: bool,
}

impl Default for RequestContext {
    fn default() -> Self {
        Self {
            request_id: String::new(),
            ip: IpAddr::from([0, 0, 0, 0]),
            geo: GeoInfo::default(),
            host: String::new(),
            site: None,
            skip_waf: false,
            ja4: None,
            h2: None,
            trace_id: None,
            tap: false,
        }
    }
}

/// A request the security layer refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    pub status: u16,
    /// rule | ban | origin | waf | ip_rate
    pub source: &'static str,
    pub rule: Option<String>,
    /// block | rate_limit | ban
    pub action: &'static str,
    pub retry_after: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Pass {
        skip_waf: bool,
    },
    Deny(Denial),
    /// Serve the browser challenge (the request has no valid clearance).
    Challenge {
        rule: String,
    },
}

/// Rule matches recorded without a decision (log actions, dry runs).
/// (rule, action, source).
pub type Notes = Vec<(String, &'static str, &'static str)>;

/// Modification times of the files a policy depends on.
type Fingerprint = Vec<(PathBuf, Option<SystemTime>, u64)>;

fn fingerprint(paths: &[PathBuf]) -> Fingerprint {
    paths
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok();
            (
                p.clone(),
                meta.as_ref().and_then(|m| m.modified().ok()),
                meta.map_or(0, |m| m.len()),
            )
        })
        .collect()
}

struct Loaded {
    policy: Policy,
    tuning: String,
    waf: Option<Option<Waf>>,
    fingerprint: Fingerprint,
    trusted_refs: Option<policy::TrustedPolicyRefs>,
    from_api: bool,
}

/// Persisted provenance of an API-distributed policy written over `policy_file`,
/// preserving the original disk-trusted references and the API-written SHA-256
/// across process restarts so API-submitted policies are never promoted into
/// host-trusted references upon restart.
#[derive(serde::Serialize, serde::Deserialize)]
struct PolicyProvenance {
    api_policy_sha256: [u8; 32],
    trusted_refs: policy::TrustedPolicyRefs,
}

/// Warn about API contract edits kept for no current site: a site renamed
/// starts with fresh API state, its edits left under the old name.
fn warn_orphaned_contracts(state_dir: &std::path::Path, config: &Config) {
    let names: Vec<&str> = if config.sites.is_empty() {
        vec!["default"]
    } else {
        config.sites.iter().map(|s| s.name.as_str()).collect()
    };
    for file in crate::api::orphaned_contract_files(state_dir, names) {
        tracing::warn!(
            file = %file.display(),
            "API contract edits of no current site (renamed or removed?): its new name starts afresh; move the file to <state_dir>/api-contracts/<name>.json to keep them"
        );
    }
}

fn provenance_path(config: &Config) -> Option<PathBuf> {
    let policy_file = config.security.policy_file.as_ref()?;
    match &config.security.state_dir {
        Some(dir) => Some(dir.join("policy-provenance.json")),
        None => Some(PathBuf::from(format!(
            "{}.provenance.json",
            policy_file.display()
        ))),
    }
}

fn load_provenance(path: Option<&PathBuf>) -> Option<PolicyProvenance> {
    let path = path?;
    let raw = std::fs::read(path).ok()?;
    wafi_common::json::from_slice(&raw).ok()
}

fn save_provenance(path: Option<&PathBuf>, prov: &PolicyProvenance) -> anyhow::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let bytes = wafi_common::json::to_vec(prov)?;
    wafi_common::util::atomic_write(path, &bytes, 0o640)
        .with_context(|| format!("writing {}", path.display()))
}

fn clear_provenance(path: Option<&PathBuf>) {
    if let Some(path) = path {
        let _ = std::fs::remove_file(path);
    }
}

pub struct Security {
    config: Arc<Config>,
    pub policy: Current<Policy>,
    waf: CurrentOption<Waf>,
    tuning: Mutex<String>,
    fingerprint: Mutex<Fingerprint>,
    /// Host-trusted local file paths, secret-bearing feeds, and endpoints
    /// loaded from local disk (never expanded by HTTP policy APIs).
    trusted_refs: Mutex<policy::TrustedPolicyRefs>,
    /// SHA-256 of the last policy text written by `apply_version()` so the
    /// subsequent reload/file-watch (and process restarts via `provenance_file`)
    /// do not treat API-written URLs as host-local.
    last_api_policy_hash: Mutex<Option<[u8; 32]>>,
    provenance_file: Option<PathBuf>,
    reload_lock: tokio::sync::Mutex<()>,
    pub feeds: Feeds,
    pub state: State,
    pub audit: AuditLog,
    pub client_ip: ClientIp,
    pub challenger: Challenger,
    /// JA4 fingerprints of open TLS connections.
    pub ja4: Ja4Registry,
    /// Client reputation scores.
    pub reputation: reputation::Reputation,
    /// Distinct paths per client, for behaviour detectors.
    distinct: behavior::DistinctPaths,
    /// Published policy versions (with a policy file).
    pub distribution: Option<distribution::Distribution>,
    /// Rule hits, for tuning false positives.
    pub rule_stats: rule_stats::RuleStats,
    /// The script inventory `client_scripts` reports make (#79).
    pub client_scripts: client_scripts::Inventory,
    pub(crate) stuffing: stuffing::Tracker,
    /// Virtual patches in force, and where they are kept.
    pub patches: Current<patches::PatchSet>,
    pub patch_store: patches::PatchStore,
    /// Requests guarded and refused, for the under-attack trigger (per
    /// thread: every request adds to it).
    pub requests: counter::Sharded,
    pub refusals: counter::Sharded,
    dns: Current<DnsChecks>,
    api_contract_tx: tokio::sync::broadcast::Sender<String>,
    metrics: SecurityMetrics,
}

/// Where other deployments read this one's threat intelligence.
pub const INTEL_PATH: &str = "/.wafi/intel";

/// What a request shows the enforcement checks (`Security::enforce`).
pub struct Client<'a> {
    /// The site that serves the request (a clearance is a site's own).
    pub site: &'a str,
    pub ip: IpAddr,
    pub asn: Option<u32>,
    pub headers: &'a HeaderMap,
    /// The request is a browser's page load (it can solve a challenge).
    pub browser: bool,
}

/// Whether a request is a browser loading a page: the challenge is a page,
/// so only such requests can be sent to it.
pub fn is_browser_navigation(headers: &HeaderMap) -> bool {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    match header("sec-fetch-mode") {
        Some(mode) => mode == "navigate",
        None => header("accept").is_some_and(|a| a.contains("text/html")),
    }
}

#[derive(Clone)]
struct SecurityMetrics {
    decisions: wafi_common::metrics::IntCounterVec,
    rule_matches: wafi_common::metrics::IntCounterVec,
    reloads: wafi_common::metrics::IntCounterVec,
    signals: wafi_common::metrics::IntCounterVec,
    clients: wafi_common::metrics::IntGauge,
    enforcement: wafi_common::metrics::IntCounterVec,
    counter_evictions: wafi_common::metrics::IntCounterVec,
    entries: wafi_common::metrics::IntGaugeVec,
    under_attack: wafi_common::metrics::IntGauge,
    nic_rx_bits: wafi_common::metrics::IntGauge,
    nic_rx_packets: wafi_common::metrics::IntGauge,
    nic_rx_dropped: wafi_common::metrics::IntGauge,
    nic_utilization: wafi_common::metrics::IntGauge,
}

impl Security {
    pub fn new(config: &Config, metrics: &Metrics) -> anyhow::Result<Self> {
        let config = Arc::new(config.clone());
        let state_dir = config.security.state_dir.clone();
        if let Some(dir) = &state_dir {
            warn_orphaned_contracts(dir, &config);
        }
        let feeds = Feeds::new(state_dir.clone());
        // Virtual patches kept here (with Redis they arrive with the sync).
        let patch_file = state_dir.as_ref().map(|d| d.join("patches.json"));
        let local_patches: Vec<patches::Patch> = match &config.security.redis {
            Some(_) => Vec::new(),
            None => patch_file
                .as_ref()
                .and_then(|p| std::fs::read(p).ok())
                .and_then(|raw| wafi_common::json::from_slice(&raw).ok())
                .unwrap_or_default(),
        };
        let patch_set = patches::PatchSet::compile(local_patches, &config, state::now())?;
        let provenance_file = provenance_path(&config);
        let saved_prov = load_provenance(provenance_file.as_ref());
        let loaded = Self::load(
            &config,
            &feeds,
            None,
            None,
            true,
            &patch_set.seclang,
            saved_prov.as_ref().map(|p| &p.trusted_refs),
            saved_prov.as_ref().map(|p| p.api_policy_sha256),
        )?;
        let (initial_trusted_refs, initial_api_hash) = if loaded.from_api {
            let prov = saved_prov.expect("from_api requires matching saved provenance");
            (prov.trusted_refs, Some(prov.api_policy_sha256))
        } else {
            if saved_prov.is_some() {
                clear_provenance(provenance_file.as_ref());
            }
            (loaded.trusted_refs.unwrap_or_default(), None)
        };
        let shared = config
            .security
            .redis
            .clone()
            .map(|r| {
                let errors = metrics.redis_errors.clone();
                shared::Shared::new(r, errors, metrics.redis_unshared.clone())
                    .map(|s| Arc::new(s.reporting(metrics.redis_circuit_open.clone())))
            })
            .transpose()?;
        let distribution = config.security.policy_file.clone().and_then(|file| {
            distribution::Distribution::new(
                file,
                state_dir.as_deref(),
                shared.clone(),
                config.security.policy_channel,
            )
        });
        let audit = AuditLog::spawn(
            config.security.audit_log.clone(),
            export::Exporters::spawn(&config.security.exporters, metrics)?,
            &config.security.redact,
            metrics.audit_dropped.clone(),
        )?;
        let security = Self {
            client_ip: ClientIp::from_config(&config)?,
            challenger: Challenger::open(state_dir.as_deref())?,
            ja4: Ja4Registry::default(),
            reputation: reputation::Reputation::default(),
            distinct: behavior::DistinctPaths::default(),
            distribution,
            rule_stats: rule_stats::RuleStats::default(),
            client_scripts: client_scripts::Inventory::open(state_dir.as_deref()),
            stuffing: stuffing::Tracker::default(),
            patches: Current::from_pointee(patch_set),
            patch_store: match &shared {
                Some(shared) => patches::PatchStore::Redis(shared.clone()),
                None => patches::PatchStore::Local(patch_file),
            },
            requests: counter::Sharded::default(),
            refusals: counter::Sharded::default(),
            dns: Current::from_pointee(DnsChecks::new(Dns::system())),
            api_contract_tx: tokio::sync::broadcast::channel(64).0,
            policy: Current::from_pointee(loaded.policy),
            waf: CurrentOption::new(loaded.waf.flatten().map(Arc::new)),
            tuning: Mutex::new(loaded.tuning),
            fingerprint: Mutex::new(loaded.fingerprint),
            trusted_refs: Mutex::new(initial_trusted_refs),
            last_api_policy_hash: Mutex::new(initial_api_hash),
            provenance_file,
            reload_lock: tokio::sync::Mutex::new(()),
            feeds,
            state: State::with_shared(state_dir.map(|d| d.join("bans.json")), shared.clone()),
            audit,
            metrics: SecurityMetrics {
                decisions: metrics.security_decisions.clone(),
                rule_matches: metrics.security_rule_matches.clone(),
                reloads: metrics.security_reloads.clone(),
                signals: metrics.reputation_signals.clone(),
                clients: metrics.reputation_clients.clone(),
                enforcement: metrics.enforcement.clone(),
                counter_evictions: metrics.counter_evictions.clone(),
                entries: metrics.enforcement_entries.clone(),
                under_attack: metrics.under_attack.clone(),
                nic_rx_bits: metrics.nic_rx_bits.clone(),
                nic_rx_packets: metrics.nic_rx_packets.clone(),
                nic_rx_dropped: metrics.nic_rx_dropped.clone(),
                nic_utilization: metrics.nic_utilization.clone(),
            },
            config,
        };
        *security.state.syn_factor.lock().unwrap() = security.policy.load().under_attack.syn_factor;
        security
            .state
            .set_max_keys(security.policy.load().limits.counter_keys);
        security
            .distinct
            .set_max_keys(security.policy.load().limits.counter_keys);
        if let Some(rep) = &security.policy.load().reputation {
            security.reputation.set_max_clients(rep.max_clients);
        }
        Ok(security)
    }

    /// Read and compile the policy; load the WAF when its tuning changed
    /// (`previous` is the tuning in use) or when forced. `in_force` is the
    /// policy in force, whose unchanged API protections are kept.
    #[allow(clippy::too_many_arguments)]
    fn load(
        config: &Config,
        feeds: &Feeds,
        in_force: Option<&Policy>,
        previous: Option<&str>,
        force_waf: bool,
        patches: &str,
        trusted_refs: Option<&policy::TrustedPolicyRefs>,
        last_api_hash: Option<[u8; 32]>,
    ) -> anyhow::Result<Loaded> {
        let mut paths = Vec::new();
        let (file, from_api) = match &config.security.policy_file {
            Some(path) => {
                paths.push(path.clone());
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let digest: [u8; 32] = wafi_common::sha256::Sha256::digest(text.as_bytes());
                let from_api = last_api_hash == Some(digest);
                let parsed =
                    Policy::parse(&text).with_context(|| format!("parsing {}", path.display()))?;
                (parsed, from_api)
            }
            None => (PolicyFile::default(), false),
        };
        let new_trusted_refs = if from_api {
            None
        } else {
            Some(file.extract_trusted_refs())
        };
        let trusted_feed_urls = if from_api {
            trusted_refs.map(|r| &r.feed_urls)
        } else {
            None
        };
        let policy =
            Policy::compile_with_trusted_feeds(file, feeds, config, trusted_feed_urls, in_force)?;
        let tuning = waf_tuning::render(&policy, patches)?;
        let waf = match &config.waf {
            Some(waf_config) if force_waf || previous != Some(tuning.as_str()) => Some(Some(
                Waf::load(waf_config, config.largest_body_limit(), &tuning)
                    .context("loading WAF rules")?,
            )),
            _ => None,
        };
        paths.extend(policy.watched.iter().cloned());
        Ok(Loaded {
            fingerprint: fingerprint(&paths),
            policy,
            tuning,
            waf,
            trusted_refs: new_trusted_refs,
            from_api,
        })
    }

    /// Compile the policy and load the tuned WAF without starting anything
    /// (`wafi-gateway check`).
    pub fn check(config: &Config) -> anyhow::Result<(Policy, Option<Waf>)> {
        let feeds = Feeds::new(None);
        let loaded = Self::load(config, &feeds, None, None, true, "", None, None)?;
        Ok((loaded.policy, loaded.waf.flatten()))
    }

    /// Reload the policy (and the WAF when its tuning changed or `force_waf`).
    /// On error everything stays as it was.
    pub async fn reload(self: &Arc<Self>, force_waf: bool) -> anyhow::Result<()> {
        let _guard = self.reload_lock.lock().await;
        self.reload_locked(force_waf).await
    }

    /// Internal reload helper; caller MUST hold `self.reload_lock`.
    async fn reload_locked(self: &Arc<Self>, force_waf: bool) -> anyhow::Result<()> {
        let this = self.clone();
        let previous = self.tuning.lock().unwrap().clone();
        let trusted_snapshot = self.trusted_refs.lock().unwrap().clone();
        let last_api_hash = *self.last_api_policy_hash.lock().unwrap();
        let result = tokio::task::spawn_blocking(move || {
            let patches = this.patches.load().seclang.clone();
            let in_force = this.policy.load_full();
            Self::load(
                &this.config,
                &this.feeds,
                Some(&in_force),
                Some(&previous),
                force_waf,
                &patches,
                Some(&trusted_snapshot),
                last_api_hash,
            )
        })
        .await
        .context("reload task failed")?;
        match result {
            Ok(loaded) => {
                let rules = loaded.policy.rules.len();
                *self.state.syn_factor.lock().unwrap() = loaded.policy.under_attack.syn_factor;
                self.state.set_max_keys(loaded.policy.limits.counter_keys);
                self.distinct
                    .set_max_keys(loaded.policy.limits.counter_keys);
                if let Some(rep) = &loaded.policy.reputation {
                    self.reputation.set_max_clients(rep.max_clients);
                }
                self.feeds.retain(&loaded.policy.feed_urls);
                // A site's API protection built anew takes the contract its
                // peers share (Redis), as at startup.
                let rebuilt: Vec<String> = {
                    let old = self.policy.load();
                    loaded
                        .policy
                        .sites
                        .iter()
                        .filter(|(name, site)| {
                            site.api.as_ref().is_some_and(|api| {
                                old.api(name).is_none_or(|old| !Arc::ptr_eq(old, api))
                            })
                        })
                        .map(|(name, _)| name.clone())
                        .collect()
                };
                self.policy.store(Arc::new(loaded.policy));
                for site in rebuilt {
                    let _ = self.api_contract_tx.send(site);
                }
                if let Some(waf) = loaded.waf {
                    self.waf.store(waf.map(Arc::new));
                    tracing::info!("WAF rules reloaded");
                }
                if let Some(refs) = loaded.trusted_refs {
                    *self.trusted_refs.lock().unwrap() = refs;
                }
                if !loaded.from_api {
                    *self.last_api_policy_hash.lock().unwrap() = None;
                    clear_provenance(self.provenance_file.as_ref());
                }
                *self.tuning.lock().unwrap() = loaded.tuning;
                *self.fingerprint.lock().unwrap() = loaded.fingerprint;
                self.metrics.reloads.with_label_values(&["ok"]).inc();
                tracing::info!(rules, "security policy loaded");
                Ok(())
            }
            Err(e) => {
                // Do not retry the same broken files every tick.
                let mut paths = vec![];
                paths.extend(self.config.security.policy_file.iter().cloned());
                paths.extend(self.policy.load().watched.iter().cloned());
                *self.fingerprint.lock().unwrap() = fingerprint(&paths);
                self.metrics.reloads.with_label_values(&["error"]).inc();
                tracing::error!(error = %format!("{e:#}"), "security policy reload failed; keeping the previous policy");
                // Not the error itself, which may quote the file.
                self.audit.record(SecurityEvent {
                    ts: wafi_common::util::unix_now(),
                    action: "error".into(),
                    source: "policy_reload".into(),
                    detail: Some("security policy reload failed".into()),
                    ..Default::default()
                });
                Err(e)
            }
        }
    }

    pub fn waf(&self) -> Option<Arc<Waf>> {
        self.waf.load_full()
    }

    /// DNS checks (bot verification, blocklists) for a request.
    pub fn lookups(&self) -> bots::Lookups {
        bots::Lookups::new(self.dns.load_full())
    }

    /// Replace the resolver used for bot verification and blocklists.
    pub fn set_dns(&self, dns: Dns) {
        self.dns.store(Arc::new(DnsChecks::new(dns)));
    }

    fn deny(&self, denial: Denial) -> Decision {
        self.metrics
            .decisions
            .with_label_values(&[denial.source, denial.action])
            .inc();
        Decision::Deny(denial)
    }

    /// Bans and rules, in policy order. `notes` collects matches that only
    /// record (log rules, dry runs).
    /// The refusal of a banned source, if it is banned.
    pub fn ban_decision(&self, ip: IpAddr) -> Option<Decision> {
        let ban = self.state.banned(ip)?;
        Some(self.deny(Denial {
            status: 403,
            source: "ban",
            rule: Some(ban.reason),
            action: "block",
            retry_after: Some(ban.until.saturating_sub(state::now()).max(1)),
        }))
    }

    pub async fn evaluate(
        &self,
        policy: &Policy,
        facts: &Facts<'_>,
        notes: &mut Notes,
    ) -> Decision {
        if let Some(decision) = self.ban_decision(facts.ip) {
            return decision;
        }
        // Virtual patches first (usually none: then no `Arc` is taken).
        let patches = if self.patches.load().rules.is_empty() {
            None
        } else {
            Some(self.patches.load_full())
        };
        for (patch, rule) in patches.iter().flat_map(|p| &p.rules) {
            if !patch.live(state::now()) || !rule.matches(facts, &policy.bots).await {
                continue;
            }
            self.rule_stats.record(
                "patch",
                &patch.id,
                &rule_stats::Hit {
                    site: facts.host,
                    route: None,
                    path: &self.audit.redacted_path(facts.path),
                    blocked: !rule.dry_run,
                    request_id: "",
                    variables: &[],
                    classes: &[],
                },
            );
            if rule.dry_run {
                notes.push((patch.id.clone(), "detect", "patch"));
                continue;
            }
            return self.deny(Denial {
                status: patch.status,
                source: "patch",
                rule: Some(patch.id.clone()),
                action: "block",
                retry_after: None,
            });
        }
        for rule in &policy.rules {
            if !rule.matches(facts, &policy.bots).await {
                continue;
            }
            let action = rule.action.name();
            self.rule_stats.record(
                "rule",
                &rule.name,
                &rule_stats::Hit {
                    site: facts.host,
                    route: None,
                    path: &self.audit.redacted_path(facts.path),
                    blocked: !rule.dry_run
                        && match rule.action {
                            Action::Block { .. } | Action::Ban { .. } => true,
                            // Not counted on mirrored traffic.
                            Action::RateLimit { .. } => !facts.tap,
                            _ => false,
                        },
                    request_id: "",
                    variables: &[],
                    classes: &[],
                },
            );
            self.metrics
                .rule_matches
                .with_label_values(&[
                    rule.name.as_str(),
                    if rule.dry_run { "dry_run" } else { action },
                ])
                .inc();
            let denial = match &rule.action {
                Action::Allow if !rule.dry_run => return Decision::Pass { skip_waf: true },
                Action::Allow | Action::Log => None,
                Action::Block { status } => Some(Denial {
                    status: *status,
                    source: "rule",
                    rule: Some(rule.name.clone()),
                    action: "block",
                    retry_after: None,
                }),
                Action::Ban { secs, status } => {
                    if !rule.dry_run && !facts.tap {
                        Box::pin(self.ban(facts.ip, *secs, &format!("rule:{}", rule.name))).await;
                    }
                    Some(Denial {
                        status: *status,
                        source: "rule",
                        rule: Some(rule.name.clone()),
                        action: "ban",
                        retry_after: Some(*secs),
                    })
                }
                Action::RateLimit { rate, status, .. } => {
                    // Rate counters are inline traffic's alone.
                    if facts.tap {
                        continue;
                    }
                    let taken = self.state.take(&rule.limit_key(facts), *rate).await;
                    taken.err().map(|retry_after| Denial {
                        status: *status,
                        source: "rule",
                        rule: Some(rule.name.clone()),
                        action: "rate_limit",
                        retry_after: Some(retry_after),
                    })
                }
                Action::Challenge => {
                    let cleared = challenge::cookie_value(facts.headers).is_some_and(|cookie| {
                        self.challenger.cleared(
                            cookie,
                            facts.site,
                            facts.ip,
                            facts.user_agent().unwrap_or(""),
                            state::now(),
                        )
                    });
                    if rule.dry_run {
                        if !cleared {
                            notes.push((rule.name.clone(), "dry_run", "rule"));
                        }
                    } else if !cleared {
                        if facts.tap {
                            notes.push((rule.name.clone(), "would_challenge", "rule"));
                            continue;
                        }
                        self.metrics
                            .decisions
                            .with_label_values(&["rule", "challenge"])
                            .inc();
                        return Decision::Challenge {
                            rule: rule.name.clone(),
                        };
                    }
                    continue;
                }
            };
            match denial {
                Some(_) if rule.dry_run => notes.push((rule.name.clone(), "dry_run", "rule")),
                Some(denial) => return self.deny(denial),
                None if matches!(rule.action, Action::Log) || rule.dry_run => {
                    notes.push((rule.name.clone(), "log", "rule"))
                }
                None => {}
            }
        }
        Decision::Pass { skip_waf: false }
    }

    /// Count a blocked request toward the automatic ban of its source.
    /// Returns the ban when this block triggered one.
    pub async fn strike(&self, ip: IpAddr) -> Option<state::Ban> {
        let auto = self.policy.load().auto_ban?;
        if self.client_ip.is_trusted(ip) {
            return None;
        }
        let hit = self
            .state
            .hit(
                &format!("strike|{}", ipset::client_key(ip)),
                auto.window_secs,
            )
            .await;
        if hit.count < auto.threshold || self.state.banned(ip).is_some() {
            return None;
        }
        let ban = Box::pin(self.ban(
            ip,
            auto.ban_secs,
            &format!("auto_ban:{} blocks in {}s", hit.count, auto.window_secs),
        ))
        .await;
        self.metrics
            .decisions
            .with_label_values(&["auto_ban", "ban"])
            .inc();
        tracing::warn!(%ip, secs = auto.ban_secs, "address banned after repeated blocked requests");
        Some(ban)
    }

    fn count_refusal(&self, event: &SecurityEvent) {
        if !matches!(
            event.action.as_str(),
            "detect" | "log" | "dry_run" | "allow"
        ) {
            self.refusals.add(1);
        }
    }

    /// Audit an upstream's answer that the API protection refused. The
    /// client did not write it: no reputation signal and no strike. (A match
    /// of the WAF's response rules does count: a client's probe often
    /// provokes the error they find.)
    pub fn record_api_answer(&self, event: SecurityEvent) {
        if !event.tap {
            self.count_refusal(&event);
        }
        self.audit.record(event);
    }

    /// Audit a refused request and count it toward auto-ban. Boxed: a large
    /// future (strikes may go to Redis), kept out of the request paths'
    /// state.
    pub fn refused(
        &self,
        event: SecurityEvent,
        ip: IpAddr,
        counts_as_strike: bool,
    ) -> wafi_common::future::BoxFuture<'_, ()> {
        Box::pin(async move {
            // Mirrored traffic: recorded only. No strike, reputation or
            // under-attack count.
            if event.tap {
                self.audit.record(event);
                return;
            }
            // The ban's event is made from this one as it came: the recorded
            // one is the same unless `[security.redact]` changes it.
            let template = self.audit.changes_events().then(|| event.clone());
            let signal = signal_of(&event.source, &event.action);
            self.count_refusal(&event);
            let recorded = self.audit.record(event);
            if let Some(signal) = signal {
                self.signal(ip, signal).await;
            }
            if counts_as_strike && let Some(ban) = self.strike(ip).await {
                let mut ban_event = template.unwrap_or_else(|| (*recorded).clone());
                ban_event.action = "ban".into();
                ban_event.source = "auto_ban".into();
                ban_event.rule = None;
                ban_event.detail = Some(ban.reason);
                self.audit.record(ban_event);
            }
        })
    }
}

/// The reputation signal a refusal or detection gives, by its audit source
/// and action.
fn signal_of(source: &str, action: &str) -> Option<&'static str> {
    let waf = source.starts_with("waf") || source == "websocket";
    Some(match (source, action) {
        (_, "block" | "ban") if waf => "waf_block",
        (_, "detect") if waf => "waf_detect",
        ("rule", "block" | "ban") => "rule_block",
        ("rule", "rate_limit") | ("ip_rate", _) => "rate_limited",
        ("auth", _) => "auth_failure",
        ("challenge", _) => "challenge_failed",
        ("antivirus", "block") => "antivirus",
        ("schema", "block") => "schema",
        ("api" | "api_graphql" | "api_grpc", "block" | "detect") => "api_violation",
        ("api_bola", "block" | "detect") => "bola_suspect",
        ("behavior", _) => return None,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Edge, RequiredHeader};
    use std::net::SocketAddr;
    use wafi_http_types::HeaderName;

    fn resolver(trusted: &[&str], header: &str) -> ClientIp {
        ClientIp::from_config(&Config {
            edge: Edge {
                trusted_proxies: trusted.iter().map(|s| s.to_string()).collect(),
                client_ip_header: header.into(),
                require_header: Some(RequiredHeader {
                    name: "X-Azure-FDID".into(),
                    values: vec!["fd-1".into()],
                }),
                ..Edge::default()
            },
            ..Config::default()
        })
        .unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::try_from(*k).unwrap(), v.parse().unwrap());
        }
        h
    }

    #[test]
    fn client_ip_behind_trusted_proxies() {
        let r = resolver(&["10.0.0.0/8", "147.243.0.0/16"], "x-forwarded-for");
        let proxy: SocketAddr = "10.1.2.3:5000".parse().unwrap();
        let direct: SocketAddr = "198.51.100.9:5000".parse().unwrap();
        let xff = headers(&[("x-forwarded-for", "1.2.3.4, 203.0.113.7, 147.243.1.1")]);
        assert_eq!(
            r.resolve(proxy, &xff),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        // Untrusted peers cannot choose their address.
        assert_eq!(r.resolve(direct, &xff), direct.ip());
        // Several header lines form one list; ports are tolerated.
        let split = headers(&[
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-for", "203.0.113.8:443"),
        ]);
        assert_eq!(
            r.resolve(proxy, &split),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // Garbage falls back to the peer.
        assert_eq!(
            r.resolve(proxy, &headers(&[("x-forwarded-for", "nonsense")])),
            proxy.ip()
        );
        assert_eq!(r.resolve(proxy, &HeaderMap::new()), proxy.ip());

        let cf = resolver(&["173.245.48.0/20"], "CF-Connecting-IP");
        assert_eq!(
            cf.resolve(
                "173.245.48.1:1".parse().unwrap(),
                &headers(&[("cf-connecting-ip", "2001:db8::5")])
            ),
            "2001:db8::5".parse::<IpAddr>().unwrap()
        );

        assert!(r.origin_ok(&headers(&[("x-azure-fdid", "fd-1")])));
        assert!(!r.origin_ok(&headers(&[("x-azure-fdid", "fd-2")])));
        assert!(!r.origin_ok(&HeaderMap::new()));
    }

    #[test]
    fn xff_walks_right_to_left_immune_to_attacker_left_poisoning() {
        let r = resolver(&["10.0.0.0/8", "147.243.0.0/16"], "x-forwarded-for");
        let proxy: SocketAddr = "10.1.2.3:5000".parse().unwrap();

        // Attacker prepends garbage token before the real IP appended by the trusted proxy.
        let poisoned = headers(&[(
            "x-forwarded-for",
            "garbage-not-an-ip, 198.51.100.42, 147.243.1.1",
        )]);
        assert_eq!(
            r.resolve(proxy, &poisoned),
            "198.51.100.42".parse::<IpAddr>().unwrap(),
            "right-to-left walk must extract attacker IP without falling back to trusted peer"
        );

        // Attacker sends a separate header line with invalid UTF-8 / garbage before the proxy's header.
        let mut multi = HeaderMap::new();
        multi.append(
            HeaderName::from_static("x-forwarded-for"),
            wafi_http_types::HeaderValue::from_bytes(b"\xff\xfe, spoof").unwrap(),
        );
        multi.append(
            HeaderName::from_static("x-forwarded-for"),
            wafi_http_types::HeaderValue::from_static("203.0.113.55, 10.9.9.9"),
        );
        assert_eq!(
            r.resolve(proxy, &multi),
            "203.0.113.55".parse::<IpAddr>().unwrap()
        );

        // If every right-side entry is trusted and then an attacker's garbage appears
        // directly to the left of the trusted hop, preserve the leftmost valid trusted IP
        // rather than blindly collapsing to an empty state.
        let only_trusted_right = headers(&[("x-forwarded-for", "not-an-ip, 147.243.1.1")]);
        assert_eq!(
            r.resolve(proxy, &only_trusted_right),
            "147.243.1.1".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn api_policy_provenance_survives_restart() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-prov");
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.toml");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        let token_path = dir.join("partner.token");
        std::fs::write(&token_path, "secret-partner-token\n").unwrap();

        let disk_policy = format!(
            r#"
[ip_sets.partner]
url = "https://partner.internal/feed"
bearer_token_file = "{}"
"#,
            token_path.display()
        );
        std::fs::write(&policy_path, &disk_policy).unwrap();

        let mut cfg = Config::default();
        cfg.security.policy_file = Some(policy_path.clone());
        cfg.security.state_dir = Some(state_dir.clone());
        let cfg = Arc::new(cfg);

        // Simulate an API-submitted policy that was validated and written to
        // `policy.toml` alongside its persisted provenance sidecar.
        let api_policy = r#"
[[rules]]
name = "api-rule"
action = "block"
when = { path = ["/api-added"] }
"#;
        let orig = Security::new(&cfg, &crate::metrics::Metrics::new()).unwrap();
        let orig_trusted = orig.trusted_refs.lock().unwrap().clone();
        assert!(
            orig_trusted
                .feed_urls
                .contains("https://partner.internal/feed")
        );
        let prov = PolicyProvenance {
            api_policy_sha256: wafi_common::sha256::Sha256::digest(api_policy.as_bytes()),
            trusted_refs: orig_trusted.clone(),
        };
        save_provenance(orig.provenance_file.as_ref(), &prov).unwrap();
        std::fs::write(&policy_path, api_policy).unwrap();
        drop(orig);

        // Restarting Security::new with the API-written policy on disk MUST
        // preserve the original disk-trusted refs (not drop or promote the API text)
        // and continue enforcing remote submission checks.
        let restarted = Arc::new(Security::new(&cfg, &crate::metrics::Metrics::new()).unwrap());
        assert_eq!(
            *restarted.last_api_policy_hash.lock().unwrap(),
            Some(prov.api_policy_sha256)
        );
        assert_eq!(*restarted.trusted_refs.lock().unwrap(), orig_trusted);
        assert!(
            restarted
                .validate_policy("[ip_sets.evil]\nfile = \"/etc/passwd\"")
                .await
                .is_err()
        );

        // If an operator subsequently edits `policy.toml` on disk (hash mismatch),
        // reload clears the stale provenance sidecar and promotes the operator edit.
        let op_policy = r#"
[[rules]]
name = "op-rule"
action = "block"
when = { path = ["/operator"] }
"#;
        std::fs::write(&policy_path, op_policy).unwrap();
        restarted.reload(false).await.unwrap();
        assert_eq!(*restarted.last_api_policy_hash.lock().unwrap(), None);
        assert!(!restarted.provenance_file.as_ref().unwrap().exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A Redis that lost its data (restarted empty, flushed, a stale server
    /// after a failover) lifts nothing; a removal still removes.
    #[tokio::test]
    async fn what_redis_loses_stays_in_force() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-redis-lost");
        let Some((_server, port)) = crate::redis::discovery_tests::own_server(&dir).await else {
            return;
        };
        let cfg: Config = toml::from_str(&format!(
            "admin_token_file = \"unused\"\n[security.redis]\nurl = \"redis://127.0.0.1:{port}\"\ntimeout_ms = 5000\n"
        ))
        .unwrap();
        let instance = || Arc::new(Security::new(&cfg, &crate::metrics::Metrics::new()).unwrap());
        let (first, second) = (instance(), instance());
        let shared = first.state.shared.clone().unwrap();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let lifted: IpAddr = "192.0.2.8".parse().unwrap();
        first.state.ban(ip, 600, "t").await;
        first.state.ban(lifted, 600, "t").await;
        first
            .state
            .ban_net("198.51.100.0/24".parse().unwrap(), 600, "t")
            .await;
        first.state.throttle(ip, 600, 1, 1, "t").await;
        first.state.ban_ja4("t13d", 600, "t").await;
        first
            .state
            .flag_asn(state::AsnFlag {
                asn: 64_500,
                until: state::now() + 600,
                created: state::now(),
                reason: "t".into(),
                action: state::FlagAction::Challenge,
                requests_per_minute: 1,
            })
            .await;
        first
            .state
            .set_under_attack(Some(state::UnderAttack {
                since: state::now(),
                until: state::now() + 600,
                reason: "t".into(),
                auto: false,
            }))
            .await;
        let patch: patches::Patch = wafi_common::json::from_value(wafi_common::json!({
            "id": "p1", "when": {"path": ["/x"]}, "created": state::now()
        }))
        .unwrap();
        first.patch_store.put(&patch).await.unwrap();
        first.refresh_patches().await;

        let flush = async || {
            shared
                .conn()
                .await
                .unwrap()
                .cmd(&[b"FLUSHALL"])
                .await
                .unwrap();
        };
        flush().await;
        first.resync(&shared).await;
        first.sync_patches().await;
        let held = |s: &Security| {
            (
                s.state.banned(ip).is_some(),
                s.state.banned("198.51.100.9".parse().unwrap()).is_some(),
                s.state.throttled(ip).is_some(),
                s.state.ja4_bans().len(),
                s.state.asn_flags().len(),
                s.state.under_attack().is_some(),
                s.patches.load().patches.len(),
            )
        };
        let all = (true, true, true, 1, 1, true, 1);
        assert_eq!(held(&first), all, "kept");
        // Written back: another instance gets them all.
        second.resync(&shared).await;
        second.sync_patches().await;
        assert_eq!(held(&second), all, "shared again");

        // Removals (the first instance missed their announcements) remove.
        assert!(second.state.unban(lifted).await);
        second
            .state
            .unban_net("198.51.100.0".parse().unwrap(), Some(24))
            .await;
        second.state.unthrottle(ip).await;
        second.state.unban_ja4("t13d").await;
        second.state.clear_asn(64_500).await;
        second.state.set_under_attack(None).await;
        second.patch_store.remove("p1").await.unwrap();
        first.resync(&shared).await;
        first.sync_patches().await;
        assert!(first.state.banned(lifted).is_none());
        assert_eq!(held(&first), (true, false, false, 0, 0, false, 0));
    }

    /// A published version is applied once: a restart leaves a later edit of
    /// the policy file alone, and the next version replaces it.
    #[tokio::test]
    async fn a_restart_keeps_a_hand_edit_made_after_a_published_version() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-policy-edit");
        let policy = dir.join("security.toml");
        std::fs::write(&policy, "").unwrap();
        let cfg: Config = toml::from_str(&format!(
            "admin_token_file = \"unused\"\n[security]\npolicy_file = {:?}\nstate_dir = {:?}\n",
            policy.display().to_string(),
            dir.display().to_string()
        ))
        .unwrap();
        let instance = || Arc::new(Security::new(&cfg, &crate::metrics::Metrics::new()).unwrap());
        let text = |path: &str| {
            format!(
                "[[rules]]\nname = \"r\"\naction = \"block\"\nwhen = {{ path = [\"{path}\"] }}\n"
            )
        };
        let first = instance();
        let versions = first.distribution.as_ref().unwrap();
        versions
            .publish(&text("/one"), "t", "", distribution::Stage::All)
            .await
            .unwrap();
        first.sync_policy().await;
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), text("/one"));

        std::fs::write(&policy, text("/edited")).unwrap();
        let restarted = instance();
        restarted.sync_policy().await;
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), text("/edited"));

        restarted
            .distribution
            .as_ref()
            .unwrap()
            .publish(&text("/two"), "t", "", distribution::Stage::All)
            .await
            .unwrap();
        restarted.sync_policy().await;
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), text("/two"));
    }
}
