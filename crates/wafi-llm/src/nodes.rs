//! Routable nodes and backend selection.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use wafi_common::current::Current;
use wafi_common::sha256::Sha256;
pub(crate) use wafi_core::{is_forbidden_backend_ip, is_forbidden_metadata_host};

use crate::load::Load;
use crate::node_table::{GatewayNode, NodeTable, RouteState};

fn validate_backend_url_common(raw: &str) -> Result<wafi_http::url::Url, String> {
    let url = wafi_http::url::Url::parse(raw).map_err(|e| {
        if e.starts_with("unsupported scheme") {
            "base_url scheme must be http or https".to_string()
        } else {
            format!("invalid base_url: {e}")
        }
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("base_url must not contain userinfo".into());
    }
    if url.port() == Some(0) {
        return Err("base_url has invalid port 0".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("base_url must not contain query or fragment".into());
    }
    let host_str = url.host_str();
    let host_str = host_str.as_str();
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if is_forbidden_backend_ip(ip) {
            return Err("base_url targets a forbidden IP range".into());
        }
    } else if is_forbidden_metadata_host(unbracketed) {
        return Err("base_url targets a forbidden metadata host".into());
    }
    Ok(url)
}

/// Validate a node backend `base_url` as a strict `http://` or `https://`
/// origin-only URL (no userinfo, path, query, or fragment) and reject
/// unspecified, multicast, broadcast, link-local, or cloud-metadata targets.
/// Returns the canonical origin (`scheme://host[:port]`).
pub fn validate_node_base_url(raw: &str) -> Result<String, String> {
    let url = validate_backend_url_common(raw)?;
    if !matches!(url.path(), "" | "/") {
        return Err("base_url must be origin-only with no path".into());
    }
    Ok(url.origin())
}

/// Validate an external provider `base_url` (which may include a version or
/// deployment path prefix such as `/v1` or `/openai/v1`) against SSRF,
/// userinfo smuggling, query/fragment injection, and forbidden hosts/IPs.
pub fn validate_provider_base_url(raw: &str) -> Result<String, String> {
    let url = validate_backend_url_common(raw)?;
    Ok(url.to_string().trim_end_matches('/').to_string())
}

pub struct NodeRuntime {
    pub id: String,
    pub region: String,
    pub model: String,
    pub base_url: String,
    ready: AtomicBool,
    inflight: AtomicU64,
    /// Milliseconds since `epoch` until which the circuit is open.
    circuit_open_until: AtomicU64,
    /// Failed attempts in a row.
    failures: AtomicU32,
    /// Its health checks fail; and how many probes in a row said otherwise.
    unhealthy: AtomicBool,
    probe_streak: AtomicU32,
    /// The last scraped [`Load`], packed, and when it came (milliseconds
    /// since `epoch` plus one; 0: never).
    load: AtomicU64,
    load_at: AtomicU64,
    /// The node's part in affinity ranking, from its id: every gateway ranks
    /// the same.
    seed: u64,
    epoch: Instant,
}

impl NodeRuntime {
    fn new(node: &GatewayNode) -> Self {
        Self {
            id: node.id.clone(),
            region: node.region.clone(),
            model: node.model.clone(),
            base_url: node.base_url.trim_end_matches('/').to_string(),
            ready: AtomicBool::new(node.state == RouteState::Ready),
            inflight: AtomicU64::new(0),
            circuit_open_until: AtomicU64::new(0),
            failures: AtomicU32::new(0),
            unhealthy: AtomicBool::new(false),
            probe_streak: AtomicU32::new(0),
            load: AtomicU64::new(0),
            load_at: AtomicU64::new(0),
            seed: u64::from_le_bytes(Sha256::digest(&node.id)[..8].try_into().expect("32 bytes")),
            epoch: Instant::now(),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    pub fn inflight(&self) -> u64 {
        self.inflight.load(Ordering::Relaxed)
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn circuit_open(&self) -> bool {
        self.now_ms() < self.circuit_open_until.load(Ordering::Relaxed)
    }

    /// Stop preferring this node for `duration` after a failure.
    pub fn trip(&self, duration: Duration) {
        let until = self.now_ms() + duration.as_millis() as u64;
        self.circuit_open_until.fetch_max(until, Ordering::Relaxed);
    }

    pub fn reset_circuit(&self) {
        self.circuit_open_until.store(0, Ordering::Relaxed);
    }

    /// Count a failed attempt; `threshold` in a row open the circuit.
    pub fn record_failure(&self, threshold: u32, open: Duration) {
        if self.failures.fetch_add(1, Ordering::Relaxed) + 1 >= threshold {
            self.failures.store(0, Ordering::Relaxed);
            self.trip(open);
        }
    }

    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.reset_circuit();
    }

    pub fn is_healthy(&self) -> bool {
        !self.unhealthy.load(Ordering::Relaxed)
    }

    /// A health probe's outcome: `fails` failures in a row mark the node
    /// unhealthy, `passes` successes in a row bring it back and close its
    /// circuit. (One task probes a node.)
    pub(crate) fn probed(&self, ok: bool, fails: u32, passes: u32) {
        let healthy = self.is_healthy();
        if ok == healthy {
            self.probe_streak.store(0, Ordering::Relaxed);
            return;
        }
        let needed = if healthy { fails } else { passes };
        if self.probe_streak.fetch_add(1, Ordering::Relaxed) + 1 >= needed {
            self.probe_streak.store(0, Ordering::Relaxed);
            self.unhealthy.store(healthy, Ordering::Relaxed);
            if !healthy {
                self.record_success();
            }
        }
    }

    pub(crate) fn set_load(&self, load: Load) {
        self.load.store(load.pack(), Ordering::Relaxed);
        self.load_at.store(self.now_ms() + 1, Ordering::Relaxed);
    }

    /// The last scraped load, if no older than `max_age`.
    pub fn load_within(&self, max_age: Duration) -> Option<Load> {
        let at = self.load_at.load(Ordering::Relaxed);
        (at != 0 && u128::from((self.now_ms() + 1).saturating_sub(at)) <= max_age.as_millis())
            .then(|| Load::unpack(self.load.load(Ordering::Relaxed)))
    }

    /// How loaded a node with a fresh scrape is. The gateway's own count is
    /// newer than the scrape, the node's includes what others sent it;
    /// queued requests count twice, and a filling KV cache scales the whole.
    fn score(&self, load: Load) -> u64 {
        let held = self
            .inflight()
            .max(u64::from(load.running) + u64::from(load.waiting));
        (1 + held + u64::from(load.waiting)).saturating_mul(1000 + u64::from(load.kv_permille))
    }

    pub fn acquire(self: &Arc<Self>) -> InflightGuard {
        self.inflight.fetch_add(1, Ordering::Relaxed);
        InflightGuard(self.clone())
    }
}

/// Decrements the node's in-flight count when the request ends.
pub struct InflightGuard(Arc<NodeRuntime>);

impl InflightGuard {
    pub fn node(&self) -> &Arc<NodeRuntime> {
        &self.0
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What, besides in-flight requests, chooses among a model's nodes. The
/// default: nothing.
#[derive(Default)]
pub struct Preference {
    /// Compare the nodes' scraped loads, when both are no older than this.
    pub max_load_age: Option<Duration>,
    pub affinity: Option<Affinity>,
}

/// Send requests with the same prompt prefix to the same node, while it is
/// not over-loaded.
pub struct Affinity {
    /// The prefix's hash.
    pub key: u64,
    /// A node takes such a request while it has fewer in flight than this
    /// times the mean, or than `min_inflight`.
    pub load_factor: f64,
    pub min_inflight: u64,
}

/// Where an affine request went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AffinityOutcome {
    /// The prefix's node.
    Preferred,
    /// The next in the prefix's order, the first being busy.
    Spilled,
    /// All were busy: chosen by load.
    Fallback,
}

impl AffinityOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Preferred => "preferred",
            Self::Spilled => "spilled",
            Self::Fallback => "fallback",
        }
    }
}

/// SplitMix64's output function.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// The first node in the key's order (rendezvous hashing: a node coming or
/// going moves only its own keys) that is under the load bound and has no
/// queue, and its place in that order.
fn affine<'a>(
    pool: &[&'a Arc<NodeRuntime>],
    affinity: &Affinity,
    max_load_age: Option<Duration>,
) -> Option<(&'a Arc<NodeRuntime>, usize)> {
    let total: u64 = pool.iter().map(|n| n.inflight()).sum();
    let mean = (total + 1) as f64 / pool.len() as f64;
    let bound = ((affinity.load_factor * mean).ceil() as u64).max(affinity.min_inflight);
    let mut ranked: Vec<(u64, &'a Arc<NodeRuntime>)> = pool
        .iter()
        .map(|&n| (mix(affinity.key ^ n.seed), n))
        .collect();
    ranked.sort_unstable_by_key(|r| std::cmp::Reverse(r.0));
    ranked.into_iter().enumerate().find_map(|(rank, (_, n))| {
        let queued = max_load_age
            .and_then(|age| n.load_within(age))
            .is_some_and(|l| l.waiting > 0);
        (n.inflight() < bound && !queued).then_some((n, rank))
    })
}

#[derive(Default)]
struct Table {
    version: u64,
    nodes: Vec<Arc<NodeRuntime>>,
    by_model: HashMap<String, Vec<Arc<NodeRuntime>>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    Stale { current: u64 },
    InvalidNode { id: String, reason: String },
}

pub struct NodeRegistry {
    table: Current<Table>,
    update_lock: std::sync::Mutex<()>,
    /// Backends from configuration; always present alongside the
    /// orchestrator's nodes (`PUT /admin/v1/nodes`).
    static_nodes: Vec<Arc<NodeRuntime>>,
}

impl Default for NodeRegistry {
    fn default() -> Self {
        Self::with_static(Vec::new())
    }
}

fn index(nodes: &[Arc<NodeRuntime>]) -> HashMap<String, Vec<Arc<NodeRuntime>>> {
    let mut by_model: HashMap<String, Vec<Arc<NodeRuntime>>> = HashMap::new();
    for node in nodes {
        by_model
            .entry(node.model.clone())
            .or_default()
            .push(node.clone());
    }
    by_model
}

impl NodeRegistry {
    /// A registry with configured pools: one ready node per backend URL.
    pub fn with_static(pools: Vec<(String, Vec<String>)>) -> Self {
        let static_nodes: Vec<Arc<NodeRuntime>> = pools
            .into_iter()
            .flat_map(|(pool, backends)| {
                backends.into_iter().enumerate().map(move |(i, url)| {
                    Arc::new(NodeRuntime::new(&GatewayNode {
                        id: format!("static:{pool}:{i}"),
                        region: "static".into(),
                        model: pool.clone(),
                        base_url: url,
                        state: RouteState::Ready,
                    }))
                })
            })
            .collect();
        Self {
            table: Current::from_pointee(Table {
                version: 0,
                nodes: static_nodes.clone(),
                by_model: index(&static_nodes),
            }),
            update_lock: std::sync::Mutex::new(()),
            static_nodes,
        }
    }

    pub fn version(&self) -> u64 {
        self.table.load().version
    }

    /// Replace the table. Runtimes (in-flight counters, circuits) survive for
    /// nodes whose identity and address are unchanged; a node that disappears
    /// keeps serving the requests already routed to it.
    pub fn update(&self, incoming: NodeTable) -> Result<(), UpdateError> {
        let _guard = self.update_lock.lock().unwrap();
        let current = self.table.load();
        if incoming.version < current.version {
            return Err(UpdateError::Stale {
                current: current.version,
            });
        }
        let mut validated: Vec<(&GatewayNode, String)> = Vec::with_capacity(incoming.nodes.len());
        for node in incoming
            .nodes
            .iter()
            .filter(|n| !n.id.starts_with("static:"))
        {
            if node.id.is_empty() || node.model.is_empty() {
                return Err(UpdateError::InvalidNode {
                    id: node.id.clone(),
                    reason: "node id and model must be non-empty".into(),
                });
            }
            let canonical_url = validate_node_base_url(&node.base_url).map_err(|reason| {
                UpdateError::InvalidNode {
                    id: node.id.clone(),
                    reason,
                }
            })?;
            validated.push((node, canonical_url));
        }
        let existing: HashMap<&str, &Arc<NodeRuntime>> = current
            .nodes
            .iter()
            .filter(|n| !n.id.starts_with("static:"))
            .map(|n| (n.id.as_str(), n))
            .collect();
        let mut nodes = Vec::with_capacity(validated.len() + self.static_nodes.len());
        for (node, canonical_url) in validated {
            let runtime = match existing.get(node.id.as_str()) {
                Some(rt) if rt.base_url == canonical_url && rt.model == node.model => (*rt).clone(),
                _ => {
                    let mut normalized = node.clone();
                    normalized.base_url = canonical_url;
                    Arc::new(NodeRuntime::new(&normalized))
                }
            };
            runtime
                .ready
                .store(node.state == RouteState::Ready, Ordering::Relaxed);
            nodes.push(runtime);
        }
        nodes.extend(self.static_nodes.iter().cloned());
        let by_model = index(&nodes);
        self.table.store(Arc::new(Table {
            version: incoming.version,
            nodes,
            by_model,
        }));
        Ok(())
    }

    pub fn nodes(&self) -> Vec<Arc<NodeRuntime>> {
        self.table.load().nodes.clone()
    }

    /// Models that currently have at least one node in the table.
    pub fn models(&self) -> Vec<String> {
        let mut models: Vec<String> = self.table.load().by_model.keys().cloned().collect();
        models.sort();
        models
    }

    pub fn has_model(&self, model: &str) -> bool {
        self.table.load().by_model.contains_key(model)
    }

    /// Power-of-two-choices on in-flight requests among ready nodes, skipping
    /// `exclude`. Nodes with an open circuit are used only when nothing else
    /// is available.
    pub fn select(&self, model: &str, exclude: &[String]) -> Option<Arc<NodeRuntime>> {
        self.select_with(model, exclude, &Preference::default())
            .map(|(node, _)| node)
    }

    /// [`Self::select`] with a preference: a prefix's node while it can take
    /// the request, else two choices compared by scraped load where both are
    /// fresh, by in-flight requests otherwise.
    pub fn select_with(
        &self,
        model: &str,
        exclude: &[String],
        preference: &Preference,
    ) -> Option<(Arc<NodeRuntime>, Option<AffinityOutcome>)> {
        let table = self.table.load();
        let candidates: Vec<&Arc<NodeRuntime>> = table
            .by_model
            .get(model)?
            .iter()
            .filter(|n| n.is_ready() && !exclude.contains(&n.id))
            .collect();
        let healthy: Vec<&Arc<NodeRuntime>> = candidates
            .iter()
            .copied()
            .filter(|n| n.is_healthy() && !n.circuit_open())
            .collect();
        let pool = if healthy.is_empty() {
            candidates
        } else {
            healthy
        };
        let affinity = preference.affinity.as_ref();
        match pool.len() {
            0 => None,
            1 => Some((
                pool[0].clone(),
                affinity.map(|_| AffinityOutcome::Preferred),
            )),
            len => {
                if let Some(affinity) = affinity
                    && let Some((node, rank)) = affine(&pool, affinity, preference.max_load_age)
                {
                    let outcome = if rank == 0 {
                        AffinityOutcome::Preferred
                    } else {
                        AffinityOutcome::Spilled
                    };
                    return Some((node.clone(), Some(outcome)));
                }
                let a = wafi_common::rand::usize(..len);
                let mut b = wafi_common::rand::usize(..len - 1);
                if b >= a {
                    b += 1;
                }
                let (a, b) = (pool[a], pool[b]);
                let loads = preference
                    .max_load_age
                    .and_then(|age| Some((a.load_within(age)?, b.load_within(age)?)));
                let b_is_lighter = match loads {
                    Some((of_a, of_b)) => b.score(of_b) < a.score(of_a),
                    None => b.inflight() < a.inflight(),
                };
                let pick = if b_is_lighter { b } else { a };
                Some((pick.clone(), affinity.map(|_| AffinityOutcome::Fallback)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, model: &str, state: RouteState) -> GatewayNode {
        GatewayNode {
            id: id.into(),
            region: "r".into(),
            model: model.into(),
            base_url: format!("http://{id}"),
            state,
        }
    }

    #[test]
    fn rejects_stale_versions() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 5,
            nodes: vec![],
        })
        .unwrap();
        assert_eq!(
            reg.update(NodeTable {
                version: 4,
                nodes: vec![]
            }),
            Err(UpdateError::Stale { current: 5 })
        );
        assert!(
            reg.update(NodeTable {
                version: 5,
                nodes: vec![]
            })
            .is_ok()
        );
    }

    #[test]
    fn failures_in_a_row_and_failed_probes_take_a_node_out() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![
                node("a", "m", RouteState::Ready),
                node("b", "m", RouteState::Ready),
            ],
        })
        .unwrap();
        let picks = |avoided: &str| (0..40).all(|_| reg.select("m", &[]).unwrap().id != avoided);
        let a = reg.nodes()[0].clone();
        let open = Duration::from_secs(60);
        for _ in 0..2 {
            a.record_failure(3, open);
        }
        a.record_success();
        for _ in 0..2 {
            a.record_failure(3, open);
        }
        assert!(!a.circuit_open(), "failures were not in a row");
        a.record_failure(3, open);
        assert!(a.circuit_open() && picks("a"));
        // A shorter failure does not cut a longer rest short.
        a.trip(Duration::ZERO);
        assert!(a.circuit_open());
        a.record_success();
        assert!(!a.circuit_open());

        a.probed(false, 2, 2);
        a.probed(true, 2, 2);
        a.probed(false, 2, 2);
        assert!(a.is_healthy(), "failed probes were not in a row");
        a.probed(false, 2, 2);
        assert!(!a.is_healthy() && picks("a"));
        a.probed(true, 2, 2);
        assert!(!a.is_healthy());
        a.probed(true, 2, 2);
        assert!(a.is_healthy());
        // With no other node left, an unhealthy one is still taken.
        a.probed(false, 1, 1);
        assert_eq!(reg.select("m", &["b".into()]).unwrap().id, "a");
    }

    #[test]
    fn selects_ready_nodes_only() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![
                node("a", "m", RouteState::Draining),
                node("b", "m", RouteState::Ready),
            ],
        })
        .unwrap();
        for _ in 0..20 {
            assert_eq!(reg.select("m", &[]).unwrap().id, "b");
        }
        assert!(reg.select("m", &["b".into()]).is_none());
        assert!(reg.select("other", &[]).is_none());
    }

    #[test]
    fn prefers_less_loaded_and_closed_circuits() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![
                node("a", "m", RouteState::Ready),
                node("b", "m", RouteState::Ready),
            ],
        })
        .unwrap();
        let a = reg.nodes().into_iter().find(|n| n.id == "a").unwrap();
        let _guards: Vec<_> = (0..5).map(|_| a.acquire()).collect();
        for _ in 0..20 {
            assert_eq!(reg.select("m", &[]).unwrap().id, "b");
        }
        let b = reg.nodes().into_iter().find(|n| n.id == "b").unwrap();
        b.trip(Duration::from_secs(60));
        assert_eq!(reg.select("m", &[]).unwrap().id, "a");
    }

    fn pool_of(ids: &[&str]) -> NodeRegistry {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: ids
                .iter()
                .map(|id| node(id, "m", RouteState::Ready))
                .collect(),
        })
        .unwrap();
        reg
    }

    fn named(reg: &NodeRegistry, id: &str) -> Arc<NodeRuntime> {
        reg.nodes().into_iter().find(|n| n.id == id).unwrap()
    }

    #[test]
    fn fresh_loads_choose_and_stale_ones_leave_it_to_inflight() {
        let reg = pool_of(&["a", "b"]);
        let (a, b) = (named(&reg, "a"), named(&reg, "b"));
        let preference = Preference {
            max_load_age: Some(Duration::from_secs(60)),
            affinity: None,
        };
        let choose = |preference: &Preference| {
            (0..20)
                .map(|_| reg.select_with("m", &[], preference).unwrap().0.id.clone())
                .collect::<std::collections::BTreeSet<_>>()
        };
        a.set_load(Load {
            waiting: 4,
            running: 8,
            kv_permille: 500,
        });
        // One scrape only: by in-flight, so either.
        assert_eq!(choose(&preference).len(), 2);
        b.set_load(Load::default());
        assert_eq!(choose(&preference), ["b".to_string()].into());
        // The same queues: the emptier KV cache.
        a.set_load(Load {
            waiting: 0,
            running: 2,
            kv_permille: 100,
        });
        b.set_load(Load {
            waiting: 0,
            running: 2,
            kv_permille: 900,
        });
        assert_eq!(choose(&preference), ["a".to_string()].into());
        // Too old to use, or not asked for.
        std::thread::sleep(Duration::from_millis(20));
        let stale = Preference {
            max_load_age: Some(Duration::from_millis(5)),
            affinity: None,
        };
        assert_eq!(choose(&stale).len(), 2);
        assert_eq!(choose(&Preference::default()).len(), 2);
        // A node with an open circuit is out whatever it last reported.
        a.trip(Duration::from_secs(60));
        assert_eq!(choose(&preference), ["b".to_string()].into());
    }

    #[test]
    fn affinity_keeps_a_prefix_on_one_node_within_the_load_bound() {
        let reg = pool_of(&["a", "b", "c"]);
        let affine = |key: u64, exclude: &[String]| {
            let preference = Preference {
                max_load_age: Some(Duration::from_secs(60)),
                affinity: Some(Affinity {
                    key,
                    load_factor: 1.25,
                    min_inflight: 2,
                }),
            };
            let (node, outcome) = reg.select_with("m", exclude, &preference).unwrap();
            (node, outcome.unwrap())
        };
        let (home, outcome) = affine(7, &[]);
        assert_eq!(outcome, AffinityOutcome::Preferred);
        for _ in 0..20 {
            assert_eq!(affine(7, &[]).0.id, home.id);
        }
        // Keys spread over the nodes.
        let homes: std::collections::BTreeSet<String> =
            (0..64).map(|k| affine(k, &[]).0.id.clone()).collect();
        assert_eq!(homes.len(), 3);
        // Under the floor it takes more; over the bound the next in order
        // does.
        let first = home.acquire();
        assert_eq!(affine(7, &[]).0.id, home.id);
        let second = home.acquire();
        let (next, outcome) = affine(7, &[]);
        assert_eq!(outcome, AffinityOutcome::Spilled);
        assert_ne!(next.id, home.id);
        drop((first, second));
        // A queue on the node sends the prefix elsewhere.
        home.set_load(Load {
            waiting: 1,
            running: 8,
            kv_permille: 0,
        });
        assert_eq!(affine(7, &[]).0.id, next.id);
        home.set_load(Load::default());
        // A retry takes the next in order.
        assert_eq!(affine(7, std::slice::from_ref(&home.id)).0.id, next.id);
        // All busy: by load.
        let _busy: Vec<_> = reg
            .nodes()
            .iter()
            .flat_map(|n| {
                n.set_load(Load {
                    waiting: 1,
                    running: 8,
                    kv_permille: 0,
                });
                [n.acquire()]
            })
            .collect();
        assert_eq!(affine(7, &[]).1, AffinityOutcome::Fallback);
    }

    #[test]
    fn a_bounded_load_never_fills_one_node() {
        let reg = pool_of(&["a", "b", "c", "d"]);
        let preference = Preference {
            max_load_age: None,
            affinity: Some(Affinity {
                key: 1,
                load_factor: 1.25,
                min_inflight: 1,
            }),
        };
        // Every request has the same prefix and none finishes.
        let held: Vec<_> = (0..400)
            .map(|_| {
                let (node, _) = reg.select_with("m", &[], &preference).unwrap();
                node.acquire()
            })
            .collect();
        for node in reg.nodes() {
            assert!(
                node.inflight() <= (1.25f64 * 400.0 / 4.0).ceil() as u64,
                "{} holds {}",
                node.id,
                node.inflight()
            );
        }
        drop(held);
    }

    #[test]
    fn static_pools_survive_controller_updates() {
        let reg = NodeRegistry::with_static(vec![("p".into(), vec!["http://s1".into()])]);
        assert_eq!(reg.select("p", &[]).unwrap().id, "static:p:0");
        reg.update(NodeTable {
            version: 3,
            nodes: vec![node("a", "p", RouteState::Ready)],
        })
        .unwrap();
        assert_eq!(reg.nodes().len(), 2);
        reg.update(NodeTable {
            version: 4,
            nodes: vec![],
        })
        .unwrap();
        assert_eq!(reg.select("p", &[]).unwrap().id, "static:p:0");
    }

    #[test]
    fn runtime_survives_state_change() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![node("a", "m", RouteState::Ready)],
        })
        .unwrap();
        let before = reg.nodes()[0].clone();
        let _guard = before.acquire();
        reg.update(NodeTable {
            version: 2,
            nodes: vec![node("a", "m", RouteState::Draining)],
        })
        .unwrap();
        let after = reg.nodes()[0].clone();
        assert!(Arc::ptr_eq(&before, &after));
        assert_eq!(after.inflight(), 1);
        assert!(!after.is_ready());
    }

    #[test]
    fn validates_node_base_urls_against_ssrf_and_smuggling() {
        for ok in [
            ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
            ("https://10.0.0.5:8443/", "https://10.0.0.5:8443"),
            (
                "http://vllm-0.internal:8000/",
                "http://vllm-0.internal:8000",
            ),
            ("http://[::1]:8000", "http://[::1]:8000"),
        ] {
            assert_eq!(validate_node_base_url(ok.0).unwrap(), ok.1);
        }
        for bad in [
            "http://169.254.169.254",
            "http://[::ffff:169.254.169.254]",
            "http://[::169.254.169.254]",
            "http://100.100.100.200",
            "http://metadata.google.internal",
            "http://metadata.goog.",
            "http://0.0.0.0:8000",
            "http://[fe80::1]:8000",
            "file:///etc/passwd",
            "ftp://10.0.0.5:21",
            "http://user:pass@10.0.0.5:8000",
            "http://10.0.0.5:8000/v1/extra",
            "http://10.0.0.5:8000/?foo=bar",
            "http://10.0.0.5:8000/#frag",
        ] {
            assert!(
                validate_node_base_url(bad).is_err(),
                "expected invalid node URL to be rejected: {bad}"
            );
        }

        let reg = NodeRegistry::default();
        let err = reg
            .update(NodeTable {
                version: 1,
                nodes: vec![GatewayNode {
                    id: "bad".into(),
                    region: "r".into(),
                    model: "m".into(),
                    base_url: "http://169.254.169.254".into(),
                    state: RouteState::Ready,
                }],
            })
            .unwrap_err();
        assert!(matches!(err, UpdateError::InvalidNode { id, .. } if id == "bad"));

        // Provider URLs allow version path prefixes while rejecting SSRF targets.
        for ok in [
            "https://api.openai.com/v1",
            "https://my-res.openai.azure.com/openai/v1/",
            "http://10.0.0.5:8000/v1",
        ] {
            assert!(
                validate_provider_base_url(ok).is_ok(),
                "expected valid provider URL: {ok}"
            );
        }
        for bad in [
            "http://169.254.169.254/v1",
            "https://metadata.google.internal/v1",
            "https://user:pass@api.openai.com/v1",
            "https://api.openai.com:0/v1",
            "https://api.openai.com/v1?x=1",
            "https://api.openai.com/v1#frag",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_provider_base_url(bad).is_err(),
                "expected invalid provider URL: {bad}"
            );
        }
    }
}
