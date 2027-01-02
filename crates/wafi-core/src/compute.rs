//! The gateway's compute pool: one place for the CPU work too long to run
//! on a connection's core (docs/performance/architecture.md §3, #138).
//!
//! The gateway serves each core from one single-threaded runtime
//! (`edge.per_core_runtime`), so work done inline holds up every other
//! connection of that core until it ends. Most inspections take a fraction of
//! a millisecond and stay inline. A large body goes to the pool instead: a
//! 64 KiB form takes ~30 ms of CRS, a 1 MiB body ~65 ms. So do a compressed
//! body (its decoded size is unknown until decoded) and a large schema check.
//! The connection's task waits for the result without blocking its core.
//!
//! The pool is `wafi_runtime::ComputePool`, one per process, shared by the
//! modules below:
//! - **Admission is bounded.** A full pool, or a client already holding more
//!   than its fair share while others wait, makes the caller shed the
//!   request ([`Busy`]) rather than queue it without end.
//! - **Fair share per client.** One client's large bodies cannot queue ahead
//!   of everyone else's.
//! - **Metrics per module.** The `wafi_gateway_compute_*` families.

use std::net::IpAddr;
use std::sync::OnceLock;

use wafi_runtime::{Class, ComputePool, Job, Module, ModuleConfig, PoolConfig, Rejected};

/// The work did not run, and why: the pool was full, the client was over
/// its share, or the job panicked. The caller sheds the request, as an
/// inspection that could not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy(pub Rejected);

/// The pool and its modules' handles.
pub struct Compute {
    pool: ComputePool,
    /// WAF inspections of request and response bodies and WebSocket
    /// messages.
    pub waf: Module,
    /// Decoding a request body's Content-Encoding.
    pub decode: Module,
    /// A body's schema and API-description checks.
    pub check: Module,
    /// The LLM guard's detectors over a long prompt or answer.
    pub guard: Module,
}

static GLOBAL: OnceLock<Compute> = OnceLock::new();

impl Compute {
    /// The process's pool, started from the first `edge` settings it is asked
    /// with (a reload does not resize it).
    pub fn global(edge: &crate::config::Edge) -> &'static Compute {
        GLOBAL.get_or_init(|| Compute::new(edge))
    }

    /// A pool of its own, from `edge`; the gateway uses [`Compute::global`].
    pub(crate) fn new(edge: &crate::config::Edge) -> Self {
        let floor = if edge.compute_key_floor_bytes == 0 {
            1 << 20
        } else {
            edge.compute_key_floor_bytes
        };
        let pool = ComputePool::new(PoolConfig {
            threads: edge.compute_threads,
            max_jobs: edge.compute_max_jobs,
            key_floor_cost: floor as u64,
            name: "wafi-compute".into(),
            ..PoolConfig::default()
        });
        // Placement is decided by each call site's threshold
        // (`edge.waf_offload_bytes`, [`Offload`]); these modules only label
        // the work.
        let module = |name| {
            pool.module(ModuleConfig {
                name,
                inline_below: 0,
            })
        };
        let (waf, decode, check) = (module("waf"), module("decode"), module("check"));
        let guard = module("guard");
        Self {
            pool,
            waf,
            decode,
            check,
            guard,
        }
    }

    /// Worker threads.
    pub fn threads(&self) -> usize {
        self.pool.threads()
    }

    /// The fairness key of a client address (a keyed hash), normalized the
    /// same way as all other per-client limits (`ipset::client_key`: IPv4 as
    /// is, IPv4-mapped IPv6 canonicalized, IPv6 masked to `/64`).
    pub fn client_key(&self, ip: IpAddr) -> u64 {
        match crate::security::ipset::client_key(ip) {
            IpAddr::V4(v4) => self.pool.key_of(&v4.octets()),
            IpAddr::V6(v6) => self.pool.key_of(&v6.octets()),
        }
    }

    /// The pool's metric families, to register with a registry.
    pub fn collectors(&self) -> Vec<Box<dyn wafi_common::metrics::Collector>> {
        self.pool.collectors()
    }

    /// The process's pool for a module built outside a running gateway's
    /// start-up (the prompt-injection classifier is compiled with the
    /// policy): the pool if it is running, else one started with the
    /// default settings. A lane's threads are its own, so only the shared
    /// threads' count depends on which settings came first.
    pub fn get_or_default() -> &'static Compute {
        Compute::global(&crate::config::Edge::default())
    }

    /// Threads reserved for one module, gathering its batches
    /// (`wafi_runtime::lane`).
    pub fn lane<W: wafi_runtime::LaneWork>(
        &self,
        config: wafi_runtime::LaneConfig,
        work: W,
    ) -> wafi_runtime::Lane<W> {
        self.pool.lane(config, work)
    }
}

/// Where one call site's work runs: inline under its threshold, else on the
/// compute pool under a client's fairness key.
#[derive(Clone)]
pub struct Offload {
    module: Option<Module>,
    below: usize,
    key: u64,
}

impl Offload {
    /// Work of `below` bytes or more goes to `module` under `key`; 0 keeps
    /// every job inline (`edge.waf_offload_bytes = 0`).
    pub fn new(module: &Module, below: usize, key: u64) -> Self {
        Self {
            module: Some(module.clone()),
            below,
            key,
        }
    }

    /// Everything inline.
    pub fn inline() -> Self {
        Self {
            module: None,
            below: 0,
            key: 0,
        }
    }

    /// Whether work on `len` bytes runs on the calling core.
    pub fn runs_inline(&self, len: usize) -> bool {
        self.module.is_none() || self.below == 0 || len < self.below
    }

    /// Run `job`, on `len` bytes, where it belongs: inline, or on the pool
    /// without blocking the calling thread. `Busy` when the pool refused it
    /// (full, over the client's share) or it panicked there.
    pub async fn run<R, F>(&self, len: usize, job: F) -> Result<R, Busy>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        match &self.module {
            Some(module) if !self.runs_inline(len) => module
                .run(
                    Job::new(job)
                        .class(Class::Interactive)
                        .key(self.key)
                        .cost(len as u64),
                )
                .await
                .map_err(Busy),
            _ => Ok(job()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute() -> &'static Compute {
        Compute::global(&crate::config::Edge::default())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn large_work_runs_off_the_calling_thread() {
        let caller = std::thread::current().id();
        let offload = Offload::new(&compute().waf, 16, 7);
        assert_eq!(
            offload.run(15, || std::thread::current().id()).await,
            Ok(caller)
        );
        assert_ne!(
            offload
                .run(16, || std::thread::current().id())
                .await
                .unwrap(),
            caller
        );
        assert_eq!(Offload::inline().run(1 << 30, || 3).await, Ok(3));
        assert!(compute().threads() >= 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_caller_keeps_serving_while_a_job_runs() {
        // A long job on the pool does not stop the caller's runtime from
        // running other tasks meanwhile.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let offload = Offload::new(&compute().waf, 1, 1);
        let job = tokio::spawn(async move {
            offload
                .run(1, || {
                    std::thread::sleep(std::time::Duration::from_millis(200))
                })
                .await
        });
        let other = tokio::spawn(async move {
            let _ = tx.send(());
        });
        tokio::time::timeout(std::time::Duration::from_millis(100), rx)
            .await
            .expect("the runtime ran another task while the job ran")
            .unwrap();
        other.await.unwrap();
        job.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_job_that_panics_reports_busy() {
        let offload = Offload::new(&compute().waf, 1, 2);
        assert_eq!(
            offload.run(1, || -> u8 { panic!("job panics") }).await,
            Err(Busy(Rejected::Panicked))
        );
        // The pool still runs jobs afterwards.
        assert_eq!(offload.run(1, || 7).await, Ok(7));
    }

    #[test]
    fn client_key_masks_ipv6_to_64_and_canonicalizes_mapped_v4() {
        let c = compute();
        let a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:1:ffff:ffff:ffff:fffe".parse().unwrap();
        let other: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
        assert_eq!(c.client_key(a), c.client_key(b));
        assert_ne!(c.client_key(a), c.client_key(other));

        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(c.client_key(v4), c.client_key(mapped));
    }
}
