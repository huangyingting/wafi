//! Active health checks of a `[[tcp]]` listener's upstreams: connect (with
//! TLS when the upstreams use it, and a PROXY `LOCAL` header when they expect
//! one), send the configured bytes and read the expected start of a reply.
//! After `fails` failures in a row an upstream is tried only when no other is
//! left; `passes` successes bring it back and close its circuit.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::ensure;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

use super::{Listener, TcpUpstream, connect_one};
use crate::config::TcpHealthCheck;

/// Check each of `upstreams` on its own task until the set is dropped.
pub(super) fn spawn(
    state: &Arc<Listener>,
    upstreams: impl Iterator<Item = Arc<TcpUpstream>>,
) -> JoinSet<()> {
    let mut checks = JoinSet::new();
    let Some(check) = &state.proxy.health_check else {
        return checks;
    };
    for upstream in upstreams {
        checks.spawn(run(state.clone(), upstream, check.clone()));
    }
    checks
}

async fn run(state: Arc<Listener>, upstream: Arc<TcpUpstream>, check: TcpHealthCheck) {
    let name = state.proxy.name.as_str();
    let healthy = state
        .gw
        .app
        .metrics
        .tcp_upstream_healthy
        .with_label_values(&[name, upstream.spec.as_str()]);
    healthy.set(1);
    let timeout = Duration::from_millis(check.timeout_ms);
    let mut tick = tokio::time::interval(Duration::from_secs(check.interval_secs));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut failures, mut successes) = (0u32, 0u32);
    loop {
        tick.tick().await;
        let outcome = match tokio::time::timeout(timeout, probe(&state, &upstream, &check)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(anyhow::anyhow!("timed out")),
        };
        let down = upstream.down.load(Ordering::Acquire);
        match outcome {
            Ok(()) => {
                failures = 0;
                successes = successes.saturating_add(1);
                if down && successes >= check.passes {
                    upstream.down.store(false, Ordering::Release);
                    upstream.record_success();
                    healthy.set(1);
                    tracing::info!(tcp = %name, upstream = %upstream.spec, "upstream passes its health checks");
                }
            }
            Err(e) => {
                successes = 0;
                failures = failures.saturating_add(1);
                if !down && failures >= check.fails {
                    upstream.down.store(true, Ordering::Release);
                    healthy.set(0);
                    tracing::warn!(tcp = %name, upstream = %upstream.spec, error = %format!("{e:#}"), "upstream fails its health checks");
                }
            }
        }
    }
}

async fn probe(
    state: &Listener,
    upstream: &TcpUpstream,
    check: &TcpHealthCheck,
) -> anyhow::Result<()> {
    let mut stream = connect_one(state, &upstream.spec, None).await?;
    if !check.send.is_empty() {
        stream.write_all(check.send.as_bytes()).await?;
        stream.flush().await?;
    }
    if !check.expect.is_empty() {
        let mut reply = vec![0u8; check.expect.len()];
        stream.read_exact(&mut reply).await?;
        ensure!(reply == check.expect.as_bytes(), "unexpected reply");
    }
    Ok(())
}
