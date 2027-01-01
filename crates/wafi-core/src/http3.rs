//! HTTP/3 over QUIC (UDP), next to HTTP/1 and HTTP/2 on TCP. Requests go
//! through the same router, so the edge guard, WAF, security policy, sites
//! and LLM API apply unchanged. At the connection level:
//!
//! * banned sources are refused before any handshake, and refused JA4
//!   fingerprints (`q...`) before the server answers their ClientHello;
//! * requests are judged by the address the handshake proved: a client that
//!   moves to another address is refused there and connects again;
//! * connections are capped globally and per client (IPv6 per /64);
//! * under load, new clients must prove their address first (a stateless
//!   Retry), so spoofed sources cannot use the server to amplify traffic;
//! * no 0-RTT (replayable requests), idle and header timeouts, stream and
//!   header-size limits as in `[edge]`.
//!
//! HTTP/3 itself (frames, QPACK, the request and control streams, the
//! RFC 9114 field rules) is `wafi_http::server::h3`.
//!
//! QUIC connections live in one process: on a reload the old process closes
//! its HTTP/3 connections and clients reconnect to the new one (TCP
//! connections, by contrast, drain without interruption).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use wafi_http::router::Router;
use wafi_http::server::h3;

use crate::App;
use crate::edge::ConnectionLimiter;
use crate::security::ja4::QuicJa4;

mod fingerprint;

/// The longest HTTP/3 requests may go on once draining starts.
const H3_DRAIN: Duration = Duration::from_secs(5);

/// Serve HTTP/3 on `socket` until `stop` turns true.
pub async fn serve(
    app: Arc<App>,
    router: Router,
    socket: std::net::UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let edge = app.config.edge.clone();
    // Refused requests counted by kind, as HTTP/1.1's and HTTP/2's are.
    let counters = crate::edge::EdgeCounters::new(&app.metrics, app.overload.clone());
    let refused: h3::RefusedFn = Arc::new(move |kind| counters.refused(kind));
    let mut crypto = (*tls).clone();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    crypto.max_early_data_size = 0;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto).context("TLS for QUIC")?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(edge.http2_max_concurrent_streams.into())
        // HTTP/3 needs three (control, QPACK encoder and decoder); a few
        // more so a second control or encoder stream, or a push stream, is
        // seen and refused (H3_STREAM_CREATION_ERROR) rather than blocked.
        .max_concurrent_uni_streams(8u32.into())
        // Explicitly bound QUIC flow-control windows (matching HTTP/2's 4 MiB
        // connection / 1 MiB stream caps) and disable unused QUIC datagrams so
        // concurrent peers cannot pin Quinn's large default receive buffers.
        .receive_window(quinn::VarInt::from_u32(4 * 1024 * 1024))
        .stream_receive_window(quinn::VarInt::from_u32(1024 * 1024))
        .send_window(4 * 1024 * 1024)
        .datagram_receive_buffer_size(None)
        .max_idle_timeout(Some(
            Duration::from_millis(edge.idle_timeout_ms).try_into()?,
        ));
    server.transport_config(Arc::new(transport));
    server.max_incoming(edge.max_connections);
    let server = Arc::new(server);
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some((*server).clone()),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let limiter = ConnectionLimiter::new(
        edge.max_connections,
        edge.max_connections_per_ip,
        crate::security::ipset::IpSet::parse(edge.trusted_proxies.iter().map(String::as_str))?,
        app.metrics.connections_rejected.clone(),
    );
    let banned = app
        .metrics
        .connections_closed
        .with_label_values(&["banned"]);
    let handshakes = crate::edge::Handshakes::new(&app.metrics, "http3");
    tracing::info!(listen = %endpoint.local_addr()?, "serving HTTP/3");
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    let stopped = crate::edge::until_set(stop);
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let remote = incoming.remote_address();
                let ip = remote.ip().to_canonical();
                let trusted = app.security.client_ip.is_trusted(ip);
                if !trusted && app.security.state.banned(ip).is_some() {
                    banned.inc();
                    incoming.refuse();
                    continue;
                }
                if app.overload.stop_accepting() {
                    app.overload.record(crate::overload::Done::RefusedConnection);
                    incoming.refuse();
                    continue;
                }
                // Under load, make new clients prove their address.
                if !incoming.remote_address_validated() && limiter.load() >= 0.5 {
                    let _ = incoming.retry();
                    continue;
                }
                let Some(guard) = limiter.try_acquire(crate::security::ipset::client_key(ip)) else {
                    incoming.refuse();
                    continue;
                };
                let (app, router, drain, limiter) = (app.clone(), router.clone(), drain_rx.clone(), limiter.clone());
                let (server, refused) = (server.clone(), refused.clone());
                let handshakes = handshakes.clone();
                connections.spawn(async move {
                    let _guard = guard;
                    if let Err(e) = connection(app, router, server, incoming, remote, drain, limiter, refused, handshakes).await {
                        tracing::debug!(%remote, error = %format!("{e:#}"), "HTTP/3 connection ended");
                    }
                });
            }
        }
    }
    // Ask clients to go away (GOAWAY): connections with no request in
    // flight close at once (within a second), handshakes end, requests get
    // 5 s at most (`[timeouts] shutdown_drain_ms` if shorter): the UDP
    // socket is shared with a successor, whose packets this process would
    // otherwise keep reading. Then the rest are closed.
    let _ = drain_tx.send(true);
    let drain = H3_DRAIN.min(app.config.timeouts.shutdown_drain());
    let _ = tokio::time::timeout(drain, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    endpoint.close(0u32.into(), b"server going away");
    connections.abort_all();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn connection(
    app: Arc<App>,
    router: Router,
    server: Arc<quinn::ServerConfig>,
    incoming: quinn::Incoming,
    remote: SocketAddr,
    drain: tokio::sync::watch::Receiver<bool>,
    limiter: Arc<ConnectionLimiter>,
    refused: h3::RefusedFn,
    handshakes: crate::edge::Handshakes,
) -> anyhow::Result<()> {
    let edge = &app.config.edge;
    let address = remote.ip().to_canonical();
    let hello = {
        let security = app.security.clone();
        fingerprint::Hello::new(move |ja4| security.refuse_ja4(ja4, address))
    };
    let handshake = tokio::time::timeout(
        Duration::from_millis(edge.tls_handshake_timeout_ms),
        incoming.accept_with(fingerprint::fingerprinting(&server, hello.clone()))?,
    );
    // A handshake unfinished when draining starts ends there.
    let outcome = tokio::select! {
        biased;
        outcome = handshake => outcome,
        () = crate::edge::until_set(drain.clone()) => return Ok(()),
    };
    match &outcome {
        // QUIC is TLS 1.3; quinn does not tell whether it resumed.
        Ok(Ok(_)) => handshakes.ok(Some(rustls::ProtocolVersion::TLSv1_3), None),
        Ok(Err(_)) => handshakes.failed(),
        Err(_) => handshakes.timed_out(),
    }
    let conn = outcome.context("QUIC handshake timed out")??;
    // Read for each request: when the listener is nearly full, idle reads
    // and idle connections get 5 s at most, as on TCP. The numbers are the
    // ones HTTP/1.1 and HTTP/2 use (crate::edge::edge_limits).
    let edge = edge.clone();
    let early_hints = app.config.sites.iter().any(|s| s.early_hints);
    let overload = app.overload.clone();
    let limits: h3::LimitsFn = Arc::new(move || {
        let mut limits = wafi_http::limits::Limits {
            early_hints,
            ..crate::edge::edge_limits(&edge, limiter.load() >= 0.8)
        };
        if let Some(short) = overload.short_timeout() {
            limits.header_read_timeout = limits.header_read_timeout.min(short);
            limits.idle_timeout = limits.idle_timeout.min(short);
        }
        limits
    });
    let overload = app.overload.clone();
    let path = conn.clone();
    let pressure: h3::PressureFn = Arc::new(move || {
        // Bans, budgets, rules and logs speak of the handshake's address.
        // From another one the connection takes no more requests (a new
        // port, as a NAT rebinding gives, is the same client).
        if path.remote_address().ip().to_canonical() != address {
            return h3::Pressure {
                close: true,
                refuse: true,
            };
        }
        let pressure = h3::Pressure {
            close: overload.close_connections(),
            refuse: overload.refuse_streams(),
        };
        if pressure.refuse {
            overload.record(crate::overload::Done::RefusedStream);
        } else if pressure.close {
            overload.record(crate::overload::Done::Closed);
        }
        pressure
    });
    let ja4 = QuicJa4(hello.ja4());
    let handler = move |mut req: wafi_http::router::Request| {
        req.extensions_mut()
            .insert(wafi_http::router::ConnectInfo(remote));
        req.extensions_mut().insert(ja4.clone());
        router.clone().oneshot(req)
    };
    h3::serve_connection_with(conn, limits, drain, handler, refused, pressure).await?;
    Ok(())
}
