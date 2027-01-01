//! The plain-HTTP listener: redirects to HTTPS and answers HTTP-01.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use super::ConnectionLimiter;
use super::limits::{DRAIN_GRACE, drain_grace, h1_server_config, proxied_client};
use crate::App;
use crate::config::Edge;

/// Plain-HTTP listener that redirects every request to HTTPS, and answers
/// HTTP-01 challenges.
pub async fn serve_redirect(
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    serve_redirect_inner(listener, https_port, acme, None, stop).await
}

/// Plain-HTTP redirect listener enforcing the gateway's [`Edge`] connection
/// limits, IP ban list, and idle/header timeouts.
pub async fn serve_redirect_with_app(
    app: Arc<App>,
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    serve_redirect_inner(listener, https_port, acme, Some(app), stop).await
}

async fn serve_redirect_inner(
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    app: Option<Arc<App>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    use bytes::Bytes;
    use wafi_http_types::body::util::Full;
    use wafi_http_types::{Response, StatusCode, header};

    let listener = tokio::net::TcpListener::from_std(listener)?;
    tracing::info!(listen = %listener.local_addr()?, "redirecting HTTP to HTTPS");
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    let mut proxy_protocol = None;
    let (cfg, limiter) = match &app {
        Some(app) => {
            let edge = &app.config.edge;
            let mut trusted = crate::security::ipset::IpSet::parse(
                edge.trusted_proxies.iter().map(String::as_str),
            )?;
            if edge.accept_proxy_protocol {
                proxy_protocol = Some(std::mem::take(&mut trusted));
            }
            let limiter = ConnectionLimiter::new(
                edge.max_connections,
                edge.max_connections_per_ip,
                trusted,
                app.metrics.connections_rejected.clone(),
            );
            let mut cfg = h1_server_config(edge, drain_grace(&app.config.timeouts));
            // Redirect listener uses NoopHooks without Connections::sweep, so
            // it must enforce an explicit per-connection idle timeout.
            cfg.idle_timeout = Some(Duration::from_millis(edge.idle_timeout_ms.max(1000)));
            (cfg, limiter)
        }
        None => {
            let edge = Edge::default();
            let rejected = wafi_common::metrics::IntCounter::new(
                "wafi_redirect_connections_rejected_total",
                "Rejected plain-HTTP redirect connections",
            )?;
            let limiter = ConnectionLimiter::new(
                edge.max_connections,
                edge.max_connections_per_ip,
                crate::security::ipset::IpSet::default(),
                rejected,
            );
            let mut cfg = h1_server_config(&edge, DRAIN_GRACE);
            cfg.idle_timeout = Some(Duration::from_millis(edge.idle_timeout_ms.max(1000)));
            (cfg, limiter)
        }
    };
    let send_timeout = app.as_ref().map_or_else(
        || edge_send_timeout(&Edge::default()),
        |app| edge_send_timeout(&app.config.edge),
    );
    tokio::pin!(stop);

    loop {
        tokio::select! {
            _ = &mut stop => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((tcp, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if let Some(trusted) = &proxy_protocol
                    && !trusted.contains(peer.ip().to_canonical())
                {
                    continue;
                }
                let fd_permit = if let Some(app) = &app {
                    match app.fd_budget.try_acquire(1) {
                        Some(p) => Some(p),
                        None => {
                            app.metrics
                                .fd_rejected
                                .with_label_values(&["http_redirect"])
                                .inc();
                            drop(tcp);
                            continue;
                        }
                    }
                } else {
                    None
                };
                crate::upstream_pool::configure_tcp_socket(
                    &tcp,
                    crate::upstream_pool::PoolPolicy::default(),
                );
                let acme = acme.clone();
                let drain = drain_rx.clone();
                let (app, limiter) = (app.clone(), limiter.clone());
                let proxied = proxy_protocol.is_some();
                conns.spawn(async move {
                    let _fd_permit = fd_permit;
                    let mut tcp = tcp;
                    let mut peer = peer;
                    if proxied {
                        let deadline = tokio::time::Instant::now() + cfg.header_read_timeout;
                        let Ok(client) = proxied_client(&mut tcp, peer, deadline).await else {
                            return;
                        };
                        peer = client;
                    }
                    let ip = peer.ip().to_canonical();
                    if let Some(app) = &app
                        && !app.security.client_ip.is_trusted(ip)
                        && app.security.state.banned(ip).is_some()
                    {
                        app.metrics
                            .connections_closed
                            .with_label_values(&["banned"])
                            .inc();
                        return;
                    }
                    let Some(_permit) = limiter.try_acquire(ip) else {
                        return;
                    };
                    // No sweep here: a client that takes nothing is cut off.
                    let tcp = wafi_http::server::stall::WriteStall::new(tcp, send_timeout);
                    let _ = wafi_http::server::h1::serve(
                        tcp,
                        wafi_http::buf::ConnBuf::new(),
                        cfg,
                        drain,
                        wafi_http::server::h1::NoopHooks,
                        move |req| {
                            let acme = acme.clone();
                            async move {
                                if let (Some(acme), Some(token)) =
                                    (&acme, crate::acme::http01_token(req.uri().path()))
                                    && let Some(answer) = acme.http01(token)
                                {
                                    return Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/plain")
                                        .body(Full::new(Bytes::from(answer)))
                                        .unwrap();
                                }
                                let host = req
                                    .headers()
                                    .get(header::HOST)
                                    .and_then(|h| h.to_str().ok())
                                    .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name).to_string());
                                let Some(host) = host.filter(|h| {
                                    !h.is_empty()
                                        && h.chars()
                                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                                }) else {
                                    return Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .header(header::CONNECTION, "close")
                                        .body(Full::new(Bytes::from_static(b"missing or invalid Host")))
                                        .unwrap();
                                };
                                let port = if https_port == 443 {
                                    String::new()
                                } else {
                                    format!(":{https_port}")
                                };
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map(|p| p.as_str())
                                    .filter(|p| {
                                        p.starts_with('/')
                                            && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
                                    })
                                    .unwrap_or("/");
                                Response::builder()
                                    .status(StatusCode::PERMANENT_REDIRECT)
                                    .header(header::LOCATION, format!("https://{host}{port}{path}"))
                                    .header(header::CONNECTION, "close")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            }
                        },
                    )
                    .await;
                });
            }
        }
    }
    drop(listener);
    let _ = drain_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

fn edge_send_timeout(edge: &Edge) -> Duration {
    Duration::from_millis(edge.send_timeout_ms.max(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn redirect_listener_closes_connection_after_308() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = serve_redirect(std_listener, 443, None, async move {
                let _ = stop_rx.await;
            })
            .await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /hello?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .expect("redirect listener must close the connection cleanly")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 308"), "got: {text}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "redirect response must include Connection: close: {text}"
        );
        assert!(
            text.contains("location: https://example.com/hello?x=1")
                || text.contains("Location: https://example.com/hello?x=1"),
            "missing HTTPS redirect Location: {text}"
        );

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }
}
