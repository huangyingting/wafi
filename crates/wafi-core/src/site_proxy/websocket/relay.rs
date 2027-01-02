//! The relay of an upgraded connection's messages, both ways at once, the
//! client's judged before they reach the upstream.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http_types::{HeaderMap, HeaderValue, header};

use super::super::body_checks::{waf_busy, waf_offload};
use super::super::headers::HOP_BY_HOP;
use super::deflate::{Deflate, InflateError, decode_offload_cost, inflate_message};
use super::inspect::{MessageInspection, message_violation};
use crate::App;
use crate::scope::ScopeKey;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::waf::{Mode, RequestHead};

/// How the client side of a relay ended.
enum ClientSide {
    /// The client sent its close (forwarded to the upstream).
    Closed,
    /// The client's connection ended without a close.
    Gone,
    /// The client broke the protocol: it gets 1002 once what the upstream
    /// had in flight has been delivered.
    Protocol,
    /// A message was refused: upstream closed & audited; client close sent
    /// once `down` is dropped so a stalled client socket cannot deadlock.
    Refused {
        outcome: &'static str,
        code: u16,
        reason: &'static str,
    },
}

/// Relay WebSocket messages, inspecting what the client sends. Returns the
/// request log outcome.
///
/// The two directions run at once: messages from the upstream reach the
/// client while a client message is being judged or written to the
/// upstream. Written one after the other, a message larger than the socket
/// buffers, echoed by an upstream that writes while it reads, blocked both
/// sides (issue #129: 4 MiB and larger messages never came back).
pub(super) async fn relay_messages<C, U>(
    app: &App,
    ctx: &RequestContext,
    request: (&wafi_http_types::Uri, &HeaderMap, Option<&ScopeKey>),
    inspect: MessageInspection,
    deflate: Option<Deflate>,
    client: C,
    upstream: U,
) -> &'static str
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    use wafi_http::ws::{Error as WsError, Limits, Message, Role, WebSocket};

    // What the upstream still sends after the other side ended (its echo of
    // earlier messages, its close) is waited for this long.
    const GRACE: Duration = Duration::from_secs(5);

    let (uri, upgrade_headers, scope) = request;
    let limited = Limits {
        max_message: inspect.rules.max_message_bytes,
        max_frame: inspect.rules.max_message_bytes,
    };
    let mut client = WebSocket::new(client, Role::Server, limited);
    if deflate.is_some() {
        client = client.accept_compressed();
    }
    let (mut client_rx, client_tx) = client.split();
    let client_tx = tokio::sync::Mutex::new(client_tx);
    let (mut upstream_rx, mut upstream_tx) =
        WebSocket::new(upstream, Role::Client, Limits::default()).split();
    let mut inflater = deflate.map(|_| flate2::Decompress::new(false));
    let client_failed = AtomicBool::new(false);
    let stop_down = AtomicBool::new(false);
    let frame_in_progress = AtomicBool::new(false);

    // Messages are judged as JSON request bodies to the upgrade URL.
    let mut headers = HeaderMap::new();
    for (name, value) in upgrade_headers {
        let n = name.as_str();
        if !HOP_BY_HOP.contains(&n) && !n.starts_with("sec-websocket-") {
            headers.append(name.clone(), value.clone());
        }
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    let head = RequestHead {
        method: "POST",
        uri: &path_and_query,
        version: "HTTP/1.1",
        headers: &headers,
        authority: uri.authority().map(|a| a.as_str()),
        peer: SocketAddr::new(ctx.ip, 0),
        scope,
    };

    let (outcome, pending_close) = {
        // Upstream to client: everything the upstream sends, as it comes. Its
        // close is passed on, unless the client broke the protocol (that client
        // gets 1002 instead, below).
        let down = async {
            loop {
                if stop_down.load(Ordering::Acquire) {
                    return;
                }
                match upstream_rx.recv().await {
                    Some(Ok(Message::Close(frame))) => {
                        if !client_failed.load(Ordering::Acquire)
                            && !stop_down.load(Ordering::Acquire)
                        {
                            frame_in_progress.store(true, Ordering::Release);
                            let _ = client_tx.lock().await.send(Message::Close(frame)).await;
                            frame_in_progress.store(false, Ordering::Release);
                        }
                        return;
                    }
                    Some(Ok(message)) => {
                        if stop_down.load(Ordering::Acquire) {
                            return;
                        }
                        frame_in_progress.store(true, Ordering::Release);
                        let res = client_tx.lock().await.send(message).await;
                        frame_in_progress.store(false, Ordering::Release);
                        if res.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
            }
        };

        // Client to upstream: each message judged, then passed on.
        let up = async {
            // Refuse the connection: close upstream and record audit/strikes
            // immediately (never waiting on a client that may have stopped
            // reading), then deliver the client close frame once `down` drops.
            macro_rules! refuse {
                ($code:expr, $reason:expr, $audit:expr, $strike:expr, $outcome:expr) => {{
                    tracing::warn!(ip = %ctx.ip, site = ?ctx.site, reason = %$audit, code = $code, "WebSocket connection closed by policy");
                    stop_down.store(true, Ordering::Release);
                    let _ = timeout(GRACE, upstream_tx.close(None)).await;
                    audit_message(app, ctx, uri, upgrade_headers, $audit, $strike).await;
                    return ClientSide::Refused {
                        outcome: $outcome,
                        code: $code,
                        reason: $reason,
                    };
                }};
            }
            let per_minute = inspect.rules.max_messages_per_minute;
            let mut window = Instant::now();
            let mut count = 0u32;
            loop {
                let message = match client_rx.recv().await {
                    Some(Ok(message)) => message,
                    Some(Err(WsError::Capacity)) => refuse!(
                        1009,
                        "message too big",
                        "message exceeds max_message_bytes",
                        false,
                        "closed:message_too_big"
                    ),
                    Some(Err(WsError::Protocol(what))) => {
                        tracing::debug!(ip = %ctx.ip, site = ?ctx.site, what, "WebSocket client broke the protocol");
                        client_failed.store(true, Ordering::Release);
                        let _ = timeout(GRACE, upstream_tx.close(None)).await;
                        return ClientSide::Protocol;
                    }
                    _ => {
                        let _ = timeout(GRACE, upstream_tx.close(None)).await;
                        return ClientSide::Gone;
                    }
                };
                let (message, _inflated_permit) = match message {
                    Message::Close(frame) => {
                        let _ = timeout(GRACE, upstream_tx.close(frame)).await;
                        return ClientSide::Closed;
                    }
                    Message::Compressed { text, data } => {
                        let Some(z) = inflater.take() else {
                            unreachable!("compressed messages are accepted only with an inflater")
                        };
                        let ratio = app.config.edge.max_decompression_ratio;
                        let limit = crate::coding::ratio_limit(
                            data.len(),
                            inspect.rules.max_message_bytes,
                            ratio,
                        );
                        let reset = deflate.is_some_and(|d| d.client_no_context_takeover);
                        let cost = decode_offload_cost(
                            data.len(),
                            inspect.rules.max_message_bytes,
                            ratio,
                            1,
                        );
                        let below = usize::from(app.config.edge.waf_offload_bytes > 0);
                        let budget = app.body_budget.clone();
                        let decode = crate::compute::Offload::new(
                            &app.compute.decode,
                            below,
                            app.compute.client_key(ctx.ip),
                        );
                        let ran = decode
                            .run(cost, move || {
                                let mut z = z;
                                let out = inflate_message(&mut z, &data, limit, Some(&budget));
                                if reset {
                                    z.reset(false);
                                }
                                (z, out)
                            })
                            .await;
                        let Ok((z, inflated)) = ran else {
                            // The inflater went with the refused job: the
                            // connection cannot go on in either mode.
                            refuse!(
                                1013,
                                "try again later",
                                "WAF threads busy",
                                false,
                                "closed:waf_busy"
                            )
                        };
                        inflater = Some(z);
                        match inflated {
                            Err(InflateError::TooLarge) => refuse!(
                                1009,
                                "message too big",
                                "compressed message exceeds max_message_bytes or the decompression ratio",
                                false,
                                "closed:message_too_big"
                            ),
                            Err(InflateError::Corrupt) => refuse!(
                                1007,
                                "invalid compressed data",
                                "compressed message is not valid DEFLATE",
                                false,
                                "closed:protocol_error"
                            ),
                            Err(InflateError::BudgetExceeded) => refuse!(
                                1013,
                                "try again later",
                                "gateway memory budget exceeded",
                                false,
                                "closed:memory_budget"
                            ),
                            Ok((bytes, permit)) if text => match String::from_utf8(bytes) {
                                Ok(text) => (Message::Text(text), permit),
                                Err(_) => refuse!(
                                    1007,
                                    "invalid UTF-8",
                                    "compressed text message is not UTF-8",
                                    false,
                                    "closed:protocol_error"
                                ),
                            },
                            Ok((bytes, permit)) => (Message::Binary(Bytes::from(bytes)), permit),
                        }
                    }
                    other => (other, None),
                };
                if per_minute > 0 && matches!(message, Message::Text(_) | Message::Binary(_)) {
                    if window.elapsed() >= Duration::from_secs(60) {
                        window = Instant::now();
                        count = 0;
                    }
                    count += 1;
                    if count > per_minute {
                        refuse!(
                            1008,
                            "too many messages",
                            "message rate exceeded",
                            false,
                            "closed:message_rate"
                        );
                    }
                }
                let judged =
                    message_violation(&inspect, &head, &message, &waf_offload(app, ctx.ip)).await;
                let Ok(violation) = judged else {
                    // The WAF's threads were busy: block mode refuses the
                    // message (try again later), detect mode lets it pass.
                    if waf_busy(app, inspect.mode).is_some() {
                        refuse!(
                            1013,
                            "try again later",
                            "WAF threads busy",
                            false,
                            "closed:waf_busy"
                        );
                    }
                    if upstream_tx.send(message).await.is_err() {
                        return ClientSide::Gone;
                    }
                    continue;
                };
                if let Some((code, reason, verdict)) = violation {
                    // A verdict of capabilities in `detect` only is
                    // recorded, never refused.
                    let mode = match &verdict {
                        Some(v) if v.detect_only => inspect.mode.min(Mode::Detect),
                        _ => inspect.mode,
                    };
                    let blocking = verdict.is_none() || mode == Mode::Block;
                    if let Some(verdict) = &verdict {
                        app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
                        for rule in &verdict.rules {
                            app.metrics
                                .waf_rules
                                .with_label_values(&[rule.as_str()])
                                .inc();
                        }
                    }
                    if blocking {
                        refuse!(
                            code,
                            "policy violation",
                            &reason,
                            verdict.is_some(),
                            "closed:policy_violation"
                        );
                    }
                    tracing::warn!(ip = %ctx.ip, site = ?ctx.site, %reason, "WebSocket message would be refused (detect mode)");
                    audit_message(app, ctx, uri, upgrade_headers, &reason, false).await;
                }
                if upstream_tx.send(message).await.is_err() {
                    return ClientSide::Gone;
                }
            }
        };

        tokio::pin!(up, down);
        tokio::select! {
            ended = &mut up => match ended {
                ClientSide::Refused { outcome, code, reason } => {
                    // If `down` was mid-write to a healthy client, wait briefly
                    // for that frame to finish so the close frame is valid; if
                    // the client stopped reading, exit without deadlocking.
                    let clean = !frame_in_progress.load(Ordering::Acquire)
                        || timeout(Duration::from_millis(200), &mut down).await.is_ok();
                    (outcome, clean.then_some((code, reason)))
                }
                ClientSide::Protocol => {
                    // What the upstream had in flight (its echo of earlier
                    // messages) reaches the client first, then 1002.
                    let drained = timeout(GRACE, &mut down).await.is_ok();
                    let clean = drained || !frame_in_progress.load(Ordering::Acquire);
                    ("closed:protocol_error", clean.then_some((1002, "protocol error")))
                }
                ClientSide::Closed | ClientSide::Gone => {
                    // The upstream answers the close (and finishes what it was
                    // sending) before the client is let go.
                    let _ = timeout(GRACE, &mut down).await;
                    ("completed", None)
                }
            },
            () = &mut down => {
                // The upstream closed (its close passed on): the client's answer
                // is forwarded before both are let go.
                match timeout(GRACE, &mut up).await {
                    Ok(ClientSide::Refused { outcome, code, reason }) => {
                        (outcome, Some((code, reason)))
                    }
                    Ok(ClientSide::Protocol) => ("closed:protocol_error", Some((1002, "protocol error"))),
                    _ => ("completed", None),
                }
            }
        }
    };
    // `up` and `down` have been dropped (releasing any mutex lock held by a
    // cancelled `down`), so acquiring `client_tx` here can never deadlock.
    if let Some((code, reason)) = pending_close {
        let mut client_tx = client_tx.into_inner();
        let _ = timeout(
            GRACE,
            client_tx.close(Some((code, reason.chars().take(100).collect()))),
        )
        .await;
    }
    outcome
}

async fn audit_message(
    app: &App,
    ctx: &RequestContext,
    uri: &wafi_http_types::Uri,
    headers: &HeaderMap,
    reason: &str,
    strike: bool,
) {
    let event = SecurityEvent::new(ctx, "GET", uri, headers, "block", "websocket", 0);
    app.security
        .refused(event.detail(reason), ctx.ip, strike)
        .await;
}
