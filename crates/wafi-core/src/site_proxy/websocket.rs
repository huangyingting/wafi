//! WebSocket proxying: the upgrade handshake, then the relay of the two
//! sockets, its messages inspected where the site asks for it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::{HeaderMap, HeaderValue, StatusCode, header};

use super::body_checks::{waf_busy, waf_offload};
use super::claim::{Claim, Unclaimed, claim};
use super::headers::{
    HOP_BY_HOP, add_credentials, extract_websocket_key, forwarded_prefix, has_connection_upgrade,
    is_strict_websocket_upgrade, origin_form, prepare, sign_origin, strip_hop_by_hop,
    upstream_headers,
};
use super::response::{
    LeakCheck, api_wants_response_inspection, check_response_leaks, inspect_api_response,
    inspect_response,
};
use super::{Logged, WafWireHeaders, shed_503, status};
use crate::App;
use crate::scope::ScopeKey;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::{ProxyRoute, Site};
use crate::waf::{Mode, RequestHead};

/// WebSocket: forward the upgrade handshake, then splice the two sockets.
#[allow(clippy::too_many_arguments)]
pub(super) async fn websocket(
    app: Arc<App>,
    site: Arc<Site>,
    route: &ProxyRoute,
    ctx: &mut RequestContext,
    peer: SocketAddr,
    inspect: Option<MessageInspection>,
    site_inspection: Option<Arc<crate::security::policy::SitePolicy>>,
    waf: Option<Arc<crate::waf::Waf>>,
    mode: Mode,
    host: String,
    mut req: Request,
    mut log: Logged,
) -> Response {
    let ip = ctx.ip;
    let route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:bulkhead");
                return shed_503(bh.retry_after_secs(), "upstream concurrency limit reached");
            }
        },
        None => None,
    };
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let upstreams = route.upstreams.load();
    let Claim {
        upstream,
        permit: upstream_permit,
        generation: observed_gen,
        half_open: _half_open,
    } = match claim(route, &upstreams, &pick).await {
        Ok(claim) => claim,
        Err(Unclaimed::NoUpstream) => {
            log.finish(&app, &site, 502, None, "upstream_error");
            return status(StatusCode::BAD_GATEWAY, "no upstream");
        }
        Err(Unclaimed::HalfOpen(upstream)) => {
            log.finish(&app, &site, 503, Some(&upstream.base), "rejected:half_open");
            return shed_503(1, "upstream circuit recovering");
        }
        Err(Unclaimed::Saturated {
            upstream,
            retry_after_secs,
        }) => {
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "upstream"])
                .inc();
            let base = Some(upstream.base.as_str());
            log.finish(&app, &site, 503, base, "rejected:upstream_bulkhead");
            return shed_503(retry_after_secs, "upstream concurrency limit reached");
        }
    };
    let in_flight = crate::balance::InFlight::new(upstream);
    let Some(origin) = upstream.origin.as_ref() else {
        log.finish(
            &app,
            &site,
            502,
            Some(&upstream.base),
            "websocket_unsupported_upstream",
        );
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    let tls = route.tls.as_ref().map(|t| t.current());
    let connector = match &tls {
        Some(tls) => &tls.upstream,
        None => &app.upstream,
    };
    let Some(client_upgrade) = req
        .extensions_mut()
        .remove::<wafi_http::server::h1::OnUpgrade>()
    else {
        log.finish(
            &app,
            &site,
            426,
            Some(&upstream.base),
            "websocket_upgrade_unavailable",
        );
        return status(
            StatusCode::UPGRADE_REQUIRED,
            "upgrade not supported on this transport",
        );
    };
    let Some(ws_key) = extract_websocket_key(req.headers()).map(str::to_owned) else {
        log.finish(
            &app,
            &site,
            400,
            Some(&upstream.base),
            "invalid_websocket_key",
        );
        return status(StatusCode::BAD_REQUEST, "invalid WebSocket upgrade key");
    };
    let expected_accept =
        wafi_http::ws::accept_key(ws_key.as_bytes(), wafi_modsec::transformations::sha1);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let Some(uri) = origin_form(origin, &target, req.uri()) else {
        log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    // Strip all client hop-by-hop and Connection-nominated headers, then emit
    // normalized WebSocket upgrade headers so neither multi-protocol upgrades
    // nor Connection-header smuggling can reach the upstream.
    let mut headers = upstream_headers(&app, req.headers(), ip, &host, false);
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    let api_matched = req.extensions().get::<crate::api::ApiOperation>().cloned();
    let inspect_responses = waf.is_some()
        && mode != Mode::Off
        && site_inspection
            .as_ref()
            .is_some_and(|i| i.inspect_responses);
    let api = site_inspection.as_ref().and_then(|i| i.api.clone());
    let api_inspect_responses = api_wants_response_inspection(api.as_deref(), api_matched.as_ref());
    let leaks = site_inspection
        .as_ref()
        .map_or(Mode::Off, |i| i.response_leaks);
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(&app, &site, route, ctx, &host, &parts, &mut headers);
    if inspect_responses || api_inspect_responses || leaks.is_on() {
        // Enforce after request header rules so a non-101 rejection response is
        // uncompressed for response inspection.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    if inspect.is_some() {
        // Enforce after request header rules so permessage-deflate cannot be
        // re-enabled when WebSocket message inspection is active.
        headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(&app, &site, route, ("GET", &url), &mut headers).await {
        log.finish(
            &app,
            &site,
            503,
            Some(&upstream.base),
            "upstream_auth_unavailable",
        );
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream credentials unavailable",
        );
    }
    let target_str = uri.path_and_query().map_or("/", |p| p.as_str());
    sign_origin(&site, &mut headers, "GET", target_str);

    let upgrade_result = match timeout(
        route.first_byte.unwrap_or(app.config.timeouts.first_byte()),
        crate::upstream_pool::upgrade(connector, origin, target_str, &headers),
    )
    .await
    {
        Ok(Ok(res)) => {
            upstream.record_success(observed_gen, None, app.config.circuit.slow_start_ms);
            res
        }
        Ok(Err(e)) => {
            if e.is_connect() {
                upstream.record_failure(&app.config.circuit, &route.upstreams.load(), false);
            }
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
        Err(_) => {
            upstream.record_failure(&app.config.circuit, &route.upstreams.load(), false);
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
    };
    let (upstream_headers, mut upstream_io) = match upgrade_result {
        crate::upstream_pool::UpgradeOutcome::Upgraded { headers, stream } => (headers, stream),
        crate::upstream_pool::UpgradeOutcome::Rejected(rejected) => {
            // The upstream refused the upgrade; relay its answer through the
            // same hop-by-hop stripping, API response inspection (#82/#149/#169),
            // bounded WAF response inspection, and streaming body path as
            // regular HTTP proxying (never unbounded `.collect().await`).
            let code = rejected.status();
            let (rejected_parts, rejected_body) = rejected.into_parts();
            let mut resp_headers = rejected_parts.headers;
            strip_hop_by_hop(&mut resp_headers);
            let principal_id = req
                .extensions()
                .get::<crate::ext::Principal>()
                .map(|p| p.id.as_str());
            let norm_path = crate::security::policy::normalize_path(req.uri().path());
            let (kept_log, inspected_api_body, resp_headers) = match Box::pin(inspect_api_response(
                &app,
                &site,
                api.as_ref(),
                &upstream.base,
                ctx,
                log,
                req.method().as_str(),
                req.uri(),
                &norm_path,
                req.headers(),
                principal_id,
                api_matched.as_ref(),
                code,
                resp_headers,
                rejected_body,
            ))
            .await
            {
                Ok(ok) => ok,
                Err(refused) => return refused,
            };
            log = kept_log;
            let stream_body = inspected_api_body.into_axum_body();
            let out_body = match (&waf, &site_inspection) {
                (Some(waf), Some(insp))
                    if inspect_responses && insp.inspects_headers(&resp_headers) =>
                {
                    let waf_req_headers = req
                        .extensions()
                        .get::<WafWireHeaders>()
                        .map(|h| &h.0)
                        .unwrap_or_else(|| req.headers());
                    let head = RequestHead {
                        method: req.method().as_str(),
                        uri: &path_and_query,
                        version: crate::edge_guard::http_version(req.version()),
                        headers: waf_req_headers,
                        authority: req.uri().authority().map(|a| a.as_str()),
                        peer: SocketAddr::new(ip, peer.port()),
                        scope: req.extensions().get::<ScopeKey>(),
                    };
                    let empty_body = Bytes::new();
                    match Box::pin(inspect_response(
                        &app,
                        waf,
                        mode,
                        (
                            ctx,
                            &head,
                            &empty_body,
                            req.uri(),
                            req.extensions().get::<crate::waf::PendingHead>(),
                        ),
                        code.as_u16(),
                        &resp_headers,
                        stream_body,
                        insp.response_limit_bytes,
                    ))
                    .await
                    {
                        Ok(body) => body,
                        Err(denial) => {
                            log.finish(
                                &app,
                                &site,
                                denial.status,
                                Some(&upstream.base),
                                "rejected:waf_response",
                            );
                            return crate::refusal::mark(status(
                                StatusCode::from_u16(denial.status)
                                    .unwrap_or(StatusCode::FORBIDDEN),
                                "response blocked by security policy",
                            ));
                        }
                    }
                }
                _ => stream_body,
            };
            let out_body = if leaks.is_on() {
                crate::edge_guard::ensure_request_id(ctx);
                let check = LeakCheck {
                    app: app.clone(),
                    ctx: ctx.clone(),
                    method: req.method().clone(),
                    uri: req.uri().clone(),
                    headers: req
                        .extensions()
                        .get::<WafWireHeaders>()
                        .map_or_else(|| req.headers(), |h| &h.0)
                        .clone(),
                    block: leaks.blocks(),
                    window: site_inspection
                        .as_ref()
                        .map_or(0, |i| i.response_leak_bytes),
                };
                match Box::pin(check_response_leaks(
                    check,
                    code.as_u16(),
                    &resp_headers,
                    out_body,
                ))
                .await
                {
                    Ok(body) => body,
                    Err(denial) => {
                        log.finish(
                            &app,
                            &site,
                            denial.status,
                            Some(&upstream.base),
                            "rejected:response_leak",
                        );
                        return crate::refusal::mark(status(
                            StatusCode::from_u16(denial.status).unwrap_or(StatusCode::FORBIDDEN),
                            "response blocked by security policy",
                        ));
                    }
                }
            } else {
                out_body
            };
            log.finish(
                &app,
                &site,
                code.as_u16(),
                Some(&upstream.base),
                "completed",
            );
            // A refusal streams from the upstream: it keeps its place until
            // it has been sent.
            let out_body = Body::new(super::Held {
                inner: out_body,
                _held: (in_flight, route_permit, upstream_permit),
            });
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = resp_headers;
            return out;
        }
    };
    let mut valid_accept = false;
    {
        let mut iter = upstream_headers
            .get_all(header::SEC_WEBSOCKET_ACCEPT)
            .iter();
        if let Some(first) = iter.next()
            && iter.next().is_none()
            && first.as_bytes() == expected_accept.as_bytes()
        {
            valid_accept = true;
        }
    }
    if !has_connection_upgrade(&upstream_headers)
        || !is_strict_websocket_upgrade(&upstream_headers)
        || !valid_accept
        || upstream_headers.contains_key(header::CONTENT_LENGTH)
        || upstream_headers.contains_key(header::TRANSFER_ENCODING)
    {
        drop(upstream_io);
        log.finish(
            &app,
            &site,
            502,
            Some(&upstream.base),
            "invalid_upgrade_response",
        );
        return status(
            StatusCode::BAD_GATEWAY,
            "upstream returned invalid WebSocket upgrade response",
        );
    }
    let mut resp_headers = upstream_headers;
    strip_hop_by_hop(&mut resp_headers);
    resp_headers.remove(header::CONTENT_LENGTH);
    resp_headers.remove(header::TRANSFER_ENCODING);
    // With message inspection the upstream was asked for no extension (so
    // its messages arrive uncompressed); towards the client the gateway
    // answers permessage-deflate itself when the site allows it, inflating
    // what the client compresses so it can be inspected.
    let deflate = inspect
        .as_ref()
        .filter(|i| i.rules.compression)
        .and_then(|_| negotiate_deflate(req.headers()));
    if inspect.is_some() {
        resp_headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
        if let Some((value, _)) = &deflate {
            resp_headers.insert(header::SEC_WEBSOCKET_EXTENSIONS, value.clone());
        }
    }
    let deflate = deflate.map(|(_, agreed)| agreed);
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    resp_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(accept_val) = HeaderValue::from_str(&expected_accept) {
        resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept_val);
    }
    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = resp_headers;
    let base = upstream.base.clone();
    let ctx = ctx.clone();
    let (uri, headers, scope) = (
        req.uri().clone(),
        crate::waf::wire_headers(req.headers(), req.extensions()).clone(),
        req.extensions().get::<ScopeKey>().cloned(),
    );
    tokio::spawn(async move {
        let _held = (in_flight, route_permit, upstream_permit);
        match client_upgrade.upgraded().await {
            Ok(mut client) => {
                let outcome = match inspect {
                    Some(inspect) => {
                        relay_messages(
                            &app,
                            &ctx,
                            (&uri, &headers, scope.as_ref()),
                            inspect,
                            deflate,
                            client,
                            upstream_io,
                        )
                        .await
                    }
                    None => {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_io).await;
                        "completed"
                    }
                };
                log.finish(&app, &site, 101, Some(&base), outcome);
            }
            Err(e) => {
                tracing::warn!(error = %e, "WebSocket upgrade failed");
                log.finish(&app, &site, 502, Some(&base), "upgrade_failed");
            }
        }
    });
    out
}

/// How a site's WebSocket messages are checked.
pub(super) struct MessageInspection {
    pub(super) rules: crate::security::policy::WebSocketInspection,
    /// The WAF, when messages are to be run through it.
    pub(super) waf: Option<Arc<crate::waf::Waf>>,
    pub(super) mode: Mode,
}

/// A client message the site's rules refuse: close code and reason, and the
/// WAF's verdict when the WAF refused it. A message of
/// `edge.waf_offload_bytes` or more is judged on the compute pool
/// ([`crate::compute`]), as request bodies are: inline, a long message (its
/// JSON parse and the CRS rules) held up every connection of the core.
/// `Err(Busy)`: the threads' queue was full and the message was not judged.
///
/// The opcode is the client's claim: a binary message that is valid UTF-8 is
/// judged as text, and with `binary = "waf"` any other is too, each invalid
/// sequence read as U+FFFD (every ASCII byte stays as the upstream may read
/// it). With `binary = "limits"` those others are not judged, and in the
/// ones judged each control character (NUL among them) is read as a space:
/// binary protocols carry them as data, and the CRS would refuse them as
/// invalid characters (920270) rather than as attack text, which stays in
/// place.
async fn message_violation(
    inspect: &MessageInspection,
    head: &RequestHead<'_>,
    message: &wafi_http::ws::Message,
    offload: &crate::compute::Offload,
) -> Result<Option<(u16, String, Option<crate::waf::Verdict>)>, crate::compute::Busy> {
    use crate::security::policy::BinaryMessages;
    use std::borrow::Cow;
    use wafi_http::ws::Message;
    if matches!(message, Message::Binary(_)) && !inspect.rules.allow_binary {
        return Ok(Some((
            1003,
            "binary messages are not accepted".into(),
            None,
        )));
    }
    let Some(waf) = inspect.waf.as_ref() else {
        return Ok(None);
    };
    let text = match message {
        Message::Text(text) => Cow::Borrowed(text.as_str()),
        Message::Binary(data) => match std::str::from_utf8(data) {
            Ok(text) if inspect.rules.binary == BinaryMessages::Limits => controls_as_spaces(text),
            Ok(text) => Cow::Borrowed(text),
            Err(_) if inspect.rules.binary == BinaryMessages::Limits => return Ok(None),
            Err(_) => String::from_utf8_lossy(data),
        },
        _ => return Ok(None),
    };
    let verdict = if offload.runs_inline(text.len()) {
        message_verdict(waf, head, &text)
    } else {
        let (waf, head, text) = (
            Arc::clone(waf),
            crate::waf::OwnedHead::of(head),
            text.into_owned(),
        );
        offload
            .run(text.len(), move || {
                message_verdict(&waf, &head.head(), &text)
            })
            .await?
    };
    Ok(verdict.map(|verdict| {
        // (No attack rule: an engine refusal, e.g. a body limit.)
        let reason = if verdict.rules.is_empty() {
            format!("WAF refusal (status {})", verdict.status)
        } else {
            format!("WAF rules {}", verdict.rules.join(","))
        };
        (1008, reason, Some(verdict))
    }))
}

/// `text` with each control character but tab, line feed and carriage
/// return (U+0000 to U+001F, U+007F) as a space; borrowed when it has none.
fn controls_as_spaces(text: &str) -> std::borrow::Cow<'_, str> {
    let control = |b: u8| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f;
    if !text.bytes().any(control) {
        return std::borrow::Cow::Borrowed(text);
    }
    // ASCII for ASCII: the text stays UTF-8.
    let spaced: String = text
        .chars()
        .map(|c| {
            if c.is_ascii() && control(c as u8) {
                ' '
            } else {
                c
            }
        })
        .collect();
    std::borrow::Cow::Owned(spaced)
}

/// The WAF's verdict on a text message, judged as a JSON request body to the
/// upgrade URL: a JSON object or array as it is, other text as one JSON
/// string.
fn message_verdict(
    waf: &crate::waf::Waf,
    head: &RequestHead<'_>,
    text: &str,
) -> Option<crate::waf::Verdict> {
    let body = match wafi_common::json::from_str::<wafi_common::json::Value>(text) {
        Ok(wafi_common::json::Value::Object(_) | wafi_common::json::Value::Array(_)) => {
            text.to_string()
        }
        _ => wafi_common::json!({ "message": text }).to_string(),
    };
    let mut headers = head.headers.clone();
    headers.insert(header::CONTENT_LENGTH, body.len().into());
    let head = RequestHead {
        headers: &headers,
        ..*head
    };
    waf.check_body(&head, body.as_bytes())
}

/// permessage-deflate (RFC 7692) as agreed with a client on an inspected
/// connection: the client may compress its messages; the gateway never
/// compresses (RSV1 is never set on what it sends, which the extension
/// allows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Deflate {
    /// The client starts each message with an empty window: the inflater is
    /// reset after every message.
    client_no_context_takeover: bool,
}

/// The `Sec-WebSocket-Extensions` answer for the first acceptable
/// permessage-deflate offer of a client, and what it agrees to. An offer
/// with an unknown, repeated or malformed parameter is passed over, as
/// RFC 7692 section 5 asks; the server's own parameters are echoed (the
/// gateway does not compress, so any window and no context takeover suit
/// it), the client's window is left to the client (inflating with the
/// largest window reads any smaller one).
fn negotiate_deflate(headers: &HeaderMap) -> Option<(HeaderValue, Deflate)> {
    use std::fmt::Write as _;
    let window = |v: Option<&str>| {
        v.map(|v| v.trim_matches('"'))
            .filter(|v| !v.is_empty() && v.len() <= 2 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|bits| (8..=15).contains(bits))
    };
    for value in headers.get_all(header::SEC_WEBSOCKET_EXTENSIONS) {
        let Ok(text) = value.to_str() else { continue };
        'offer: for offer in text.split(',') {
            let mut parts = offer.split(';').map(str::trim);
            if !parts
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("permessage-deflate"))
            {
                continue;
            }
            let mut seen = [false; 4];
            let (mut server_nct, mut client_nct, mut server_bits) = (false, false, None);
            for part in parts {
                let (key, value) = match part.split_once('=') {
                    Some((k, v)) => (k.trim(), Some(v.trim())),
                    None => (part, None),
                };
                let slot = match key.to_ascii_lowercase().as_str() {
                    "server_no_context_takeover" if value.is_none() => {
                        server_nct = true;
                        0
                    }
                    "client_no_context_takeover" if value.is_none() => {
                        client_nct = true;
                        1
                    }
                    "server_max_window_bits" => {
                        let Some(bits) = window(value) else {
                            continue 'offer;
                        };
                        server_bits = Some(bits);
                        2
                    }
                    "client_max_window_bits" => {
                        if value.is_some() && window(value).is_none() {
                            continue 'offer;
                        }
                        3
                    }
                    _ => continue 'offer,
                };
                if std::mem::replace(&mut seen[slot], true) {
                    continue 'offer;
                }
            }
            let mut answer = String::from("permessage-deflate");
            if server_nct {
                answer.push_str("; server_no_context_takeover");
            }
            if let Some(bits) = server_bits {
                let _ = write!(answer, "; server_max_window_bits={bits}");
            }
            if client_nct {
                answer.push_str("; client_no_context_takeover");
            }
            let value = HeaderValue::from_str(&answer).ok()?;
            return Some((
                value,
                Deflate {
                    client_no_context_takeover: client_nct,
                },
            ));
        }
    }
    None
}

/// Estimate compute-pool fairness cost for a decompression job.
///
/// A small decompression bomb (for example, 100 bytes expanding to 1 MiB
/// across stacked codings) burns CPU proportional to its decoded bound,
/// not its compressed wire length.
pub(super) fn decode_offload_cost(
    sent: usize,
    limit: usize,
    max_ratio: usize,
    layers: usize,
) -> usize {
    let bound = crate::coding::ratio_limit(sent, limit, max_ratio).max(1);
    let floor = (64 * 1024).min(bound);
    let est = if max_ratio == 0 {
        bound
    } else {
        sent.saturating_mul(max_ratio).clamp(floor, bound)
    };
    est.saturating_mul(layers.clamp(1, crate::coding::MAX_LAYERS))
}

/// Why a compressed message could not be inflated.
#[derive(Debug, PartialEq, Eq)]
enum InflateError {
    /// Over the message limit or the decompression ratio once inflated.
    TooLarge,
    /// Not a valid DEFLATE stream.
    Corrupt,
    /// Global gateway body memory budget was exhausted mid-decompression.
    BudgetExceeded,
}

/// Inflate one permessage-deflate message (its payload plus the tail
/// `00 00 FF FF` the sender removed, RFC 7692 section 7.2.2) with the
/// connection's inflater, to at most `limit` bytes and charged against
/// `budget` (when supplied). Uses a fixed stack scratch buffer so `Vec`
/// spare capacity never lets a bomb expand past `limit` or `budget`.
fn inflate_message(
    z: &mut flate2::Decompress,
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), InflateError> {
    use flate2::{FlushDecompress, Status};
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(InflateError::BudgetExceeded)?),
        None => None,
    };
    let mut input = Vec::with_capacity(data.len() + 4);
    input.extend_from_slice(data);
    input.extend_from_slice(&[0, 0, 0xFF, 0xFF]);
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    let mut at = 0;
    loop {
        let want = limit
            .saturating_sub(out.len())
            .saturating_add(1)
            .min(scratch.len());
        let (in_before, out_before) = (z.total_in(), z.total_out());
        let status = z
            .decompress(&input[at..], &mut scratch[..want], FlushDecompress::Sync)
            .map_err(|_| InflateError::Corrupt)?;
        let consumed = (z.total_in() - in_before) as usize;
        let produced = (z.total_out() - out_before) as usize;
        at += consumed;
        if out.len().saturating_add(produced) > limit {
            return Err(InflateError::TooLarge);
        }
        if produced > 0 {
            if let Some(p) = permit.as_mut()
                && !p.try_grow(produced)
            {
                return Err(InflateError::BudgetExceeded);
            }
            out.extend_from_slice(&scratch[..produced]);
        }
        if status == Status::StreamEnd {
            // A final block (allowed by the extension): the next message
            // starts a new stream.
            z.reset(false);
            if at < input.len() && input[at..] != [0, 0, 0xFF, 0xFF] {
                return Err(InflateError::Corrupt);
            }
            return Ok((out, permit));
        }
        if produced == 0 && (consumed == 0 || at >= input.len()) {
            if at >= input.len() {
                return Ok((out, permit));
            }
            return Err(InflateError::Corrupt);
        }
    }
}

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
async fn relay_messages<C, U>(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn message_inspection() -> MessageInspection {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let waf = crate::waf::Waf::load(
            &crate::waf::WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            "",
        )
        .unwrap();
        MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: true,
                max_message_bytes: 16 << 20,
                max_messages_per_minute: 0,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression: true,
            },
            waf: Some(Arc::new(waf)),
            mode: Mode::Block,
        }
    }

    fn message_head(headers: &HeaderMap) -> RequestHead<'_> {
        RequestHead {
            method: "POST",
            uri: "/ws",
            version: "HTTP/1.1",
            headers,
            authority: None,
            peer: "203.0.113.7:0".parse().unwrap(),
            scope: None,
        }
    }

    /// Offload on the compute pool from `below` bytes.
    fn test_offload(below: usize) -> crate::compute::Offload {
        // A pool of its own for every call (two threads, kept for the
        // process): the process's pool is shared by every test running at
        // once, and while other keys hold work there, a job costing more than
        // the key floor (1 MiB; a long message) is throttled
        // (Busy(Throttled)), whatever its key.
        let edge = crate::config::Edge {
            compute_threads: 2,
            ..crate::config::Edge::default()
        };
        let compute: &'static crate::compute::Compute =
            Box::leak(Box::new(crate::compute::Compute::new(&edge)));
        crate::compute::Offload::new(&compute.waf, below, 1)
    }

    fn message_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "ws.example".parse().unwrap());
        h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        h.insert(header::USER_AGENT, "Mozilla/5.0".parse().unwrap());
        h.insert(header::ACCEPT, "*/*".parse().unwrap());
        h
    }

    /// A long WebSocket message is judged on the WAF's threads, with the
    /// same verdict as inline.
    #[tokio::test(flavor = "current_thread")]
    async fn websocket_messages_judged_on_the_waf_threads_as_inline() {
        use wafi_http::ws::Message;
        let inspect = message_inspection();
        let headers = message_headers();
        let head = message_head(&headers);
        let pad = "p".repeat(32 << 10);
        for text in [
            format!(r#"{{"q":"hello","pad":"{pad}"}}"#),
            format!(r#"{{"q":"1' UNION SELECT password FROM users--","pad":"{pad}"}}"#),
            format!("plain <script>alert(1)</script> {pad}"),
        ] {
            let message = Message::Text(text);
            let inline = message_violation(
                &inspect,
                &head,
                &message,
                &crate::compute::Offload::inline(),
            )
            .await
            .unwrap();
            let offloaded = message_violation(&inspect, &head, &message, &test_offload(1))
                .await
                .unwrap();
            assert_eq!(
                inline
                    .as_ref()
                    .map(|(code, reason, _)| (*code, reason.clone())),
                offloaded
                    .as_ref()
                    .map(|(code, reason, _)| (*code, reason.clone()))
            );
        }
        // The attack is refused either way.
        let attack = Message::Text(format!(
            r#"{{"q":"1' UNION SELECT password FROM users--","pad":"{pad}"}}"#
        ));
        assert!(
            message_violation(&inspect, &head, &attack, &test_offload(1))
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Bytes from xorshift64, as random binary payloads.
    pub(super) fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// `binary = "waf"` (the default) judges every binary message, invalid
    /// UTF-8 read as U+FFFD; `"limits"` judges only the binary messages that
    /// are valid UTF-8, so flipping the opcode does not get text past the
    /// rules. Random bytes that CRS refuses pass under "limits".
    #[tokio::test(flavor = "current_thread")]
    async fn binary_messages_are_judged_as_the_site_chooses() {
        use crate::security::policy::BinaryMessages;
        use wafi_http::ws::Message;
        let headers = message_headers();
        let head = message_head(&headers);
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let attack = b"plain <script>alert(1)</script>".to_vec();
        let mut hidden = b"\xff\xfe".to_vec();
        hidden.extend_from_slice(&attack);
        // Random bytes: CRS refuses them as SQL injection (942100) and as a
        // NUL byte (920270).
        let random = [random_bytes(22, 64), random_bytes(2, 64)];
        assert!(
            random
                .iter()
                .chain([&hidden])
                .all(|data| std::str::from_utf8(data).is_err())
        );
        for (binary_mode, refused) in [
            (BinaryMessages::Waf, [true, true, true, true, false]),
            (BinaryMessages::Limits, [false, false, true, false, false]),
        ] {
            let mut inspect = message_inspection();
            inspect.rules.binary = binary_mode;
            let messages = [
                binary(&random[0]),
                binary(&random[1]),
                // Text sent as binary.
                binary(&attack),
                // Not UTF-8: judged only under "waf".
                binary(&hidden),
                binary(b"hello"),
            ];
            for (message, refused) in messages.iter().zip(refused) {
                for offload in [crate::compute::Offload::inline(), test_offload(1)] {
                    let verdict = message_violation(&inspect, &head, message, &offload)
                        .await
                        .unwrap();
                    assert_eq!(
                        verdict.is_some(),
                        refused,
                        "{binary_mode:?} {message:?}: {verdict:?}"
                    );
                    if let Some((code, _, waf)) = verdict {
                        assert_eq!(code, 1008);
                        assert!(waf.is_some());
                    }
                }
            }
            // Refusing binary messages still comes first.
            inspect.rules.allow_binary = false;
            let refused = message_violation(
                &inspect,
                &head,
                &binary(b"hello"),
                &crate::compute::Offload::inline(),
            )
            .await
            .unwrap();
            assert_eq!(refused.map(|(code, _, _)| code), Some(1003));
        }
    }

    /// Under `binary = "limits"`, a binary message that is valid UTF-8 is
    /// judged for attack text, not for the control bytes binary protocols
    /// carry: the first 16 bytes of a bitmap (Autobahn case 12.2.1: ASCII
    /// with NULs, refused by 920270 as an invalid character) pass, attack
    /// text with NULs around it is still refused. `"waf"` and text messages
    /// keep the NUL check, as a JSON request body does (920270 on ARGS).
    #[tokio::test(flavor = "current_thread")]
    async fn limits_reads_control_bytes_of_binary_messages_as_spaces() {
        use crate::security::policy::BinaryMessages;
        use wafi_http::ws::Message;
        let headers = message_headers();
        let head = message_head(&headers);
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let bitmap = b"BM6\x04\x04\0\0\0\0\x006\x04\0\0(\0";
        let attack = b"\0\x01plain <script>alert(1)</script>\0\x7f";
        // A small protobuf (field 1 = 5, field 2 = "testing", field 3 empty):
        // ASCII, so valid UTF-8.
        let protobuf = b"\x08\x05\x12\x07testing\x1a\x00";
        assert!(
            [&bitmap[..], &attack[..], &protobuf[..]]
                .iter()
                .all(|data| std::str::from_utf8(data).is_ok())
        );
        let judge = |binary_mode, message: Message| {
            let mut inspect = message_inspection();
            inspect.rules.binary = binary_mode;
            let head = &head;
            async move {
                message_violation(&inspect, head, &message, &crate::compute::Offload::inline())
                    .await
                    .unwrap()
                    .map(|(_, reason, _)| reason)
            }
        };
        assert_eq!(judge(BinaryMessages::Limits, binary(bitmap)).await, None);
        assert_eq!(judge(BinaryMessages::Limits, binary(protobuf)).await, None);
        let refused = judge(BinaryMessages::Limits, binary(attack)).await;
        assert!(
            refused.as_ref().is_some_and(|r| !r.contains("920270")),
            "{refused:?}"
        );
        let nul = judge(BinaryMessages::Waf, binary(bitmap)).await;
        assert!(
            nul.as_ref().is_some_and(|r| r.contains("920270")),
            "{nul:?}"
        );
        let text = Message::Text(String::from_utf8(bitmap.to_vec()).unwrap());
        let nul = judge(BinaryMessages::Limits, text).await;
        assert!(
            nul.as_ref().is_some_and(|r| r.contains("920270")),
            "{nul:?}"
        );
        assert_eq!(controls_as_spaces("a\tb\nc"), "a\tb\nc");
        assert!(matches!(
            controls_as_spaces("plain é"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(controls_as_spaces("\0é\x1f\x7f\r"), " é  \r");
    }

    /// While a long message is judged, the core goes on serving its other
    /// connections: a task ticking on the same single-threaded runtime keeps
    /// running. Inline, it waited for the whole inspection.
    #[tokio::test(flavor = "current_thread")]
    async fn a_long_websocket_message_does_not_hold_up_the_core() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wafi_http::ws::Message;
        let inspect = message_inspection();
        let headers = message_headers();
        let head = message_head(&headers);
        let words = "alpha order delivery customer note please call before the weekend ";
        let message = Message::Text(format!(r#"{{"q":"{}"}}"#, words.repeat(60_000)));
        let ticks = Arc::new(AtomicUsize::new(0));
        // A tick each time the runtime gets to it, not each millisecond: how
        // long the inspection takes depends on the machine (under 5 ms on a
        // fast one), whether the core is free while it runs does not.
        let ticker = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    tokio::task::yield_now().await;
                    ticks.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        tokio::task::yield_now().await;
        // Inline (0: no offload) the ticker cannot run until it is over.
        let started = std::time::Instant::now();
        let before = ticks.load(Ordering::Relaxed);
        message_violation(
            &inspect,
            &head,
            &message,
            &crate::compute::Offload::inline(),
        )
        .await
        .unwrap();
        let inline_time = started.elapsed();
        let inline_ticks = ticks.load(Ordering::Relaxed) - before;
        assert_eq!(inline_ticks, 0, "inline took {inline_time:?}");
        // On the WAF's threads it runs meanwhile.
        let started = std::time::Instant::now();
        let before = ticks.load(Ordering::Relaxed);
        message_violation(&inspect, &head, &message, &test_offload(16 << 10))
            .await
            .unwrap();
        let elapsed = started.elapsed();
        let during = ticks.load(Ordering::Relaxed) - before;
        ticker.abort();
        assert!(
            during >= 2,
            "the core was held: {during} ticks in {elapsed:?}"
        );
    }
}

#[cfg(test)]
mod ws_relay_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wafi_http::ws::{Limits, Message, Role, WebSocket};

    fn inspection(compression: bool) -> MessageInspection {
        MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: false,
                max_message_bytes: 16 << 20,
                max_messages_per_minute: 0,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression,
            },
            waf: None,
            mode: Mode::Block,
        }
    }

    /// A relay over in-memory pipes with small buffers: the client's end,
    /// the upstream's end, and the relay's outcome.
    fn relay(
        deflate: Option<Deflate>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<&'static str>,
    ) {
        // Inspection and inflation inline: these tests are about the relay's
        // bounds and framing. The compute pool is the process's, shared by
        // every test, and refuses a large job while other tests hold it past
        // its bounds (1013), which is right under load but not what these
        // check. Offloading is tested in `tests`
        // (websocket_messages_judged_on_the_waf_threads_as_inline).
        let mut config = crate::config::Config::default();
        config.edge.waf_offload_bytes = 0;
        relay_with(config, inspection(deflate.is_some()), deflate)
    }

    /// As `relay`, with the gateway's configuration and the inspection as
    /// given.
    fn relay_with(
        config: crate::config::Config,
        inspect: MessageInspection,
        deflate: Option<Deflate>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<&'static str>,
    ) {
        let app = App::new(config, "admin".into()).unwrap();
        let (client_end, relay_client) = tokio::io::duplex(64 * 1024);
        let (relay_upstream, upstream_end) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = RequestContext::default();
            let uri: wafi_http_types::Uri = "/ws".parse().unwrap();
            // A browser's upgrade: the WAF judges messages with its headers.
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, "ws.example".parse().unwrap());
            headers.insert(header::USER_AGENT, "Mozilla/5.0".parse().unwrap());
            headers.insert(header::ACCEPT, "*/*".parse().unwrap());
            relay_messages(
                &app,
                &ctx,
                (&uri, &headers, None),
                inspect,
                deflate,
                relay_client,
                relay_upstream,
            )
            .await
        });
        (client_end, upstream_end, task)
    }

    /// A masked client frame, with RSV1 when `rsv1`.
    fn client_frame(opcode: u8, rsv1: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x80 | if rsv1 { 0x40 } else { 0 } | opcode];
        match payload.len() {
            n @ 0..=125 => out.push(0x80 | n as u8),
            n @ 126..=0xFFFF => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mask = [1u8, 2, 3, 4];
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    /// permessage-deflate as a client sends it: raw DEFLATE, sync-flushed,
    /// without the trailing 00 00 FF FF.
    fn deflate_message(z: &mut flate2::Compress, data: &[u8]) -> Vec<u8> {
        let start = z.total_in();
        let mut out = Vec::with_capacity(data.len() / 2 + 64);
        loop {
            out.reserve(64 * 1024);
            let done = (z.total_in() - start) as usize;
            z.compress_vec(&data[done..], &mut out, flate2::FlushCompress::Sync)
                .unwrap();
            // Done when all input is in and the flush did not fill the room.
            if (z.total_in() - start) as usize == data.len() && out.len() < out.capacity() {
                break;
            }
        }
        assert!(out.ends_with(&[0, 0, 0xFF, 0xFF]));
        out.truncate(out.len() - 4);
        out
    }

    /// 4 MiB messages in both directions at once, the upstream writing while
    /// the client writes. Relayed one direction at a time, both sides blocked
    /// once the buffers were full (issue #129).
    #[tokio::test]
    async fn large_messages_flow_both_ways_at_once() {
        let (client_end, upstream_end, task) = relay(None);
        let lim = Limits {
            max_message: 16 << 20,
            max_frame: 16 << 20,
        };
        let size = 4 << 20;
        let upstream = tokio::spawn(async move {
            let (mut rx, mut tx) = WebSocket::new(upstream_end, Role::Server, lim).split();
            let send = tokio::spawn(async move {
                tx.send(Message::Binary(Bytes::from(vec![9u8; size])))
                    .await
                    .unwrap();
                tx
            });
            let got = rx.recv().await.unwrap().unwrap();
            let mut tx = send.await.unwrap();
            tx.send(got).await.unwrap();
            rx.recv().await
        });
        let (mut rx, mut tx) = WebSocket::new(client_end, Role::Client, lim).split();
        let send = tokio::spawn(async move {
            tx.send(Message::Text("x".repeat(size))).await.unwrap();
            tx
        });
        let first = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("the upstream's message came through")
            .unwrap()
            .unwrap();
        assert!(matches!(first, Message::Binary(ref d) if d.len() == size));
        let echo = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("the echo came back")
            .unwrap()
            .unwrap();
        assert!(matches!(echo, Message::Text(ref t) if t.len() == size));
        let mut tx = send.await.unwrap();
        tx.close(None).await.unwrap();
        drop(upstream);
        let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    }

    /// A client that breaks the protocol gets what the upstream was sending
    /// back first, then 1002 (Autobahn's strict behaviour).
    #[tokio::test]
    async fn a_protocol_error_closes_after_the_echo() {
        let (mut client_end, upstream_end, task) = relay(None);
        tokio::spawn(async move {
            let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
            while let Some(Ok(m)) = ws.recv().await {
                if matches!(m, Message::Close(_)) {
                    let _ = ws.close(None).await;
                    break;
                }
                // A slow echo: the bad frame is already in.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = ws.send(m).await;
            }
        });
        let mut bytes = client_frame(1, false, b"hello");
        bytes.extend(client_frame(3, false, b"bad opcode"));
        client_end.write_all(&bytes).await.unwrap();
        let mut ws = WebSocket::new(client_end, Role::Client, Limits::default());
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            Message::Text("hello".into())
        );
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            Message::Close(Some((1002, "protocol error".into())))
        );
        assert_eq!(task.await.unwrap(), "closed:protocol_error");
    }

    /// permessage-deflate: compressed messages reach the upstream inflated,
    /// with the window kept from one message to the next; a bomb past the
    /// limit is refused with 1009.
    /// Autobahn 12.1.2: a thousand small compressed messages in a row, on
    /// one deflate context, each echoed by the upstream, with the gateway's
    /// default offload (the inflation of each goes to the compute pool).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn many_compressed_messages_are_all_echoed() {
        // As the evaluation's wafi-wsi: the WAF (CRS) judges every message.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let waf = crate::waf::Waf::load(
            &crate::waf::WafConfig {
                crs: Some(root.join("third_party/coreruleset")),
                semantic: false,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            "",
        )
        .unwrap();
        let mut inspect = inspection(true);
        inspect.rules.waf = true;
        inspect.waf = Some(Arc::new(waf));
        let (client_end, upstream_end, task) = relay_with(
            crate::config::Config::default(),
            inspect,
            Some(Deflate {
                client_no_context_takeover: false,
            }),
        );
        tokio::spawn(async move {
            let (mut rx, mut tx) =
                WebSocket::new(upstream_end, Role::Server, Limits::default()).split();
            while let Some(Ok(m)) = rx.recv().await {
                if tx.send(m).await.is_err() {
                    break;
                }
            }
        });
        let count = 1000;
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let mut bytes = Vec::new();
        for i in 0..count {
            // Letters, sent as binary: judged as text under either
            // `binary` (random bytes would be refused under "waf").
            let payload: Vec<u8> = (0..64u32)
                .map(|j| b'a' + ((i * 7 + j * 13) % 26) as u8)
                .collect();
            bytes.extend(client_frame(2, true, &deflate_message(&mut z, &payload)));
        }
        let (mut read, mut write) = tokio::io::split(client_end);
        let writer = tokio::spawn(async move {
            write.write_all(&bytes).await.unwrap();
            write
        });
        // Count the data frames that come back (server frames: unmasked).
        let mut got = 0;
        let mut buf = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while got < count {
            let mut chunk = [0u8; 16 * 1024];
            let n = tokio::time::timeout_at(deadline, read.read(&mut chunk))
                .await
                .unwrap_or_else(|_| panic!("only {got} of {count} echoes came back"))
                .unwrap();
            assert!(n > 0, "relay closed after {got} echoes");
            buf.extend_from_slice(&chunk[..n]);
            loop {
                if buf.len() < 2 {
                    break;
                }
                let (len, head) = match buf[1] & 0x7f {
                    126 if buf.len() >= 4 => (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4),
                    127 if buf.len() >= 10 => (
                        u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize,
                        10,
                    ),
                    126 | 127 => break,
                    n => (n as usize, 2),
                };
                if buf.len() < head + len {
                    break;
                }
                let opcode = buf[0] & 0x0f;
                assert_ne!(
                    opcode,
                    8,
                    "closed after {got} echoes: {:?}",
                    &buf[head..head + len]
                );
                if buf[0] & 0x80 != 0 && opcode != 9 && opcode != 10 {
                    got += 1;
                }
                buf.drain(..head + len);
            }
        }
        drop((read, writer.await.unwrap()));
        let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    }

    #[tokio::test]
    async fn compressed_messages_are_inflated_and_bounded() {
        let (mut client_end, upstream_end, task) = relay(Some(Deflate {
            client_no_context_takeover: false,
        }));
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
            while let Some(Ok(m)) = ws.recv().await {
                let _ = seen_tx.send(m);
            }
        });
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let one = "the quick brown fox jumps over the lazy dog ".repeat(20);
        let mut bytes = client_frame(1, true, &deflate_message(&mut z, one.as_bytes()));
        // The second leans on the first's window (context takeover).
        bytes.extend(client_frame(
            2,
            true,
            &deflate_message(&mut z, one.as_bytes()),
        ));
        client_end.write_all(&bytes).await.unwrap();
        assert_eq!(seen.recv().await.unwrap(), Message::Text(one.clone()));
        assert_eq!(
            seen.recv().await.unwrap(),
            Message::Binary(Bytes::from(one.clone().into_bytes()))
        );
        // 32 MiB of zeros (some 32 KiB compressed, on the same window):
        // past both the 16 MiB limit and the decompression ratio.
        let bomb_frame = client_frame(2, true, &deflate_message(&mut z, &vec![0u8; 32 << 20]));
        client_end.write_all(&bomb_frame).await.unwrap();
        let mut ws = WebSocket::new(client_end, Role::Client, Limits::default());
        assert_eq!(
            ws.recv().await.unwrap().unwrap(),
            Message::Close(Some((1009, "message too big".into())))
        );
        assert_eq!(task.await.unwrap(), "closed:message_too_big");
    }

    /// The CRS in block mode, loaded once for these tests.
    fn crs() -> Arc<crate::waf::Waf> {
        static CRS: std::sync::OnceLock<Arc<crate::waf::Waf>> = std::sync::OnceLock::new();
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        Arc::clone(CRS.get_or_init(|| {
            let waf = crate::waf::Waf::load(
                &crate::waf::WafConfig {
                    crs: Some(root.join("third_party/coreruleset")),
                    semantic: false,
                    before_crs: Vec::new(),
                    rules: vec![],
                },
                1 << 20,
                "",
            )
            .unwrap();
            Arc::new(waf)
        }))
    }

    /// The CRS judging messages, binary ones as `binary` says.
    fn crs_inspection(binary: crate::security::policy::BinaryMessages) -> MessageInspection {
        let mut inspect = inspection(true);
        inspect.rules.waf = true;
        inspect.rules.binary = binary;
        inspect.waf = Some(crs());
        inspect
    }

    /// One message as two frames, the second a continuation.
    fn fragmented(opcode: u8, payload: &[u8], at: usize) -> Vec<u8> {
        let mut out = client_frame(opcode, false, &payload[..at]);
        out[0] &= 0x7f;
        out.extend(client_frame(0, false, &payload[at..]));
        out
    }

    /// Client frames sent through a relay inspecting as `inspect`, then a
    /// close: what the upstream received, and the relay's outcome.
    async fn send_through(
        inspect: MessageInspection,
        deflate: Option<Deflate>,
        bytes: &[u8],
    ) -> (Vec<Message>, &'static str) {
        let mut config = crate::config::Config::default();
        config.edge.waf_offload_bytes = 0;
        let (mut client_end, upstream_end, task) = relay_with(config, inspect, deflate);
        let upstream = tokio::spawn(async move {
            let mut ws = WebSocket::new(upstream_end, Role::Server, Limits::default());
            let mut seen = Vec::new();
            while let Some(Ok(m)) = ws.recv().await {
                if matches!(m, Message::Close(_)) {
                    let _ = ws.close(None).await;
                    break;
                }
                seen.push(m);
            }
            seen
        });
        // A refused connection may stop reading before the end.
        let _ = client_end.write_all(bytes).await;
        let _ = client_end
            .write_all(&client_frame(8, false, &1000u16.to_be_bytes()))
            .await;
        let outcome = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the relay ended")
            .unwrap();
        (upstream.await.unwrap(), outcome)
    }

    /// Random bytes that CRS refuses (rule 942100); not UTF-8.
    fn random_binary() -> Vec<u8> {
        super::tests::random_bytes(22, 64)
    }

    /// `binary = "waf"`, the default: random binary is judged, and CRS
    /// refuses it.
    #[tokio::test]
    async fn binary_messages_are_judged_by_default() {
        use crate::security::policy::{BinaryMessages, WebSocketInspection};
        let defaults: WebSocketInspection = toml::from_str("").unwrap();
        assert_eq!(defaults.binary, BinaryMessages::Waf);
        let random = random_binary();
        let (seen, outcome) = send_through(
            crs_inspection(BinaryMessages::Waf),
            None,
            &client_frame(2, false, &random),
        )
        .await;
        assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
    }

    /// Finding E9 (docs/security/findings.md): binary messages skipped the
    /// WAF, so attack text sent with the binary opcode reached the upstream.
    /// Under the default it is refused, in one frame or fragmented.
    #[tokio::test]
    async fn attack_text_sent_as_binary_is_refused_by_default() {
        let attack = b"1' UNION SELECT password FROM users--";
        for bytes in [client_frame(2, false, attack), fragmented(2, attack, 12)] {
            // The policy's defaults (`websocket = {}`).
            let mut inspect = crs_inspection(Default::default());
            inspect.rules = toml::from_str("").unwrap();
            let (seen, outcome) = send_through(inspect, None, &bytes).await;
            assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
        }
    }

    /// `binary = "limits"`: random binary is not run through the WAF rules,
    /// whole, fragmented or compressed; a binary message that is valid UTF-8
    /// is judged as text (the type comes from the first frame, the verdict
    /// from the whole inflated message); every limit stays.
    #[tokio::test]
    async fn binary_limits_judge_utf8_and_keep_every_limit() {
        use crate::security::policy::BinaryMessages::Limits;
        let random = random_binary();
        let attack = b"plain <script>alert(1)</script>";
        let binary = |data: &[u8]| Message::Binary(Bytes::copy_from_slice(data));
        let deflate = Some(Deflate {
            client_no_context_takeover: false,
        });

        // Whole, fragmented and harmless UTF-8 binary messages pass.
        let mut bytes = client_frame(2, false, &random);
        bytes.extend(fragmented(2, &random, 20));
        bytes.extend(client_frame(2, false, b"hello"));
        let (seen, outcome) = send_through(crs_inspection(Limits), None, &bytes).await;
        assert_eq!(
            (seen, outcome),
            (
                vec![binary(&random), binary(&random), binary(b"hello")],
                "completed"
            )
        );

        // Text sent as binary is judged, in one frame or across two.
        for bytes in [client_frame(2, false, attack), fragmented(2, attack, 10)] {
            let (seen, outcome) = send_through(crs_inspection(Limits), None, &bytes).await;
            assert_eq!((seen, outcome), (vec![], "closed:policy_violation"));
        }

        // Compressed: random binary passes inflated, compressed text sent as
        // binary is judged.
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let mut bytes = client_frame(2, true, &deflate_message(&mut z, &random));
        bytes.extend(client_frame(2, true, &deflate_message(&mut z, attack)));
        let (seen, outcome) = send_through(crs_inspection(Limits), deflate, &bytes).await;
        assert_eq!(
            (seen, outcome),
            (vec![binary(&random)], "closed:policy_violation")
        );

        // A compressed bomb is refused while inflating.
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let bomb = client_frame(2, true, &deflate_message(&mut z, &vec![0u8; 32 << 20]));
        let (seen, outcome) = send_through(crs_inspection(Limits), deflate, &bomb).await;
        assert_eq!((seen, outcome), (vec![], "closed:message_too_big"));

        // The size limit.
        let mut inspect = crs_inspection(Limits);
        inspect.rules.max_message_bytes = 32;
        let (seen, outcome) = send_through(inspect, None, &client_frame(2, false, &random)).await;
        assert_eq!((seen, outcome), (vec![], "closed:message_too_big"));

        // The rate limit.
        let mut inspect = crs_inspection(Limits);
        inspect.rules.max_messages_per_minute = 2;
        let one = client_frame(2, false, &random);
        let (seen, outcome) = send_through(inspect, None, &one.repeat(3)).await;
        assert_eq!(
            (seen, outcome),
            (
                vec![binary(&random), binary(&random)],
                "closed:message_rate"
            )
        );
    }

    #[test]
    fn deflate_offers_are_negotiated_as_rfc_7692_asks() {
        let answer = |offer: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::SEC_WEBSOCKET_EXTENSIONS, offer.parse().unwrap());
            negotiate_deflate(&h).map(|(v, d)| (v.to_str().unwrap().to_string(), d))
        };
        let plain = Deflate {
            client_no_context_takeover: false,
        };
        assert_eq!(
            answer("permessage-deflate; client_max_window_bits"),
            Some(("permessage-deflate".into(), plain))
        );
        assert_eq!(
            answer("permessage-deflate; server_no_context_takeover; server_max_window_bits=10; client_no_context_takeover"),
            Some((
                "permessage-deflate; server_no_context_takeover; server_max_window_bits=10; client_no_context_takeover".into(),
                Deflate { client_no_context_takeover: true }
            ))
        );
        // Bad offers are passed over for the next one.
        assert_eq!(
            answer(
                "permessage-deflate; server_max_window_bits=7, permessage-deflate; x=1, permessage-deflate"
            ),
            Some(("permessage-deflate".into(), plain))
        );
        assert_eq!(
            answer("permessage-deflate; server_no_context_takeover; server_no_context_takeover"),
            None
        );
        assert_eq!(
            answer("permessage-deflate; client_max_window_bits=16"),
            None
        );
        assert_eq!(answer("x-webkit-deflate-frame"), None);
    }

    #[test]
    fn inflating_is_bounded() {
        let mut c = flate2::Compress::new(flate2::Compression::default(), false);
        let data = deflate_message(&mut c, &vec![b'a'; 100_000]);
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, &data, 100_000, None)
                .ok()
                .unwrap()
                .0
                .len(),
            100_000
        );
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, &data, 99_999, None).err(),
            Some(InflateError::TooLarge)
        );
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, b"\xff\xff\xff", 1000, None).err(),
            Some(InflateError::Corrupt)
        );
        // Enforces the global body memory budget incrementally while inflating.
        let tight = crate::bulkhead::MemoryBudget::new(32 * 1024, None);
        let mut z = flate2::Decompress::new(false);
        assert_eq!(
            inflate_message(&mut z, &data, 100_000, Some(&tight)).err(),
            Some(InflateError::BudgetExceeded)
        );
        // Budget is released cleanly on error so subsequent allocations succeed.
        assert!(tight.try_reserve(32 * 1024).is_some());
    }

    #[test]
    fn decode_offload_cost_scales_by_expanded_bound_and_layers() {
        let single = decode_offload_cost(64, 16 << 20, 64, 1);
        let stacked = decode_offload_cost(64, 16 << 20, 64, 4);
        assert_eq!(single, 64 * 1024);
        assert_eq!(stacked, 4 * 64 * 1024);
        // Uncapped ratio charges the full site body limit.
        assert_eq!(decode_offload_cost(64, 4 << 20, 0, 1), 4 << 20);
    }

    #[tokio::test]
    async fn relay_refusal_does_not_deadlock_on_stalled_client_socket() {
        let app = App::new(crate::config::Config::default(), "admin".into()).unwrap();
        let ctx = RequestContext {
            ip: "198.51.100.9".parse().unwrap(),
            site: Some("default".into()),
            ..Default::default()
        };
        let uri: wafi_http_types::Uri = "/ws".parse().unwrap();
        let headers = HeaderMap::new();
        let inspect = MessageInspection {
            rules: crate::security::policy::WebSocketInspection {
                waf: false,
                max_message_bytes: 256,
                max_messages_per_minute: 100,
                allow_binary: true,
                binary: crate::security::policy::BinaryMessages::Waf,
                compression: false,
            },
            mode: Mode::Block,
            waf: None,
        };
        // Tiny client duplex buffer (128 B): upstream floods a 4 KiB frame so
        // `down` holds `client_tx.lock()` waiting for the non-reading client,
        // while the client triggers `WsError::Capacity` (`refuse!`).
        let (client_end, relay_client) = tokio::io::duplex(128);
        let (relay_upstream, upstream_end) = tokio::io::duplex(64 * 1024);
        let mut client_ws = WebSocket::new(client_end, Role::Client, Limits::default());
        let mut upstream_ws = WebSocket::new(upstream_end, Role::Server, Limits::default());

        let upstream_task = tokio::spawn(async move {
            // Flood client with a message larger than the 128 B client buffer,
            // then expect the relay to close upstream cleanly.
            let _ = upstream_ws.send(Message::Text("x".repeat(4096))).await;
            upstream_ws.recv().await
        });

        let relay = tokio::spawn(async move {
            relay_messages(
                &app,
                &ctx,
                (&uri, &headers, None),
                inspect,
                None,
                relay_client,
                relay_upstream,
            )
            .await
        });

        // Give `down` a moment to lock `client_tx` and stall on the full buffer,
        // then send an oversized message from the client without reading.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = client_ws.send(Message::Text("a".repeat(512))).await;

        let outcome = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay must not deadlock on a stalled client socket")
            .unwrap();
        assert_eq!(outcome, "closed:message_too_big");
        // Upstream received our close frame promptly.
        let got = tokio::time::timeout(Duration::from_secs(2), upstream_task)
            .await
            .expect("upstream must receive close promptly")
            .unwrap();
        assert!(matches!(got, Some(Ok(Message::Close(_))) | None));
    }
}
