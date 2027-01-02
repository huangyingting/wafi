//! WebSocket proxying: the upgrade handshake here, then the relay of the two
//! sockets ([`relay`]), its messages inspected where the site asks for it
//! ([`inspect`]) and inflated when compressed ([`deflate`]).

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::{HeaderValue, StatusCode, header};

use super::claim::{Claim, Unclaimed, claim};
use super::headers::{
    add_credentials, extract_websocket_key, forwarded_prefix, has_connection_upgrade,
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
use crate::sites::{ProxyRoute, Site};
use crate::waf::{Mode, RequestHead};

mod deflate;
mod inspect;
mod relay;
#[cfg(test)]
mod ws_relay_tests;

pub(super) use deflate::decode_offload_cost;
use deflate::negotiate_deflate;
pub(super) use inspect::MessageInspection;
use relay::relay_messages;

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
            upstream.record_success(observed_gen, None, route.circuit.slow_start_ms);
            res
        }
        Ok(Err(e)) => {
            if e.is_connect() {
                upstream.record_failure(&route.circuit, &route.upstreams.load(), false);
            }
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
        Err(_) => {
            upstream.record_failure(&route.circuit, &route.upstreams.load(), false);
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
