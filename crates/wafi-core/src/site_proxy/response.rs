//! Inspection of an upstream's response: the API's checks (sensitive data,
//! `writeOnly` fields, object provenance) and the WAF's response phases.

use std::sync::Arc;

use bytes::Bytes;
use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::{HeaderMap, HeaderValue, StatusCode, header};

use super::body_checks::{waf_busy, waf_offload};
use super::{Logged, shed_503};
use crate::App;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::Site;
use crate::waf::{Mode, RequestHead};

/// Whether API response inspection (`sensitive`, `writeOnly` BOPLA, or BOLA
/// provenance) may inspect the upstream response on this request, so we force
/// `Accept-Encoding: identity` upstream before forwarding.
pub(super) fn api_wants_response_inspection(
    api: Option<&crate::api::SiteApi>,
    api_matched: Option<&crate::api::ApiOperation>,
) -> bool {
    api.is_some_and(|a| {
        a.sensitive.is_some()
            || api_matched.is_some_and(|m| {
                !m.operation.write_only_paths.is_empty()
                    || (a.bola.as_ref().is_some_and(|b| b.config.provenance)
                        && !m.operation.response_id_fields.is_empty())
            })
    })
}

/// Body returned from [`inspect_api_response`]: either the original/redacted
/// upstream [`ResponseBody`] or a re-attached stream (buffered prefix +
/// remaining chunks + any stream error) that still flows through WAF Phase 4
/// and sticky-session cookie handling.
pub(super) enum ApiInspectedBody {
    Upstream(crate::upstream_pool::ResponseBody),
    Reattached(Body),
}

impl ApiInspectedBody {
    pub(super) fn into_axum_body(self) -> Body {
        match self {
            Self::Upstream(rb) => crate::upstream_pool::into_axum_body(rb),
            Self::Reattached(body) => body,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn api_response_fail_closed(
    app: &App,
    site: &Site,
    upstream_base: &str,
    ctx: &mut RequestContext,
    log: Logged,
    req_method: &str,
    req_uri: &wafi_http_types::Uri,
    req_headers: &HeaderMap,
    status_code: StatusCode,
    rule: &str,
    log_reason: &str,
    detail: String,
    json_error: &'static str,
    json_kind: &str,
) -> Response {
    crate::edge_guard::ensure_request_id(ctx);
    let event = SecurityEvent::new(
        ctx,
        req_method,
        req_uri,
        req_headers,
        "block",
        "api",
        status_code.as_u16(),
    )
    .rule(rule)
    .detail(detail);
    app.security.refused(event, ctx.ip, false).await;
    log.finish(
        app,
        site,
        status_code.as_u16(),
        Some(upstream_base),
        log_reason,
    );
    if status_code == StatusCode::SERVICE_UNAVAILABLE {
        return shed_503(1, json_error);
    }
    (
        status_code,
        wafi_http::router::Json(wafi_common::json!({
            "error": json_error,
            "kind": json_kind,
        })),
    )
        .into_response()
}

/// Unified bounded API response inspection (#82 sensitive data + excessive data
/// exposure, #149/#169 `writeOnly` BOPLA + Object Provenance Bloom) shared by
/// both regular HTTP proxying (`handle_inner`) and non-101 WebSocket upgrade
/// rejections (`websocket`).
///
/// Guarantees:
/// - Incremental `app.body_budget` accounting on streaming response buffering
/// - Fail-closed `502`/`503` in enforcing (`Block`/`Redact`) modes on oversized
///   bodies, budget exhaustion, decompression failures, malformed JSON,
///   truncated depth/node walks, or compute pool overload
/// - CPU offloading of sensitive-data scanning onto `app.compute.check`
/// - Re-attached non-enforcing streams ALWAYS flow through WAF Phase 4 and
///   sticky-session cookies (never returning early)
#[allow(clippy::too_many_arguments)]
pub(super) async fn inspect_api_response(
    app: &Arc<App>,
    site: &Arc<Site>,
    api: Option<&Arc<crate::api::SiteApi>>,
    upstream_base: &str,
    ctx: &mut RequestContext,
    log: Logged,
    req_method: &str,
    req_uri: &wafi_http_types::Uri,
    norm_path: &str,
    req_headers: &HeaderMap,
    principal_id: Option<&str>,
    api_matched: Option<&crate::api::ApiOperation>,
    code: StatusCode,
    mut headers: HeaderMap,
    response_body: crate::upstream_pool::ResponseBody,
) -> Result<(Logged, ApiInspectedBody, HeaderMap), Response> {
    let Some(api) = api else {
        return Ok((log, ApiInspectedBody::Upstream(response_body), headers));
    };

    // Inspect ALL Content-Type headers lossily so non-ASCII params or duplicate
    // Content-Type headers cannot mask JSON / NDJSON responses.
    let mut api_resp_ct: Option<String> = None;
    for v in headers.get_all(header::CONTENT_TYPE) {
        let s = String::from_utf8_lossy(v.as_bytes());
        if crate::api::is_json_content_type(&s) || crate::api::is_ndjson_content_type(&s) {
            api_resp_ct = Some(s.into_owned());
            break;
        }
    }
    let api_is_json_resp = api_resp_ct.is_some();
    if !api_is_json_resp {
        return Ok((log, ApiInspectedBody::Upstream(response_body), headers));
    }

    let api_want_sensitive = api.sensitive.as_ref().is_some_and(|s| s.should_sample());
    let api_want_contract_resp = api_matched.is_some_and(|m| {
        !m.operation.write_only_paths.is_empty()
            || (api.bola.as_ref().is_some_and(|b| b.config.provenance)
                && !m.operation.response_id_fields.is_empty()
                && code.is_success())
    });
    if !api_want_sensitive && !api_want_contract_resp {
        return Ok((log, ApiInspectedBody::Upstream(response_body), headers));
    }

    let ip = ctx.ip;
    let sensitive_enforcing = api_want_sensitive
        && api.sensitive.as_ref().is_some_and(|s| {
            matches!(
                s.config.mode,
                crate::api::SensitiveDataMode::Block | crate::api::SensitiveDataMode::Redact
            )
        });
    let write_only_blocking = api_matched.is_some_and(|m| !m.operation.write_only_paths.is_empty())
        && api
            .config
            .action_for(crate::api::DeviationKind::WriteOnlyDataExposure)
            == crate::api::Mode::Block;
    let fail_closed = sensitive_enforcing || write_only_blocking;

    let max_api_resp_bytes = api
        .sensitive
        .as_ref()
        .map_or(256 * 1024, |s| s.config.max_bytes.min(4 * 1024 * 1024));
    let content_len_too_large = headers.get_all(header::CONTENT_LENGTH).iter().any(|v| {
        v.to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|n| n > max_api_resp_bytes)
    });

    let mut _stream_mem_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let (raw_json_bytes, mut inspected_body): (Bytes, ApiInspectedBody) = match response_body {
        crate::upstream_pool::ResponseBody::Complete(None) => {
            return Ok((
                log,
                ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(None)),
                headers,
            ));
        }
        crate::upstream_pool::ResponseBody::Complete(Some(b)) => {
            if b.len() > max_api_resp_bytes {
                if fail_closed {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "api_response_too_large",
                        "rejected:api_response_too_large",
                        format!(
                            "JSON response ({} bytes) exceeds API inspection limit ({max_api_resp_bytes} bytes)",
                            b.len()
                        ),
                        "response exceeds API inspection limit",
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((
                    log,
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(Some(
                        b,
                    ))),
                    headers,
                ));
            }
            (
                b.clone(),
                ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(Some(b))),
            )
        }
        crate::upstream_pool::ResponseBody::Streaming(stream) => {
            if content_len_too_large {
                if fail_closed {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "api_response_too_large",
                        "rejected:api_response_too_large",
                        format!(
                            "JSON response Content-Length exceeds API inspection limit ({max_api_resp_bytes} bytes)"
                        ),
                        "response exceeds API inspection limit",
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((
                    log,
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Streaming(
                        stream,
                    )),
                    headers,
                ));
            }
            let Some(mut mem_permit) = app.body_budget.try_reserve(0) else {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                if fail_closed {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "api_response_memory_budget",
                        "rejected:memory_budget",
                        "API response inspection memory budget exhausted".to_string(),
                        "gateway body buffer capacity reached",
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((
                    log,
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Streaming(
                        stream,
                    )),
                    headers,
                ));
            };
            use wafi_common::future::StreamExt;
            let mut s = crate::upstream_pool::into_axum_body(
                crate::upstream_pool::ResponseBody::Streaming(stream),
            )
            .into_data_stream();
            let mut buf = bytes::BytesMut::new();
            let mut done = false;
            let mut too_large = false;
            let mut budget_hit = false;
            let mut extra_chunk: Option<Bytes> = None;
            let mut stream_err: Option<wafi_http::Error> = None;
            loop {
                match timeout(app.config.timeouts.idle(), s.next()).await {
                    Ok(Some(Ok(chunk))) => {
                        let next_len = buf.len().saturating_add(chunk.len());
                        if next_len > max_api_resp_bytes {
                            too_large = true;
                            extra_chunk = Some(chunk);
                            break;
                        }
                        if next_len > mem_permit.reserved()
                            && !mem_permit.try_grow(next_len - mem_permit.reserved())
                        {
                            budget_hit = true;
                            extra_chunk = Some(chunk);
                            break;
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Ok(None) => {
                        done = true;
                        break;
                    }
                    Ok(Some(Err(err))) => {
                        stream_err = Some(err);
                        break;
                    }
                    Err(_) => {
                        stream_err = Some(wafi_http::Error::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream response body idle timeout during API inspection",
                        )));
                        break;
                    }
                }
            }
            if done {
                let frozen = buf.freeze();
                _stream_mem_permit = Some(mem_permit);
                (
                    frozen.clone(),
                    ApiInspectedBody::Upstream(crate::upstream_pool::ResponseBody::Complete(Some(
                        frozen,
                    ))),
                )
            } else {
                if budget_hit {
                    app.metrics
                        .bulkhead_rejected
                        .with_label_values(&[site.name.as_str(), "memory"])
                        .inc();
                }
                if fail_closed {
                    if budget_hit {
                        return Err(api_response_fail_closed(
                            app,
                            site,
                            upstream_base,
                            ctx,
                            log,
                            req_method,
                            req_uri,
                            req_headers,
                            StatusCode::SERVICE_UNAVAILABLE,
                            "api_response_memory_budget",
                            "rejected:memory_budget",
                            "API response inspection memory budget exhausted".to_string(),
                            "gateway body buffer capacity reached",
                            "sensitive_data",
                        )
                        .await);
                    }
                    if too_large {
                        return Err(api_response_fail_closed(
                            app,
                            site,
                            upstream_base,
                            ctx,
                            log,
                            req_method,
                            req_uri,
                            req_headers,
                            StatusCode::BAD_GATEWAY,
                            "api_response_too_large",
                            "rejected:api_response_too_large",
                            format!(
                                "streaming JSON response exceeded API inspection limit ({max_api_resp_bytes} bytes)"
                            ),
                            "response exceeds API inspection limit",
                            "sensitive_data",
                        )
                        .await);
                    }
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "api_response_stream_error",
                        "rejected:api_response_stream_error",
                        "upstream JSON response stream failed during API inspection".to_string(),
                        "upstream response failed during API inspection",
                        "sensitive_data",
                    )
                    .await);
                }
                // Non-enforcing mode: re-attach buffered prefix + overflow chunk
                // + captured error + remaining stream and return to caller so
                // WAF Phase 4 and sticky-session cookies still run.
                let mut prefix_items: Vec<Result<Bytes, wafi_http::Error>> = Vec::with_capacity(3);
                if !buf.is_empty() {
                    prefix_items.push(Ok(buf.freeze()));
                }
                if let Some(ch) = extra_chunk {
                    prefix_items.push(Ok(ch));
                }
                if let Some(err) = stream_err {
                    prefix_items.push(Err(err));
                }
                let combined = wafi_common::future::stream::iter(prefix_items).chain(s);
                return Ok((
                    log,
                    ApiInspectedBody::Reattached(Body::from_stream(combined)),
                    headers,
                ));
            }
        }
    };

    // Decompress `gzip`/`deflate`/`br`/`zstd` upstream JSON responses strictly
    // (never truncating silently via prefix decode) within `app.body_budget`.
    let (_api_resp_permit, decoded_json): (
        Option<crate::bulkhead::MemoryPermit>,
        std::borrow::Cow<'_, [u8]>,
    ) = if !crate::coding::codings(&headers).is_empty() {
        match crate::coding::decoded_with_budget(
            &headers,
            &raw_json_bytes,
            max_api_resp_bytes,
            20,
            Some(&app.body_budget),
        ) {
            Ok((cow, permit)) => (permit, cow),
            Err(err) => {
                tracing::warn!(
                    %ip,
                    site = %site.name,
                    error = ?err,
                    "upstream compressed JSON response could not be decoded for API inspection"
                );
                if fail_closed {
                    let is_budget = matches!(err, crate::coding::CodingError::BudgetExceeded);
                    if is_budget {
                        app.metrics
                            .bulkhead_rejected
                            .with_label_values(&[site.name.as_str(), "memory"])
                            .inc();
                    }
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        if is_budget {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::BAD_GATEWAY
                        },
                        "api_response_decode",
                        "rejected:api_response_decode",
                        format!("compressed JSON response failed decode: {}", err.message()),
                        if is_budget {
                            "gateway body buffer capacity reached"
                        } else {
                            "compressed response could not be inspected"
                        },
                        "sensitive_data",
                    )
                    .await);
                }
                return Ok((log, inspected_body, headers));
            }
        }
    } else {
        (None, std::borrow::Cow::Borrowed(raw_json_bytes.as_ref()))
    };
    let json_bytes: &[u8] = decoded_json.as_ref();

    // Normalized UTF-8 JSON bytes for BOLA provenance & `writeOnly` BOPLA.
    let normalized_utf8 = crate::api::sensitive::normalize_json_encoding(
        api_resp_ct.as_deref(),
        json_bytes,
        max_api_resp_bytes,
    );

    // 1. Feed per-session Object Provenance Bloom with issued IDs.
    if let (Some(matched), Some(bola), Ok(utf8_json)) = (api_matched, &api.bola, &normalized_utf8)
        && bola.config.provenance
        && code.is_success()
        && !matched.operation.response_id_fields.is_empty()
    {
        let cookie_hdr = crate::api::collect_cookie_header(req_headers);
        let actor = crate::api::ActorIdentity::resolve(
            principal_id,
            cookie_hdr.as_deref(),
            &bola.config.session_cookies,
            ip,
            ctx.ja4.as_deref(),
        );
        bola.record_issued_from_json(
            &actor,
            &matched.operation.response_id_fields,
            utf8_json.as_ref(),
            crate::security::state::now(),
        );
    }

    // 2. Check BOPLA `writeOnly: true` Excessive Data Exposure.
    if let Some(matched) = api_matched
        && !matched.operation.write_only_paths.is_empty()
    {
        let utf8_slice = match &normalized_utf8 {
            Ok(cow) => cow.as_ref(),
            Err(()) => {
                if write_only_blocking {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        crate::api::DeviationKind::WriteOnlyDataExposure.as_str(),
                        "rejected:api_response",
                        "unsupported or malformed JSON character encoding on writeOnly-protected endpoint".to_string(),
                        "response violates the API contract",
                        crate::api::DeviationKind::WriteOnlyDataExposure.as_str(),
                    )
                    .await);
                }
                json_bytes
            }
        };
        let devs = matched.operation.check_response_contract(
            code.as_u16(),
            api_resp_ct.as_deref(),
            Some(utf8_slice),
        );
        for dev in devs {
            if dev.kind != crate::api::DeviationKind::WriteOnlyDataExposure {
                continue;
            }
            let act = api.config.action_for(dev.kind);
            if act == crate::api::Mode::Off {
                continue;
            }
            if act == crate::api::Mode::Block {
                return Err(api_response_fail_closed(
                    app,
                    site,
                    upstream_base,
                    ctx,
                    log,
                    req_method,
                    req_uri,
                    req_headers,
                    StatusCode::BAD_GATEWAY,
                    dev.kind.as_str(),
                    "rejected:api_response",
                    dev.reason.clone(),
                    "response violates the API contract",
                    dev.kind.as_str(),
                )
                .await);
            }
            let security = app.security.clone();
            let site_owned = site.name.clone();
            let method_owned = req_method.to_string();
            let path_owned = norm_path.to_string();
            tokio::spawn(async move {
                security
                    .record_api_deviation(
                        &site_owned,
                        ip,
                        &method_owned,
                        &path_owned,
                        code.as_u16(),
                        dev,
                    )
                    .await;
            });
        }
    }

    // 3. Issue #82: JSON/NDJSON response sensitive-data scan (`log`/`redact`/`block`)
    //    offloaded onto `app.compute.check` + status-gated inventory merge & EWMA baseline.
    if api_want_sensitive && let Some(scanner) = api.sensitive.as_ref() {
        let api_arc = Arc::clone(api);
        let ct_owned = api_resp_ct.clone();
        let owned_json = Bytes::copy_from_slice(json_bytes);
        let check = crate::compute::Offload::new(
            &app.compute.check,
            app.config.edge.waf_offload_bytes,
            app.compute.client_key(ip),
        );
        let outcome = match check
            .run(owned_json.len(), move || {
                api_arc
                    .sensitive
                    .as_ref()
                    .expect("checked Some above")
                    .scan_response_bytes(ct_owned.as_deref(), &owned_json)
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::compute::Busy(_)) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "waf_pool"])
                    .inc();
                if sensitive_enforcing {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "api_sensitive_busy",
                        "rejected:api_sensitive_busy",
                        "API response sensitive-data compute pool overloaded".to_string(),
                        "API response inspection overloaded",
                        "sensitive_data",
                    )
                    .await);
                }
                tracing::warn!(%ip, site = %site.name, "API sensitive-data compute pool busy; skipping log-mode scan");
                return Ok((log, inspected_body, headers));
            }
        };

        let summarize_hits = |hits: &[crate::api::SensitiveFieldHit]| -> String {
            let s: String = hits
                .iter()
                .take(8)
                .map(|h| format!("{}({})", h.path, h.kind))
                .collect::<Vec<_>>()
                .join(", ");
            s.chars().take(512).collect()
        };

        match outcome {
            crate::api::ResponseScanOutcome::Empty => {}
            crate::api::ResponseScanOutcome::TooLarge => {
                if sensitive_enforcing {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "sensitive_data_too_large",
                        "rejected:api_sensitive_data",
                        "JSON response exceeded sensitive-data scanner byte limit".to_string(),
                        "response blocked due to sensitive data policy",
                        "sensitive_data",
                    )
                    .await);
                }
            }
            crate::api::ResponseScanOutcome::MalformedJson { raw_hits } => {
                if !raw_hits.is_empty() {
                    api.inventory.record_sensitive_fields_for_status(
                        api.config.max_endpoints,
                        req_method,
                        norm_path,
                        code.as_u16(),
                        &raw_hits,
                    );
                }
                let summary_fields = summarize_hits(&raw_hits);
                if sensitive_enforcing {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "sensitive_data_malformed_json",
                        "rejected:api_sensitive_data",
                        if summary_fields.is_empty() {
                            "malformed or unsupported-encoding JSON response blocked by sensitive data policy".to_string()
                        } else {
                            format!("malformed JSON response with sensitive patterns blocked: {summary_fields}")
                        },
                        "response blocked due to sensitive data policy",
                        "sensitive_data",
                    )
                    .await);
                } else if !raw_hits.is_empty() {
                    let security = app.security.clone();
                    let site_owned = site.name.clone();
                    let method_owned = req_method.to_string();
                    let path_owned = norm_path.to_string();
                    tokio::spawn(async move {
                        security.audit.record(SecurityEvent {
                            ts: wafi_common::util::unix_now(),
                            action: "detect".into(),
                            source: "api".into(),
                            rule: Some("sensitive_data".into()),
                            client_ip: ip.to_string(),
                            site: Some(site_owned),
                            method: method_owned,
                            path: path_owned.chars().take(200).collect(),
                            status: code.as_u16(),
                            detail: Some(format!(
                                "sensitive data observed in malformed JSON response: {summary_fields}"
                            )),
                            ..Default::default()
                        });
                    });
                }
            }
            crate::api::ResponseScanOutcome::Scanned(scan) => {
                let op_tpl = api_matched
                    .as_ref()
                    .map(|m| m.operation.template.clone())
                    .unwrap_or_else(|| crate::api::template(norm_path));
                let actor_label = principal_id
                    .map(|p| format!("principal:{p}"))
                    .unwrap_or_else(|| ip.to_string());

                // Only train/trigger excessive record-count baselines on 2xx responses
                // so unauthenticated 404/4xx JSON error probes cannot poison baselines.
                if code.is_success()
                    && let Some(excessive) = scanner.observe_record_count(
                        req_method,
                        &op_tpl,
                        &actor_label,
                        scan.max_array_len,
                    )
                {
                    let detail = excessive.detail();
                    let security = app.security.clone();
                    let site_owned = site.name.clone();
                    let method_owned = req_method.to_string();
                    let path_owned = norm_path.to_string();
                    tokio::spawn(async move {
                        tracing::warn!(%ip, site = %site_owned, %detail, "API excessive data exposure");
                        security.audit.record(SecurityEvent {
                            ts: wafi_common::util::unix_now(),
                            action: "detect".into(),
                            source: "api".into(),
                            rule: Some("api:excessive_data".into()),
                            client_ip: ip.to_string(),
                            site: Some(site_owned),
                            method: method_owned,
                            path: path_owned.chars().take(200).collect(),
                            status: code.as_u16(),
                            detail: Some(detail),
                            ..Default::default()
                        });
                        security.signal(ip, "api:excessive_data").await;
                    });
                }

                if !scan.hits.is_empty() {
                    api.inventory.record_sensitive_fields_for_status(
                        api.config.max_endpoints,
                        req_method,
                        norm_path,
                        code.as_u16(),
                        &scan.hits,
                    );
                }

                // Fail closed when enforcing (`Block`/`Redact`) if the JSON
                // traversal hit its depth or node ceiling and could not inspect
                // the entire payload.
                if scan.truncated
                    && sensitive_enforcing
                    && (scan.hits.is_empty()
                        || scanner.config.mode == crate::api::SensitiveDataMode::Redact)
                {
                    return Err(api_response_fail_closed(
                        app,
                        site,
                        upstream_base,
                        ctx,
                        log,
                        req_method,
                        req_uri,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        "sensitive_data_truncated",
                        "rejected:api_sensitive_data",
                        "JSON response exceeded sensitive-data inspection depth or node budget"
                            .to_string(),
                        "response blocked due to sensitive data policy",
                        "sensitive_data",
                    )
                    .await);
                }

                if !scan.hits.is_empty() {
                    let summary_fields = summarize_hits(&scan.hits);
                    match scanner.config.mode {
                        crate::api::SensitiveDataMode::Block => {
                            return Err(api_response_fail_closed(
                                app,
                                site,
                                upstream_base,
                                ctx,
                                log,
                                req_method,
                                req_uri,
                                req_headers,
                                StatusCode::BAD_GATEWAY,
                                "sensitive_data",
                                "rejected:api_sensitive_data",
                                format!(
                                    "sensitive data blocked in JSON response: {summary_fields}"
                                ),
                                "response blocked due to sensitive data policy",
                                "sensitive_data",
                            )
                            .await);
                        }
                        crate::api::SensitiveDataMode::Redact => {
                            let Some(redacted) = scan.redacted_body else {
                                return Err(api_response_fail_closed(
                                    app,
                                    site,
                                    upstream_base,
                                    ctx,
                                    log,
                                    req_method,
                                    req_uri,
                                    req_headers,
                                    StatusCode::BAD_GATEWAY,
                                    "sensitive_data_redact_failed",
                                    "rejected:api_sensitive_data",
                                    format!(
                                        "sensitive data detected but redaction serialization failed: {summary_fields}"
                                    ),
                                    "response blocked due to sensitive data policy",
                                    "sensitive_data",
                                )
                                .await);
                            };
                            headers.remove(header::CONTENT_ENCODING);
                            if let Ok(len_v) = HeaderValue::from_str(&redacted.len().to_string()) {
                                headers.insert(header::CONTENT_LENGTH, len_v);
                            }
                            if let Some(ct) = api_resp_ct.as_deref() {
                                let ct_low = ct.to_ascii_lowercase();
                                if ct_low.contains("charset=") && !ct_low.contains("utf-8") {
                                    let normalized_ct = if crate::api::is_ndjson_content_type(ct) {
                                        "application/x-ndjson; charset=utf-8"
                                    } else {
                                        "application/json; charset=utf-8"
                                    };
                                    headers.insert(
                                        header::CONTENT_TYPE,
                                        HeaderValue::from_static(normalized_ct),
                                    );
                                }
                            }
                            inspected_body = ApiInspectedBody::Upstream(
                                crate::upstream_pool::ResponseBody::Complete(Some(Bytes::from(
                                    redacted,
                                ))),
                            );
                            let security = app.security.clone();
                            let site_owned = site.name.clone();
                            let method_owned = req_method.to_string();
                            let path_owned = norm_path.to_string();
                            tokio::spawn(async move {
                                security.audit.record(SecurityEvent {
                                    ts: wafi_common::util::unix_now(),
                                    action: "redact".into(),
                                    source: "api".into(),
                                    rule: Some("sensitive_data".into()),
                                    client_ip: ip.to_string(),
                                    site: Some(site_owned),
                                    method: method_owned,
                                    path: path_owned.chars().take(200).collect(),
                                    status: code.as_u16(),
                                    detail: Some(format!(
                                        "redacted sensitive JSON fields: {summary_fields}"
                                    )),
                                    ..Default::default()
                                });
                            });
                        }
                        crate::api::SensitiveDataMode::Detect
                        | crate::api::SensitiveDataMode::Off => {
                            let security = app.security.clone();
                            let site_owned = site.name.clone();
                            let method_owned = req_method.to_string();
                            let path_owned = norm_path.to_string();
                            tokio::spawn(async move {
                                security.audit.record(SecurityEvent {
                                    ts: wafi_common::util::unix_now(),
                                    action: "detect".into(),
                                    source: "api".into(),
                                    rule: Some("sensitive_data".into()),
                                    client_ip: ip.to_string(),
                                    site: Some(site_owned),
                                    method: method_owned,
                                    path: path_owned.chars().take(200).collect(),
                                    status: code.as_u16(),
                                    detail: Some(format!(
                                        "sensitive data observed in JSON response: {summary_fields}"
                                    )),
                                    ..Default::default()
                                });
                            });
                        }
                    }
                }
            }
        }
    }

    Ok((log, inspected_body, headers))
}

/// Buffer up to `limit` bytes of a response and run the CRS response rules
/// over them. Returns the body to send (the inspected prefix followed by the
/// rest, unbuffered) or the denial.
#[allow(clippy::too_many_arguments)]
pub(super) async fn inspect_response(
    app: &App,
    waf: &Arc<crate::waf::Waf>,
    mode: Mode,
    request: (
        &RequestContext,
        &RequestHead<'_>,
        &Bytes,
        &wafi_http_types::Uri,
        Option<&crate::waf::PendingHead>,
    ),
    status_code: u16,
    headers: &HeaderMap,
    response: Body,
    limit: usize,
) -> Result<Body, crate::security::Denial> {
    use wafi_common::future::StreamExt;
    let (ctx, head, request_body, uri, pending) = request;
    let mut stream = response.into_data_stream();
    let mut prefix = bytes::BytesMut::new();
    let mut complete = false;
    let mut stream_err: Option<wafi_http::Error> = None;
    while prefix.len() < limit {
        match timeout(app.config.timeouts.idle(), stream.next()).await {
            Ok(Some(Ok(chunk))) => prefix.extend_from_slice(&chunk),
            Ok(None) => {
                complete = true;
                break;
            }
            Ok(Some(Err(err))) => {
                stream_err = Some(err);
                break;
            }
            Err(_) => {
                stream_err = Some(wafi_http::Error::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream response body idle timeout during inspection",
                )));
                break;
            }
        }
    }
    let prefix = prefix.freeze();
    // Even though `Accept-Encoding: identity` is sent upstream, some origins
    // still return compressed responses; decode up to `limit` output bytes
    // (honoring `ProcessPartial` and `app.body_budget`) before Phase 4
    // scanning, and strip `Content-Encoding` from the header copy passed to
    // the WAF so OWASP CRS rule 950020 does not skip Phase 4 rules on the
    // already-decompressed body.
    let mut waf_headers_owned: Option<HeaderMap> = None;
    let (_resp_decoded_permit, inspected_resp_body): (
        Option<crate::bulkhead::MemoryPermit>,
        std::borrow::Cow<'_, [u8]>,
    ) = if !prefix.is_empty() && !crate::coding::codings(headers).is_empty() {
        match crate::coding::decoded_prefix_with_budget(
            headers,
            &prefix,
            limit,
            complete,
            Some(&app.body_budget),
        ) {
            Ok((cow, permit)) => {
                let mut cloned = headers.clone();
                cloned.remove(header::CONTENT_ENCODING);
                waf_headers_owned = Some(cloned);
                (permit, cow)
            }
            Err(err) => {
                tracing::warn!(
                    ip = %ctx.ip,
                    site = ?ctx.site,
                    mode = mode.as_str(),
                    error = ?err,
                    request_id = %ctx.request_id,
                    "upstream compressed response could not be decoded for WAF inspection"
                );
                if mode == Mode::Block {
                    let status = if matches!(err, crate::coding::CodingError::BudgetExceeded) {
                        StatusCode::SERVICE_UNAVAILABLE.as_u16()
                    } else {
                        StatusCode::BAD_GATEWAY.as_u16()
                    };
                    return Err(crate::security::Denial {
                        status,
                        source: "waf_response",
                        rule: Some("uninspectable_response_encoding".into()),
                        action: "block",
                        retry_after: None,
                    });
                }
                (None, std::borrow::Cow::Borrowed(&[]))
            }
        }
    } else {
        (None, std::borrow::Cow::Borrowed(&prefix))
    };
    let waf_headers = waf_headers_owned.as_ref().unwrap_or(headers);
    let verdict = match waf
        .check_response_offloaded(
            head,
            request_body,
            (status_code, waf_headers, &inspected_resp_body),
            pending,
            &waf_offload(app, ctx.ip),
        )
        .await
    {
        Ok(verdict) => verdict,
        // As a request body the compute pool had no room for: refused in
        // block mode, let through in detect mode.
        Err(crate::compute::Busy(_)) => match waf_busy(app, mode) {
            Some((_, denial)) => return Err(denial),
            None => None,
        },
    };
    if let Some(verdict) = verdict {
        let (_, denial) = crate::edge_guard::waf_verdict(
            app,
            ctx,
            (mode, head.scope),
            &verdict,
            (head.method, uri, head.headers),
            "waf_response",
        )
        .await;
        if let Some(denial) = denial {
            return Err(denial);
        }
    }
    if complete {
        return Ok(Body::from(prefix));
    }
    if let Some(err) = stream_err {
        let mut items: Vec<Result<Bytes, wafi_http::Error>> = Vec::with_capacity(2);
        if !prefix.is_empty() {
            items.push(Ok(prefix));
        }
        items.push(Err(err));
        return Ok(Body::from_stream(wafi_common::future::stream::iter(items)));
    }
    let first = wafi_common::future::stream::once(async move { Ok::<_, wafi_http::Error>(prefix) });
    Ok(Body::from_stream(first.chain(stream)))
}
