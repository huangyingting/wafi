//! A gRPC call forwarded over HTTP/2, its frames judged on the way.

mod messages;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::Response;
use wafi_http_types::StatusCode;

use super::body_checks::{Reported, body_phase};
use super::claim::{Claim, Unclaimed, claim};
use super::headers::{
    add_credentials, client_span, forwarded_prefix, prepare, sign_origin, upstream_headers,
};
use super::{Held, Logged};
use crate::App;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::{ProxyRoute, Site};
use crate::waf::Mode;
use messages::LaterMessages;

/// A message refused by the WAF's rules, as the refusal of its call.
const WAF_RULE: &str = "waf";

/// A gRPC call: to the route's next upstream over HTTP/2, both ways
/// streamed. A call is not retried elsewhere (its messages may be under
/// way); an upstream that cannot be reached is avoided for a while.
#[allow(clippy::too_many_arguments)]
pub(super) async fn grpc(
    app: &Arc<App>,
    site: &Arc<Site>,
    api: Option<&Arc<crate::api::SiteApi>>,
    route: &ProxyRoute,
    (ip, peer): (IpAddr, SocketAddr),
    host: &str,
    ctx: &RequestContext,
    req: Request,
    mut log: Logged,
    waf: Option<(&Arc<crate::waf::Waf>, Mode)>,
    // Whether the WAF's semantic rules judge this scope's requests.
    waf_semantic: bool,
) -> Response {
    use crate::grpc::{Limits, code, error, forward};
    // The call's time starts here: what is read and judged before it is
    // forwarded counts.
    let limits = Limits::new(
        route.first_byte.unwrap_or(app.config.timeouts.first_byte()),
        route.idle_timeout,
        route.total_timeout,
        req.headers(),
        tokio::time::Instant::now(),
    );
    // Issue #151: gRPC method allow/deny + FileDescriptorSet + Protobuf wire
    // & semantic inspection before forwarding upstream (pre-buffered for the
    // initial frame(s) and streaming frame-by-frame thereafter).
    let mut req = req;
    let streaming_refusal: Arc<std::sync::Mutex<Option<crate::api::GrpcRefusal>>> =
        Arc::new(std::sync::Mutex::new(None));
    // The values of the frames read before forwarding go to the WAF's body
    // phase (`GRPC_FIELDS`) when it is still to run; the guard judges the
    // frames that stream after it, and all of them otherwise.
    let waf_takes_values = waf.is_some()
        && req
            .extensions()
            .get::<crate::edge_guard::WafBodyPending>()
            .is_some();
    // The guard judges a message read before forwarding where the WAF's
    // semantic rules will not, and every message where it blocks.
    let judged_by_waf = waf_takes_values && waf_semantic;
    // A blocking WAF refuses the call at a message it cannot be asked about.
    let waf_blocks = waf_takes_values && waf.is_some_and(|(_, mode)| mode == Mode::Block);
    // It judges every message of the call, reporting what they match once.
    if waf_takes_values {
        req.extensions_mut().insert(Reported::default());
    }
    // The JSON codec's messages: read as JSON by the guard, and judged by the
    // WAF as JSON request bodies.
    let json = crate::grpc::is_json(req.headers());
    let mut waf_values: Vec<(String, String)> = Vec::new();
    if let Some(grpc_guard) = api.and_then(|a| a.grpc.as_ref()) {
        let req_path = req.uri().path().to_string();
        let block = grpc_guard.config.mode == crate::api::Mode::Block;
        // In block, every message is judged here, whatever the WAF does.
        let judged_by_waf = judged_by_waf && !block;
        let mut enc_vals = req.headers().get_all("grpc-encoding").iter();
        let unreadable = |message: &str| crate::api::GrpcRefusal {
            rule: "grpc.malformed_frame".into(),
            grpc_status: code::INVALID_ARGUMENT,
            message: message.into(),
            service: None,
            method: None,
        };
        let encoding: Result<Option<String>, crate::api::GrpcRefusal> =
            match (enc_vals.next(), enc_vals.next()) {
                (None, _) => Ok(None),
                (Some(v), None) => match v.to_str() {
                    Ok(s) => Ok(Some(s.trim().to_string())),
                    Err(_) => Err(unreadable("non-ASCII grpc-encoding header")),
                },
                (Some(_), Some(_)) => Err(unreadable("duplicate grpc-encoding headers")),
            };
        let at_head = grpc_guard
            .inspect_path(&req_path)
            .err()
            .or_else(|| encoding.as_ref().err().cloned());
        // Refused at its head and only observed: reported once, and read on
        // only for the WAF, which judges every message.
        let quiet = at_head.is_some();
        if let Some(refusal) = at_head {
            let event = SecurityEvent::new(
                ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                if block { "block" } else { "detect" },
                "api_grpc",
                if block { 403 } else { 0 },
            )
            .rule(&refusal.rule)
            .detail(refusal.message.clone());
            app.security.refused(event, ip, false).await;
            if block {
                log.finish(app, site, 200, None, "rejected:api_grpc");
                return error(refusal.grpc_status, &refusal.message);
            }
        }
        if waf_blocks && encoding.is_err() {
            let head = (req.method().as_str(), req.uri(), req.headers());
            let refusal = messages::unjudged(app, ctx, head, ip).await;
            log.finish(app, site, 200, None, "rejected:waf");
            return error(refusal.grpc_status, &refusal.message);
        }
        let read_on = (!quiet || waf_takes_values).then(|| encoding.unwrap_or(None));
        match read_on {
            None => {}
            Some(enc) => {
                let guard_limits = &grpc_guard.config.limits;
                let max_frame_wire = guard_limits.max_message_bytes.saturating_add(5);
                let max_buf_bytes = guard_limits
                    .max_inspect_bytes
                    .max(max_frame_wire)
                    .min(route.max_body_bytes.max(1024));
                let read_timeout = app
                    .config
                    .timeouts
                    .idle_opt()
                    .unwrap_or(Duration::from_secs(60));
                let Some(mut mem_permit) = app.body_budget.try_reserve(0) else {
                    app.metrics
                        .bulkhead_rejected
                        .with_label_values(&[site.name.as_str(), "memory"])
                        .inc();
                    log.finish(app, site, 200, None, "rejected:memory_budget");
                    return error(
                        code::RESOURCE_EXHAUSTED,
                        "gateway body buffer capacity reached",
                    );
                };
                let (mut parts, body) = req.into_parts();
                use wafi_common::future::StreamExt;
                let mut json_judge = waf
                    .filter(|_| waf_takes_values && json)
                    .map(|(waf, mode)| LaterMessages::new(waf, mode, parts.clone(), peer));
                let mut stream = body.into_data_stream();
                let mut buf = bytes::BytesMut::new();
                let mut verified_frames: std::collections::VecDeque<Bytes> =
                    std::collections::VecDeque::new();
                let mut verified_bytes = 0usize;
                let mut frames_inspected = 0usize;
                let mut fields_decoded = 0usize;
                let mut eof = false;
                let mut passthrough = false;

                // Pre-buffer synchronously until EOF or at least one complete
                // gRPC frame is read (avoiding bidi-stream deadlocks
                // while rejecting malformed/oversized/malicious unary frames
                // before contacting upstream).
                while verified_frames.is_empty() && !eof && !passthrough {
                    match tokio::time::timeout(limits.bound(read_timeout), stream.next()).await {
                        Ok(Some(Ok(chunk))) => {
                            let mut rem: &[u8] = &chunk;
                            while !rem.is_empty() {
                                if passthrough {
                                    verified_frames.push_back(Bytes::copy_from_slice(rem));
                                    break;
                                }
                                if buf.len() < 5 {
                                    let take = (5 - buf.len()).min(rem.len());
                                    let needed = verified_bytes
                                        .saturating_add(buf.len())
                                        .saturating_add(take);
                                    if needed > mem_permit.reserved()
                                        && !mem_permit.try_grow(needed - mem_permit.reserved())
                                    {
                                        app.metrics
                                            .bulkhead_rejected
                                            .with_label_values(&[site.name.as_str(), "memory"])
                                            .inc();
                                        log.finish(app, site, 200, None, "rejected:memory_budget");
                                        return error(
                                            code::RESOURCE_EXHAUSTED,
                                            "gateway body buffer capacity reached",
                                        );
                                    }
                                    buf.extend_from_slice(&rem[..take]);
                                    rem = &rem[take..];
                                    if buf.len() < 5 {
                                        break;
                                    }
                                }
                                let compressed = buf[0];
                                let msg_len =
                                    u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                                let frame_wire = 5usize.saturating_add(msg_len);
                                let hdr_refusal = if compressed > 1 {
                                    Some(crate::api::GrpcRefusal {
                                        rule: "grpc.malformed_frame".into(),
                                        grpc_status: code::INVALID_ARGUMENT,
                                        message: format!(
                                            "invalid gRPC compressed flag {compressed}"
                                        ),
                                        service: None,
                                        method: None,
                                    })
                                } else if msg_len > guard_limits.max_message_bytes
                                    || frame_wire > max_buf_bytes
                                {
                                    Some(crate::api::GrpcRefusal {
                                        rule: "grpc.message_too_large".into(),
                                        grpc_status: code::RESOURCE_EXHAUSTED,
                                        message: format!(
                                            "gRPC frame length {msg_len} exceeds limit {}",
                                            guard_limits.max_message_bytes
                                        ),
                                        service: None,
                                        method: None,
                                    })
                                } else {
                                    None
                                };
                                if let Some(refusal) = hdr_refusal {
                                    let event = SecurityEvent::new(
                                        ctx,
                                        parts.method.as_str(),
                                        &parts.uri,
                                        &parts.headers,
                                        if block { "block" } else { "detect" },
                                        "api_grpc",
                                        if block { 403 } else { 0 },
                                    )
                                    .rule(&refusal.rule)
                                    .detail(refusal.message.clone());
                                    app.security.refused(event, ip, false).await;
                                    if block {
                                        log.finish(app, site, 200, None, "rejected:api_grpc");
                                        return error(refusal.grpc_status, &refusal.message);
                                    }
                                    if waf_blocks {
                                        let head =
                                            (parts.method.as_str(), &parts.uri, &parts.headers);
                                        let refusal = messages::unjudged(app, ctx, head, ip).await;
                                        log.finish(app, site, 200, None, "rejected:waf");
                                        return error(refusal.grpc_status, &refusal.message);
                                    }
                                    passthrough = true;
                                    verified_frames.push_back(buf.split().freeze());
                                    verified_frames.push_back(Bytes::copy_from_slice(rem));
                                    break;
                                }
                                let take = (frame_wire - buf.len()).min(rem.len());
                                let needed = verified_bytes
                                    .saturating_add(buf.len())
                                    .saturating_add(take);
                                if needed > mem_permit.reserved()
                                    && !mem_permit.try_grow(needed - mem_permit.reserved())
                                {
                                    app.metrics
                                        .bulkhead_rejected
                                        .with_label_values(&[site.name.as_str(), "memory"])
                                        .inc();
                                    log.finish(app, site, 200, None, "rejected:memory_budget");
                                    return error(
                                        code::RESOURCE_EXHAUSTED,
                                        "gateway body buffer capacity reached",
                                    );
                                }
                                buf.extend_from_slice(&rem[..take]);
                                rem = &rem[take..];
                                if buf.len() == frame_wire {
                                    let frame = buf.split_to(frame_wire).freeze();
                                    let mut read = None;
                                    let inspected = grpc_guard
                                        .read_frame(
                                            json,
                                            &req_path,
                                            enc.as_deref(),
                                            (compressed, &frame[5..]),
                                            &mut frames_inspected,
                                            &mut fields_decoded,
                                        )
                                        .and_then(|report| {
                                            if judged_by_waf {
                                                read = Some(report);
                                                return Ok(None);
                                            }
                                            // The WAF's other rules read it too.
                                            if waf_takes_values && !json {
                                                read = Some(report.clone());
                                            }
                                            grpc_guard.judge(report).map(|(_, notice)| notice)
                                        });
                                    let (refusal, notice) = match inspected {
                                        Ok(notice) => (notice, true),
                                        Err(refusal) => (Some(refusal), false),
                                    };
                                    if let Some(refusal) = refusal.filter(|_| !quiet) {
                                        // A notice (an incomplete inspection)
                                        // never blocks alone.
                                        let block = block && !notice;
                                        let event = SecurityEvent::new(
                                            ctx,
                                            parts.method.as_str(),
                                            &parts.uri,
                                            &parts.headers,
                                            if block { "block" } else { "detect" },
                                            "api_grpc",
                                            if block { 403 } else { 0 },
                                        )
                                        .rule(&refusal.rule)
                                        .detail(refusal.message.clone());
                                        app.security.refused(event, ip, false).await;
                                        if block {
                                            log.finish(app, site, 200, None, "rejected:api_grpc");
                                            return error(refusal.grpc_status, &refusal.message);
                                        }
                                    }
                                    if let Some(judge) = &mut json_judge {
                                        match grpc_guard
                                            .waf_message(enc.as_deref(), (compressed, &frame[5..]))
                                        {
                                            Some(message) => {
                                                // The head's transaction is
                                                // spent on the first.
                                                parts
                                                    .extensions
                                                    .remove::<crate::edge_guard::WafBodyPending>();
                                                if let Some((tag, denial)) = judge
                                                    .refuses_json(app, ctx, &message, frame.len())
                                                    .await
                                                {
                                                    log.set_waf(tag);
                                                    log.finish(
                                                        app,
                                                        site,
                                                        denial.status,
                                                        None,
                                                        "rejected:waf",
                                                    );
                                                    return error(
                                                        code::PERMISSION_DENIED,
                                                        "request blocked by security policy",
                                                    );
                                                }
                                            }
                                            None if waf_blocks => {
                                                let head = (
                                                    parts.method.as_str(),
                                                    &parts.uri,
                                                    &parts.headers,
                                                );
                                                let refusal =
                                                    messages::unjudged(app, ctx, head, ip).await;
                                                log.finish(app, site, 200, None, "rejected:waf");
                                                return error(
                                                    refusal.grpc_status,
                                                    &refusal.message,
                                                );
                                            }
                                            None => {}
                                        }
                                    } else if waf_takes_values {
                                        match grpc_guard.waf_values(
                                            &req_path,
                                            enc.as_deref(),
                                            (compressed, &frame[5..]),
                                            read,
                                        ) {
                                            Some(values) => waf_values.extend(values),
                                            None if waf_blocks => {
                                                let head = (
                                                    parts.method.as_str(),
                                                    &parts.uri,
                                                    &parts.headers,
                                                );
                                                let refusal =
                                                    messages::unjudged(app, ctx, head, ip).await;
                                                log.finish(app, site, 200, None, "rejected:waf");
                                                return error(
                                                    refusal.grpc_status,
                                                    &refusal.message,
                                                );
                                            }
                                            None => {}
                                        }
                                    }
                                    verified_bytes = verified_bytes.saturating_add(frame.len());
                                    verified_frames.push_back(frame);
                                }
                            }
                        }
                        Ok(None) => {
                            eof = true;
                        }
                        Ok(Some(Err(_))) => {
                            log.finish(app, site, 200, None, "rejected:grpc_body_read_error");
                            return error(
                                code::INVALID_ARGUMENT,
                                "failed to read gRPC request body",
                            );
                        }
                        Err(_) => {
                            log.finish(app, site, 200, None, "rejected:grpc_body_timeout");
                            return error(code::DEADLINE_EXCEEDED, "gRPC request body timed out");
                        }
                    }
                }

                let rebuilt = if eof {
                    if !buf.is_empty() && !passthrough {
                        let refusal = crate::api::GrpcRefusal {
                            rule: "grpc.malformed_frame".into(),
                            grpc_status: code::INVALID_ARGUMENT,
                            message: format!(
                                "truncated gRPC frame on EOF ({} trailing bytes)",
                                buf.len()
                            ),
                            service: None,
                            method: None,
                        };
                        let event = SecurityEvent::new(
                            ctx,
                            parts.method.as_str(),
                            &parts.uri,
                            &parts.headers,
                            if block { "block" } else { "detect" },
                            "api_grpc",
                            if block { 403 } else { 0 },
                        )
                        .rule(&refusal.rule)
                        .detail(refusal.message.clone());
                        app.security.refused(event, ip, false).await;
                        if block {
                            log.finish(app, site, 200, None, "rejected:api_grpc");
                            return error(refusal.grpc_status, &refusal.message);
                        }
                        if waf_blocks {
                            let head = (parts.method.as_str(), &parts.uri, &parts.headers);
                            let refusal = messages::unjudged(app, ctx, head, ip).await;
                            log.finish(app, site, 200, None, "rejected:waf");
                            return error(refusal.grpc_status, &refusal.message);
                        }
                        verified_frames.push_back(buf.split().freeze());
                    }
                    if verified_frames.is_empty() {
                        Body::empty()
                    } else if verified_frames.len() == 1 {
                        Body::from(verified_frames.pop_front().unwrap())
                    } else {
                        let mut combined = bytes::BytesMut::with_capacity(verified_bytes);
                        for f in verified_frames {
                            combined.extend_from_slice(&f);
                        }
                        Body::from(combined.freeze())
                    }
                } else {
                    struct GrpcStreamState<S> {
                        app: Arc<App>,
                        api: Option<Arc<crate::api::SiteApi>>,
                        ctx: RequestContext,
                        method: String,
                        uri: wafi_http_types::Uri,
                        headers: wafi_http_types::HeaderMap,
                        ip: IpAddr,
                        req_path: String,
                        grpc_encoding: Option<String>,
                        block: bool,
                        quiet: bool,
                        waf_blocks: bool,
                        max_buf_bytes: usize,
                        frames_inspected: usize,
                        fields_decoded: usize,
                        mem_permit: crate::bulkhead::MemoryPermit,
                        later: Option<LaterMessages>,
                        pending: std::collections::VecDeque<Bytes>,
                        buf: bytes::BytesMut,
                        stream: S,
                        json: bool,
                        passthrough: bool,
                        done: bool,
                        streaming_refusal: Arc<std::sync::Mutex<Option<crate::api::GrpcRefusal>>>,
                    }
                    /// What the stream of checked frames yields next.
                    type Next<S> = (Result<Bytes, wafi_http::Error>, GrpcStreamState<S>);
                    impl<S> GrpcStreamState<S> {
                        /// End the call with `refusal`.
                        fn refuse(mut self, refusal: crate::api::GrpcRefusal) -> Next<S> {
                            let message = refusal.message.clone();
                            *self.streaming_refusal.lock().unwrap() = Some(refusal);
                            self.done = true;
                            let error = std::io::Error::other(message);
                            (Err(wafi_http::Error::new(error)), self)
                        }

                        async fn refuse_unjudged(self) -> Next<S> {
                            let head = (self.method.as_str(), &self.uri, &self.headers);
                            let refusal =
                                messages::unjudged(&self.app, &self.ctx, head, self.ip).await;
                            self.refuse(refusal)
                        }
                    }
                    let later = json_judge.or_else(|| {
                        waf.filter(|_| waf_takes_values).map(|(waf, mode)| {
                            let mut head = parts.clone();
                            // The first messages' body phase goes on with the
                            // head's transaction; each later one starts its
                            // own.
                            head.extensions.remove::<crate::waf::PendingHead>();
                            LaterMessages::new(waf, mode, head, peer)
                        })
                    });
                    let state = GrpcStreamState {
                        app: Arc::clone(app),
                        api: api.cloned(),
                        ctx: ctx.clone(),
                        method: parts.method.as_str().to_string(),
                        uri: parts.uri.clone(),
                        headers: parts.headers.clone(),
                        ip,
                        req_path,
                        grpc_encoding: enc,
                        block,
                        max_buf_bytes,
                        frames_inspected,
                        fields_decoded,
                        mem_permit,
                        later,
                        pending: verified_frames,
                        buf,
                        stream,
                        json,
                        passthrough,
                        quiet,
                        waf_blocks,
                        done: false,
                        streaming_refusal: Arc::clone(&streaming_refusal),
                    };
                    let checked_stream = wafi_common::future::stream::unfold(
                        state,
                        |mut st| async move {
                            loop {
                                if let Some(chunk) = st.pending.pop_front() {
                                    let queued: usize = st.pending.iter().map(Bytes::len).sum();
                                    st.mem_permit.shrink_to(queued.saturating_add(st.buf.len()));
                                    return Some((Ok::<Bytes, wafi_http::Error>(chunk), st));
                                }
                                if st.done {
                                    return None;
                                }
                                if st.passthrough {
                                    return match st.stream.next().await {
                                        Some(Ok(c)) => Some((Ok(c), st)),
                                        Some(Err(e)) => {
                                            st.done = true;
                                            Some((Err(e), st))
                                        }
                                        None => None,
                                    };
                                }
                                match st.stream.next().await {
                                    Some(Ok(chunk)) => {
                                        let Some(guard) =
                                            st.api.as_ref().and_then(|a| a.grpc.as_ref())
                                        else {
                                            st.passthrough = true;
                                            st.pending.push_back(chunk);
                                            continue;
                                        };
                                        let max_msg = guard.config.limits.max_message_bytes;
                                        let mut rem: &[u8] = &chunk;
                                        while !rem.is_empty() {
                                            if st.passthrough {
                                                st.pending.push_back(Bytes::copy_from_slice(rem));
                                                break;
                                            }
                                            if st.buf.len() < 5 {
                                                let take = (5 - st.buf.len()).min(rem.len());
                                                let queued: usize =
                                                    st.pending.iter().map(Bytes::len).sum();
                                                let needed = queued
                                                    .saturating_add(st.buf.len())
                                                    .saturating_add(take);
                                                if needed > st.mem_permit.reserved()
                                                    && !st
                                                        .mem_permit
                                                        .try_grow(needed - st.mem_permit.reserved())
                                                {
                                                    let refusal = crate::api::GrpcRefusal {
                                                        rule: "grpc.memory_budget".into(),
                                                        grpc_status: code::RESOURCE_EXHAUSTED,
                                                        message:
                                                            "gateway body buffer capacity reached"
                                                                .into(),
                                                        service: None,
                                                        method: None,
                                                    };
                                                    let msg = refusal.message.clone();
                                                    *st.streaming_refusal.lock().unwrap() =
                                                        Some(refusal);
                                                    st.done = true;
                                                    return Some((
                                                        Err(wafi_http::Error::new(
                                                            std::io::Error::other(msg),
                                                        )),
                                                        st,
                                                    ));
                                                }
                                                st.buf.extend_from_slice(&rem[..take]);
                                                rem = &rem[take..];
                                                if st.buf.len() < 5 {
                                                    break;
                                                }
                                            }
                                            let compressed = st.buf[0];
                                            let msg_len = u32::from_be_bytes([
                                                st.buf[1], st.buf[2], st.buf[3], st.buf[4],
                                            ])
                                                as usize;
                                            let frame_wire = 5usize.saturating_add(msg_len);
                                            let hdr_refusal = if compressed > 1 {
                                                Some(crate::api::GrpcRefusal {
                                                    rule: "grpc.malformed_frame".into(),
                                                    grpc_status: code::INVALID_ARGUMENT,
                                                    message: format!(
                                                        "invalid gRPC compressed flag {compressed}"
                                                    ),
                                                    service: None,
                                                    method: None,
                                                })
                                            } else if msg_len > max_msg
                                                || frame_wire > st.max_buf_bytes
                                            {
                                                Some(crate::api::GrpcRefusal {
                                                    rule: "grpc.message_too_large".into(),
                                                    grpc_status: code::RESOURCE_EXHAUSTED,
                                                    message: format!(
                                                        "gRPC frame length {msg_len} exceeds limit {max_msg}"
                                                    ),
                                                    service: None,
                                                    method: None,
                                                })
                                            } else {
                                                None
                                            };
                                            if let Some(refusal) = hdr_refusal {
                                                let event = SecurityEvent::new(
                                                    &st.ctx,
                                                    &st.method,
                                                    &st.uri,
                                                    &st.headers,
                                                    if st.block { "block" } else { "detect" },
                                                    "api_grpc",
                                                    if st.block { 403 } else { 0 },
                                                )
                                                .rule(&refusal.rule)
                                                .detail(refusal.message.clone());
                                                st.app.security.refused(event, st.ip, false).await;
                                                if st.block {
                                                    let msg = refusal.message.clone();
                                                    *st.streaming_refusal.lock().unwrap() =
                                                        Some(refusal);
                                                    st.done = true;
                                                    return Some((
                                                        Err(wafi_http::Error::new(
                                                            std::io::Error::other(msg),
                                                        )),
                                                        st,
                                                    ));
                                                }
                                                if st.waf_blocks {
                                                    return Some(st.refuse_unjudged().await);
                                                }
                                                st.passthrough = true;
                                                st.pending.push_back(st.buf.split().freeze());
                                                st.pending.push_back(Bytes::copy_from_slice(rem));
                                                break;
                                            }
                                            let take = (frame_wire - st.buf.len()).min(rem.len());
                                            let queued: usize =
                                                st.pending.iter().map(Bytes::len).sum();
                                            let needed = queued
                                                .saturating_add(st.buf.len())
                                                .saturating_add(take);
                                            if needed > st.mem_permit.reserved()
                                                && !st
                                                    .mem_permit
                                                    .try_grow(needed - st.mem_permit.reserved())
                                            {
                                                let refusal = crate::api::GrpcRefusal {
                                                    rule: "grpc.memory_budget".into(),
                                                    grpc_status: code::RESOURCE_EXHAUSTED,
                                                    message: "gateway body buffer capacity reached"
                                                        .into(),
                                                    service: None,
                                                    method: None,
                                                };
                                                let msg = refusal.message.clone();
                                                *st.streaming_refusal.lock().unwrap() =
                                                    Some(refusal);
                                                st.done = true;
                                                return Some((
                                                    Err(wafi_http::Error::new(
                                                        std::io::Error::other(msg),
                                                    )),
                                                    st,
                                                ));
                                            }
                                            st.buf.extend_from_slice(&rem[..take]);
                                            rem = &rem[take..];
                                            if st.buf.len() == frame_wire {
                                                let frame = st.buf.split_to(frame_wire).freeze();
                                                // The guard's reading, for the
                                                // WAF's rules too.
                                                let mut read = None;
                                                let judged = guard
                                                    .read_frame(
                                                        st.json,
                                                        &st.req_path,
                                                        st.grpc_encoding.as_deref(),
                                                        (compressed, &frame[5..]),
                                                        &mut st.frames_inspected,
                                                        &mut st.fields_decoded,
                                                    )
                                                    .and_then(|report| {
                                                        if st.later.is_some() && !st.json {
                                                            read = Some(report.clone());
                                                        }
                                                        guard.judge(report)
                                                    });
                                                let (refusal, notice) = match judged {
                                                    Ok((_, notice)) => (notice, true),
                                                    Err(refusal) => (Some(refusal), false),
                                                };
                                                if let Some(refusal) = refusal.filter(|_| !st.quiet)
                                                {
                                                    // A notice (an incomplete
                                                    // inspection) never blocks alone.
                                                    let block = st.block && !notice;
                                                    let event = SecurityEvent::new(
                                                        &st.ctx,
                                                        &st.method,
                                                        &st.uri,
                                                        &st.headers,
                                                        if block { "block" } else { "detect" },
                                                        "api_grpc",
                                                        if block { 403 } else { 0 },
                                                    )
                                                    .rule(&refusal.rule)
                                                    .detail(refusal.message.clone());
                                                    st.app
                                                        .security
                                                        .refused(event, st.ip, false)
                                                        .await;
                                                    if block {
                                                        let msg = refusal.message.clone();
                                                        *st.streaming_refusal.lock().unwrap() =
                                                            Some(refusal);
                                                        st.done = true;
                                                        return Some((
                                                            Err(wafi_http::Error::new(
                                                                std::io::Error::other(msg),
                                                            )),
                                                            st,
                                                        ));
                                                    }
                                                }
                                                if let Some(later) = &mut st.later
                                                    && st.json
                                                {
                                                    let message = guard.waf_message(
                                                        st.grpc_encoding.as_deref(),
                                                        (compressed, &frame[5..]),
                                                    );
                                                    let Some(message) = message else {
                                                        if st.waf_blocks {
                                                            return Some(
                                                                st.refuse_unjudged().await,
                                                            );
                                                        }
                                                        st.pending.push_back(frame);
                                                        continue;
                                                    };
                                                    let refused = later
                                                        .refuses_json(
                                                            &st.app,
                                                            &st.ctx,
                                                            &message,
                                                            frame.len(),
                                                        )
                                                        .await;
                                                    if refused.is_some() {
                                                        return Some(st.refuse(messages::refusal(
                                                            "request blocked by security policy",
                                                        )));
                                                    }
                                                } else if let Some(later) = &mut st.later {
                                                    let Some(values) = guard.waf_values(
                                                        &st.req_path,
                                                        st.grpc_encoding.as_deref(),
                                                        (compressed, &frame[5..]),
                                                        read,
                                                    ) else {
                                                        if st.waf_blocks {
                                                            return Some(
                                                                st.refuse_unjudged().await,
                                                            );
                                                        }
                                                        st.pending.push_back(frame);
                                                        continue;
                                                    };
                                                    if later
                                                        .refuses(
                                                            &st.app,
                                                            &st.ctx,
                                                            values,
                                                            frame.len(),
                                                        )
                                                        .await
                                                    {
                                                        return Some(st.refuse(messages::refusal(
                                                            "request blocked by security policy",
                                                        )));
                                                    }
                                                }
                                                st.pending.push_back(frame);
                                            }
                                        }
                                    }
                                    Some(Err(e)) => {
                                        st.done = true;
                                        return Some((Err(e), st));
                                    }
                                    None => {
                                        st.done = true;
                                        if !st.buf.is_empty() {
                                            let refusal = crate::api::GrpcRefusal {
                                                rule: "grpc.malformed_frame".into(),
                                                grpc_status: code::INVALID_ARGUMENT,
                                                message: format!(
                                                    "truncated gRPC frame on EOF ({} trailing bytes)",
                                                    st.buf.len()
                                                ),
                                                service: None,
                                                method: None,
                                            };
                                            let event = SecurityEvent::new(
                                                &st.ctx,
                                                &st.method,
                                                &st.uri,
                                                &st.headers,
                                                if st.block { "block" } else { "detect" },
                                                "api_grpc",
                                                if st.block { 403 } else { 0 },
                                            )
                                            .rule(&refusal.rule)
                                            .detail(refusal.message.clone());
                                            st.app.security.refused(event, st.ip, false).await;
                                            if st.block {
                                                let msg = refusal.message.clone();
                                                *st.streaming_refusal.lock().unwrap() =
                                                    Some(refusal);
                                                return Some((
                                                    Err(wafi_http::Error::new(
                                                        std::io::Error::other(msg),
                                                    )),
                                                    st,
                                                ));
                                            }
                                            if st.waf_blocks {
                                                return Some(st.refuse_unjudged().await);
                                            }
                                            return Some((Ok(st.buf.split().freeze()), st));
                                        }
                                        return None;
                                    }
                                }
                            }
                        },
                    );
                    Body::from_stream(checked_stream)
                };
                req = Request::from_parts(parts, rebuilt);
            }
        }
    }
    // The WAF's body phase the edge guard left pending: the binary
    // Protobuf body is not read; the first frames' text fields are
    // (`GRPC_FIELDS`).
    if let Some((waf, mode)) = waf
        && req
            .extensions_mut()
            .remove::<crate::edge_guard::WafBodyPending>()
            .is_some()
    {
        let values: Option<crate::waf::ProtocolValues> =
            (!waf_values.is_empty()).then(|| waf_values.into());
        let (parts, body) = req.into_parts();
        if let Some((tag, denial)) = Box::pin(body_phase(
            app,
            ctx,
            waf,
            mode,
            &parts,
            peer,
            (b"", values.as_ref()),
        ))
        .await
        {
            let mut log = log;
            log.set_waf(tag);
            log.finish(app, site, denial.status, None, "rejected:waf");
            return error(
                code::PERMISSION_DENIED,
                "request blocked by security policy",
            );
        }
        req = Request::from_parts(parts, body);
    }
    let mut route_permit = match &route.bulkhead {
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
                log.finish(app, site, 200, None, "rejected:bulkhead");
                return error(
                    code::RESOURCE_EXHAUSTED,
                    "upstream concurrency limit reached",
                );
            }
        },
        None => None,
    };
    if limits.expired() {
        log.finish(app, site, 200, None, "rejected:deadline");
        return error(code::DEADLINE_EXCEEDED, "deadline exceeded");
    }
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
            log.finish(app, site, 200, None, "rejected:no_upstream");
            return error(code::UNAVAILABLE, "no upstream");
        }
        Err(Unclaimed::HalfOpen(upstream)) => {
            log.finish(app, site, 200, Some(&upstream.base), "rejected:half_open");
            return error(code::UNAVAILABLE, "upstream circuit half-open");
        }
        Err(Unclaimed::Saturated { upstream, .. }) => {
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "upstream"])
                .inc();
            let base = Some(upstream.base.as_str());
            log.finish(app, site, 200, base, "rejected:upstream_bulkhead");
            return error(
                code::RESOURCE_EXHAUSTED,
                "upstream concurrency limit reached",
            );
        }
    };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let mut headers = upstream_headers(app, req.headers(), ip, host, false);
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(app, site, route, ctx, host, &parts, &mut headers);
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(app, site, route, ("POST", &url), &mut headers).await {
        log.finish(app, site, 200, None, "upstream_auth_unavailable");
        return error(code::UNAVAILABLE, "upstream credentials unavailable");
    }
    sign_origin(site, &mut headers, "POST", &url);
    let tls = route.tls.as_ref().map(|t| t.current());
    let client = tls.as_ref().map_or(&app.grpc, |tls| &tls.grpc);
    let span = client_span(
        app,
        req.extensions().get::<crate::trace::TraceContext>(),
        "POST",
        &url,
        &mut headers,
    );
    let in_flight = crate::balance::InFlight::new(upstream);
    // What the guard or the WAF refuses once the answer has begun.
    let refused = Arc::clone(&streaming_refusal);
    let refused = move || {
        let refusal = refused.lock().unwrap().take();
        refusal.map(|r| (r.grpc_status, r.message))
    };
    let sent = forward(
        client,
        &url,
        upstream.address(),
        req,
        headers,
        route.max_body_bytes,
        limits,
        refused,
    )
    .await;
    if let Some((tracer, span)) = span {
        tracer.finish_client(span, sent.as_ref().ok().map(|r| r.status().as_u16()), 0);
    }
    match sent {
        Ok(response) => {
            upstream.record_success(observed_gen, None, route.circuit.slow_start_ms);
            if let Some(p) = route_permit.as_mut() {
                p.record_completion();
            }
            if let Some(credentials) = &route.auth {
                // A refusal in gRPC's form counts as a 401. A call cannot
                // be sent again (its messages stream); a nonce asked for
                // is used from the next call on.
                let refused = response
                    .headers()
                    .get("grpc-status")
                    .is_some_and(|s| s.as_bytes() == b"16");
                let status = if refused {
                    StatusCode::UNAUTHORIZED
                } else {
                    response.status()
                };
                credentials.answered(&url, status, response.headers());
            }
            log.finish(
                app,
                site,
                response.status().as_u16(),
                Some(&upstream.base),
                "completed",
            );
            let (parts, body) = response.into_parts();
            Response::from_parts(
                parts,
                Body::new(Held {
                    inner: body,
                    _held: (in_flight, route_permit, upstream_permit),
                }),
            )
        }
        Err((status, message, upstream_failed)) => {
            if let Some(refusal) = streaming_refusal.lock().unwrap().take() {
                let outcome = match refusal.rule.as_str() {
                    WAF_RULE => "rejected:waf",
                    _ => "rejected:api_grpc",
                };
                log.finish(app, site, 200, Some(&upstream.base), outcome);
                return error(refusal.grpc_status, &refusal.message);
            }
            if upstream_failed {
                upstream.record_failure(&route.circuit, &route.upstreams.load(), false);
            }
            tracing::warn!(site = %site.name, upstream = %upstream.base, %message, "gRPC call failed");
            log.finish(app, site, 200, Some(&upstream.base), "upstream_error");
            error(status, &message)
        }
    }
}
