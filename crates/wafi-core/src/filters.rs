//! Runs a site's filters (plugins) around it: request filters in order
//! before the site, response filters in reverse order after it (also for a
//! response a request filter gave itself, by it and those before it),
//! response bodies chunk by chunk as they stream and their trailers after
//! them. Request trailers are neither shown to filters nor passed on. A
//! filter that fails stops the request (fail closed): a plugin may be a
//! security control.
//!
//! Filters run after the WAF has judged the request's head, so what they
//! change in it is judged again: by the WAF's body phase when that is still
//! to come, here otherwise.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::{IntoResponse, Response};
use wafi_http_types::body::Frame;
use wafi_http_types::body::util::{BodyExt, StreamBody};
use wafi_http_types::request::Parts;
use wafi_http_types::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};

use crate::App;
use crate::api::ApiOperation;
use crate::bulkhead::BodyReadError;
use crate::edge_guard::{WafBodyPending, WafDetected};
use crate::ext::{Filter, FilterContext, Principal, SiteHandler};
use crate::mode::Mode;
use crate::scope::ScopeKey;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::Site;
use crate::waf::{RequestHead, Waf, WafWireHeaders};

pub async fn run<F, Fut>(
    app: &Arc<App>,
    site: &Site,
    filters: &[Arc<dyn Filter>],
    peer: SocketAddr,
    req: Request,
    handler: Option<&dyn SiteHandler>,
    serve: F,
) -> Response
where
    F: FnOnce(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    let ctx = crate::edge_guard::context(app, peer, &req);
    let route = crate::sites::route_of(site, &req);
    let limit = site.body_limit(route);
    let filter_ctx = FilterContext {
        request_id: ctx.request_id.clone(),
        client: SocketAddr::new(ctx.ip, peer.port()),
        site: site.name.clone(),
        principal: req.extensions().get::<Principal>().map(|p| p.id.clone()),
        max_body_bytes: limit,
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
    };
    let mut streams = Vec::with_capacity(filters.len());
    for filter in filters {
        match filter.begin(&filter_ctx) {
            Ok(stream) => streams.push(stream),
            Err(e) => return failed(filter.name(), &ctx.request_id, e),
        }
    }

    // Request phase.
    let (mut parts, mut body) = req.into_parts();
    let has_body = crate::edge_guard::declares_body(&parts.headers, &body);
    let wants_body = filters.iter().any(|f| f.wants_request_body());
    // Held until the request is served.
    let mut _body_memory = None;
    let mut buffered = if wants_body {
        let body = std::mem::take(&mut body);
        let wait = Duration::from_millis(app.config.edge.body_read_timeout_ms);
        let read = app.body_budget.read_body(body, limit);
        match tokio::time::timeout(wait, read).await {
            Ok(Ok((bytes, permit))) => {
                _body_memory = Some(permit);
                Some(bytes)
            }
            // The client's doing, and nothing the security layer refused.
            Ok(Err(BodyReadError::Broken)) => {
                return (StatusCode::BAD_REQUEST, "failed to read request body").into_response();
            }
            Ok(Err(BodyReadError::TooLarge)) => {
                let method = parts.method.as_str();
                let event = SecurityEvent::body_limit(
                    &ctx,
                    method,
                    &parts.uri,
                    &parts.headers,
                    site.scope_of(route),
                    limit,
                );
                app.security.refused(event, ctx.ip, false).await;
                return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
            }
            Ok(Err(BodyReadError::Budget)) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                return crate::refusal::mark_failure(
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [(header::RETRY_AFTER, "1")],
                        "gateway body buffer capacity reached",
                    )
                        .into_response(),
                );
            }
            Err(_) => {
                return (
                    StatusCode::REQUEST_TIMEOUT,
                    "request body was not received in time",
                )
                    .into_response();
            }
        }
    } else {
        None
    };
    let mut body = Some(body);
    parts
        .extensions
        .insert(crate::ext::RequestHasBody(has_body));
    let watched = Watched::of(app, &ctx, &parts);
    for (i, filter) in filters.iter().enumerate() {
        let stream = &mut streams[i];
        let view = if filter.wants_request_body() {
            buffered.as_mut()
        } else {
            None
        };
        match stream.request(&mut parts, view).await {
            Ok(None) => {}
            Ok(Some(response)) => {
                let read = buffered.as_deref().unwrap_or_default();
                let req = Request::from_parts(parts, Body::empty());
                if let Err(refusal) =
                    crate::edge_guard::judge_unread(app, handler, &ctx, peer, req, read).await
                {
                    return refusal;
                }
                // As Envoy runs its encoder filters on a local reply.
                streams.truncate(i + 1);
                return respond(&filters[..=i], streams, ctx.request_id, response).await;
            }
            Err(e) => return failed(filter.name(), &ctx.request_id, e),
        }
    }
    parts.extensions.remove::<crate::ext::RequestHasBody>();
    if let Some(watched) = watched
        && let Some(refusal) = watched
            .recheck(app, &ctx, peer, &mut parts, buffered.as_deref(), handler)
            .await
    {
        return refusal;
    }
    let body = match buffered {
        Some(bytes) => {
            set_length(&mut parts.headers, bytes.len());
            Body::from(bytes)
        }
        // No filter sees request trailers, so none go on.
        None => body
            .take()
            .unwrap_or_default()
            .map_trailers(HeaderMap::clear),
    };

    let response = serve(Request::from_parts(parts, body)).await;
    respond(filters, streams, ctx.request_id, response).await
}

/// The response phase, innermost filter first: status and headers now, the
/// body and trailers as they stream. `streams` are `filters`' views.
async fn respond(
    filters: &[Arc<dyn Filter>],
    mut streams: Vec<Box<dyn crate::ext::FilterStream>>,
    request_id: String,
    response: Response,
) -> Response {
    let (mut parts, body) = response.into_parts();
    for (filter, stream) in filters.iter().zip(streams.iter_mut()).rev() {
        match stream.response(&mut parts).await {
            Ok(None) => {}
            Ok(Some(response)) => return response,
            Err(e) => return failed(filter.name(), &request_id, e),
        }
    }
    let wants: Vec<bool> = filters.iter().map(|f| f.wants_response_body()).collect();
    if !wants.iter().any(|w| *w) {
        return Response::from_parts(parts, body);
    }
    // Filters may change the body's length.
    parts.headers.remove(header::CONTENT_LENGTH);
    let names: Vec<String> = filters.iter().map(|f| f.name().to_string()).collect();
    let state = BodyState {
        inner: body,
        trailers: None,
        streams: streams
            .into_iter()
            .zip(wants)
            .zip(names)
            .map(|((s, w), n)| (s, w, n))
            .collect(),
        request_id,
        done: false,
    };
    let frames = wafi_common::future::stream::unfold(state, next_frame);
    Response::from_parts(parts, Body::new(StreamBody::new(frames)))
}

/// A response body on its way through the filters. Dropped (and the
/// filters' views of the request with it) when the body ends.
struct BodyState {
    inner: Body,
    /// The trailer section, sent after the last data.
    trailers: Option<HeaderMap>,
    streams: Vec<(Box<dyn crate::ext::FilterStream>, bool, String)>,
    request_id: String,
    done: bool,
}

type NextFrame = Option<(Result<Frame<Bytes>, std::io::Error>, BodyState)>;

async fn next_frame(mut st: BodyState) -> NextFrame {
    if st.done {
        return None;
    }
    if st.trailers.is_some() {
        return st.trailer_frame().await;
    }
    loop {
        let (chunk, end) = match st.inner.frame().await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => (data, false),
                // The trailer section ends the body.
                Err(frame) => {
                    st.trailers = frame.into_trailers().ok();
                    (Bytes::new(), true)
                }
            },
            Some(Err(e)) => {
                st.done = true;
                return Some((Err(std::io::Error::other(e)), st));
            }
            None => (Bytes::new(), true),
        };
        let mut data = chunk;
        for (stream, wants, name) in st.streams.iter_mut().rev() {
            if !*wants {
                continue;
            }
            match stream.response_body(data, end).await {
                Ok(out) => data = out,
                Err(e) => {
                    tracing::error!(filter = %name, request_id = %st.request_id, error = %format!("{e:#}"), "filter failed; response aborted");
                    st.done = true;
                    return Some((Err(std::io::Error::other(e.to_string())), st));
                }
            }
        }
        if end && data.is_empty() {
            if st.trailers.is_some() {
                return st.trailer_frame().await;
            }
            return None;
        }
        if !data.is_empty() {
            st.done = end && st.trailers.is_none();
            return Some((Ok(Frame::data(data)), st));
        }
    }
}
impl BodyState {
    /// The trailers held back, through the filters, innermost first.
    async fn trailer_frame(mut self) -> NextFrame {
        self.done = true;
        let mut trailers = self.trailers.take()?;
        for (stream, wants, name) in self.streams.iter_mut().rev() {
            if *wants && let Err(e) = stream.response_trailers(&mut trailers).await {
                tracing::error!(filter = %name, request_id = %self.request_id, error = %format!("{e:#}"), "filter failed; response aborted");
                return Some((Err(std::io::Error::other(e.to_string())), self));
            }
        }
        Some((Ok(Frame::trailers(trailers)), self))
    }
}

/// The head the WAF passed, kept to see what the filters make of it.
struct Watched {
    waf: Arc<Waf>,
    mode: Mode,
    scope: Option<ScopeKey>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
}

impl Watched {
    /// None when the WAF does not inspect this request.
    fn of(app: &App, ctx: &RequestContext, parts: &Parts) -> Option<Self> {
        if ctx.skip_waf {
            return None;
        }
        let waf = app.waf()?;
        let scope = parts.extensions.get::<ScopeKey>().cloned();
        let mode = app.security.policy.load().waf_mode(scope.as_ref());
        (mode != Mode::Off).then(|| Self {
            waf,
            mode,
            scope,
            method: parts.method.clone(),
            uri: parts.uri.clone(),
            headers: parts.headers.clone(),
        })
    }

    /// The refusal of a request the filters changed into one the WAF
    /// blocks. `body` is the one the filters saw, as they left it.
    async fn recheck(
        self,
        app: &Arc<App>,
        ctx: &RequestContext,
        peer: SocketAddr,
        parts: &mut Parts,
        body: Option<&[u8]>,
        handler: Option<&dyn SiteHandler>,
    ) -> Option<Response> {
        let changed = changed_headers(
            &self.headers,
            &parts.headers,
            parts.uri.authority().map(|a| a.as_str()),
        );
        // A body phase to come reads the request as it is then, but for the
        // headers it keeps from the wire: those take the filters' changes.
        if parts.extensions.get::<WafBodyPending>().is_some() {
            if let Some(WafWireHeaders(wire)) = parts.extensions.get_mut::<WafWireHeaders>() {
                for name in &changed {
                    wire.remove(name);
                    for value in parts.headers.get_all(name) {
                        wire.append(name.clone(), value.clone());
                    }
                }
            }
            return None;
        }
        // Otherwise the WAF judged the request whole: judge it again if it
        // is another one now (a filter may give a bodyless request a body).
        let body = body.unwrap_or_default();
        if changed.is_empty()
            && body.is_empty()
            && self.method == parts.method
            && self.uri == parts.uri
        {
            return None;
        }
        let kinds: Vec<(String, String)> = parts
            .extensions
            .get::<ApiOperation>()
            .and_then(ApiOperation::kinds_value)
            .into_iter()
            .collect();
        let head = RequestHead {
            method: parts.method.as_str(),
            uri: parts.uri.path_and_query().map_or("/", |p| p.as_str()),
            version: crate::edge_guard::http_version(parts.version),
            headers: &parts.headers,
            authority: parts.uri.authority().map(|a| a.as_str()),
            peer: SocketAddr::new(ctx.ip, peer.port()),
            scope: self.scope.as_ref(),
        };
        let verdict = self.waf.check_body_with(&head, body, &kinds)?;
        let (tag, denial) = Box::pin(crate::edge_guard::waf_verdict(
            app,
            ctx,
            (self.mode, self.scope.as_ref()),
            &verdict,
            (parts.method.as_str(), &parts.uri, &parts.headers),
            "waf",
        ))
        .await;
        match denial {
            Some(denial) => {
                let head = (&parts.uri, &parts.headers);
                Some(crate::edge_guard::waf_refusal(
                    app, ctx, head, &denial, handler,
                ))
            }
            None => {
                parts.extensions.insert(WafDetected(tag));
                None
            }
        }
    }
}

/// The names whose values differ. A `Host` made from `:authority` (which the
/// WAF is given as it is) is no change.
fn changed_headers(
    before: &HeaderMap,
    after: &HeaderMap,
    authority: Option<&str>,
) -> Vec<HeaderName> {
    if before == after {
        return Vec::new();
    }
    let made_host = |name: &HeaderName| {
        *name == header::HOST
            && !before.contains_key(name)
            && after
                .get_all(name)
                .iter()
                .map(HeaderValue::as_bytes)
                .eq(authority.map(str::as_bytes))
    };
    before
        .keys()
        .chain(after.keys().filter(|name| !before.contains_key(*name)))
        .filter(|name| before.get_all(*name) != after.get_all(*name) && !made_host(name))
        .cloned()
        .collect()
}

fn set_length(headers: &mut wafi_http_types::HeaderMap, len: usize) {
    headers.remove(header::TRANSFER_ENCODING);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
}

fn failed(filter: &str, request_id: &str, error: anyhow::Error) -> Response {
    tracing::error!(%filter, %request_id, error = %format!("{error:#}"), "filter failed; request stopped");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "request could not be processed",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (HeaderName::from_static(k), HeaderValue::from_static(v)))
            .collect()
    }

    #[test]
    fn changed_headers_are_those_the_waf_has_not_seen() {
        let before = headers(&[("a", "1"), ("b", "2"), ("c", "3")]);
        let after = headers(&[("c", "3"), ("a", "9"), ("d", "4")]);
        let mut names: Vec<_> = changed_headers(&before, &after, None)
            .iter()
            .map(|n| n.as_str().to_string())
            .collect();
        names.sort();
        assert_eq!(names, ["a", "b", "d"]);
        assert!(changed_headers(&before, &before, None).is_empty());
        // The Host made from `:authority` is not a change; another one is.
        let bare = headers(&[]);
        assert!(changed_headers(&bare, &headers(&[("host", "a.test")]), Some("a.test")).is_empty());
        assert_eq!(
            changed_headers(&bare, &headers(&[("host", "b.test")]), Some("a.test")).len(),
            1
        );
        assert_eq!(
            changed_headers(&bare, &headers(&[("host", "a.test")]), None).len(),
            1
        );
    }
}
