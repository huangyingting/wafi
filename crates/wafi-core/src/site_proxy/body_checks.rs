//! The checks of a request body (the WAF's body phase, the antivirus, the
//! API description), its decoding, and where the WAF's inspection runs.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use wafi_http::router::Response;
use wafi_http_types::{HeaderMap, StatusCode, header};

use super::{Logged, shed_503, status};
use crate::App;
use crate::scope::ScopeKey;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::Site;
use crate::waf::{Mode, RequestHead};

/// What a gRPC call's messages were already reported for, shared by their
/// body phases: a verdict with the same rules again, that refuses nothing, is
/// not reported again.
#[derive(Clone, Default)]
pub(super) struct Reported(Arc<Mutex<BTreeSet<String>>>);

/// The most verdicts reported for one call.
const MAX_REPORTS: usize = 64;

impl Reported {
    /// Note a verdict by its rules; whether it is not to be reported.
    fn repeats(&self, rules: &[String]) -> bool {
        let mut seen = self.0.lock().unwrap_or_else(|p| p.into_inner());
        seen.len() >= MAX_REPORTS || !seen.insert(rules.join(","))
    }
}

/// The WAF's body phase (with every earlier phase) for a request: the
/// denial, when it is refused.
pub(crate) async fn body_phase(
    app: &Arc<App>,
    ctx: &crate::security::RequestContext,
    waf: &Arc<crate::waf::Waf>,
    mode: Mode,
    parts: &wafi_http_types::request::Parts,
    peer: SocketAddr,
    (bytes, values): (&[u8], Option<&crate::waf::ProtocolValues>),
) -> Option<(String, crate::security::Denial)> {
    let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let waf_req_headers = crate::waf::wire_headers(&parts.headers, &parts.extensions);
    let scope = parts.extensions.get::<ScopeKey>();
    let head = RequestHead {
        method: parts.method.as_str(),
        uri,
        version: crate::edge_guard::http_version(parts.version),
        headers: waf_req_headers,
        authority: parts.uri.authority().map(|a| a.as_str()),
        peer: SocketAddr::new(ctx.ip, peer.port()),
        scope,
    };
    let pending = parts.extensions.get::<crate::waf::PendingHead>();
    // And the API operation's declared field kinds (`api::kinds`).
    let with_kinds: crate::waf::ProtocolValues;
    let values = match parts
        .extensions
        .get::<crate::api::ApiOperation>()
        .and_then(crate::api::ApiOperation::kinds_value)
    {
        Some(kinds) => {
            with_kinds = values
                .into_iter()
                .flat_map(|v| v.iter().cloned())
                .chain([kinds])
                .collect();
            Some(&with_kinds)
        }
        None => values,
    };
    let offload = waf_offload(app, crate::tap::offload_ip(ctx));
    // A stream's message past the head's transaction is one of its own.
    let message = pending.is_none() && parts.extensions.get::<crate::waf::Messages>().is_some();
    let inspected = match message {
        true => {
            waf.check_message_offloaded(&head, bytes, &offload, values)
                .await
        }
        false => {
            waf.check_body_after_offloaded_with(&head, bytes, pending, &offload, values)
                .await
        }
    };
    let verdict = match inspected {
        Ok(verdict) => verdict?,
        Err(crate::compute::Busy(_)) => return waf_busy(app, mode),
    };
    if let Some(reported) = parts.extensions.get::<Reported>()
        && reported.repeats(&verdict.rules)
        && (mode != Mode::Block || verdict.detect_only)
    {
        return None;
    }
    let (tag, denial) = crate::edge_guard::waf_verdict(
        app,
        ctx,
        (mode, scope),
        &verdict,
        (parts.method.as_str(), &parts.uri, waf_req_headers),
        "waf",
    )
    .await;
    denial.map(|d| (tag, d))
}

/// The WAF's threads had no room for a large inspection: in block mode the
/// request is shed (503, as the other overload limits shed), as it cannot be
/// let through uninspected; in detect mode, which never blocks, it goes on.
/// `body` decoded from its Content-Encoding within `limit`, the ratio cap
/// `max_ratio` (`edge.max_decompression_ratio`) and `budget`
/// (`crate::coding`): `None` when it has none, so the body as sent is what
/// is inspected.
type Decoded = (Option<Vec<u8>>, Option<crate::bulkhead::MemoryPermit>);
pub(super) fn decode_body(
    headers: &HeaderMap,
    body: &[u8],
    limit: usize,
    max_ratio: usize,
    budget: &Arc<crate::bulkhead::MemoryBudget>,
) -> Result<Decoded, crate::coding::CodingError> {
    crate::coding::decoded_with_budget(headers, body, limit, max_ratio, Some(budget)).map(
        |(out, permit)| match out {
            std::borrow::Cow::Borrowed(_) => (None, permit),
            std::borrow::Cow::Owned(decoded) => (Some(decoded), permit),
        },
    )
}

/// `bytes` decoded for inspection within `budget` to at most `limit` (the
/// route's `max_body_bytes`), on the compute pool under
/// `ip`'s share when its Content-Encoding takes large inspections
/// (`edge.waf_offload_bytes`): inflating a decompression bomb up to the limit
/// on a core's event loop stalled every connection of that core.
pub(super) async fn decode_offloaded(
    app: &App,
    limit: usize,
    headers: &HeaderMap,
    bytes: &Bytes,
    budget: &Arc<crate::bulkhead::MemoryBudget>,
    ip: std::net::IpAddr,
) -> Result<Result<Decoded, crate::coding::CodingError>, crate::compute::Busy> {
    let codings = crate::coding::codings(headers);
    let ratio = app.config.edge.max_decompression_ratio;
    if app.config.edge.waf_offload_bytes == 0 || codings.is_empty() {
        return Ok(decode_body(headers, bytes, limit, ratio, budget));
    }
    let (headers, body) = (headers.clone(), bytes.clone());
    let budget = budget.clone();
    let cost = super::decode_offload_cost(bytes.len(), limit, ratio, codings.len());
    let decode = crate::compute::Offload::new(&app.compute.decode, 1, app.compute.client_key(ip));
    decode
        .run(cost, move || {
            decode_body(&headers, &body, limit, ratio, &budget)
        })
        .await
}

/// What a request's body must be read for, besides the WAF.
pub(super) struct BodyPlan<'a> {
    /// The API operation whose description judges the body.
    pub(super) api_operation: Option<crate::api::ApiOperation>,
    pub(super) graphql_guard: Option<&'a crate::api::GraphQlGuard>,
    /// The API protection's contract-free body check (`api::generic`):
    /// writes by a caller without credentials.
    pub(super) api_generic_body: bool,
    pub(super) content_type: Option<String>,
    pub(super) multiple_content_types: bool,
    pub(super) invalid_content_type: bool,
    pub(super) antivirus: Option<&'a crate::security::antivirus::AntivirusConfig>,
}

impl<'a> BodyPlan<'a> {
    pub(super) fn new(
        req: &wafi_http::router::Request,
        path: &str,
        api: Option<&'a Arc<crate::api::SiteApi>>,
        inspection: Option<&crate::security::policy::SitePolicy>,
        policy: &'a crate::security::policy::Policy,
        has_body: bool,
    ) -> Self {
        // The API operation and Content-Type are resolved even without a body
        // so that a required one (`requestBody.required = true`) cannot be
        // bypassed by omitting Content-Length or sending Content-Length: 0.
        let api_operation = req
            .extensions()
            .get::<crate::api::ApiOperation>()
            .filter(|o| {
                o.operation.body.is_some()
                    || !o.operation.body_content_types.is_empty()
                    || o.max_array_items.is_some()
                    // A body where none is declared is drift, and a body to
                    // any other operation is still compared with the URL's
                    // parameters. A gRPC stream is not held back.
                    || has_body
                        && (!o.operation.takes_body()
                            || !o.path_values.is_empty()
                            || !o.query_values.is_empty())
                        && !crate::grpc::is_grpc(req.headers())
            })
            .cloned();
        let graphql_guard = api
            .and_then(|a| a.graphql.as_ref())
            .filter(|g| g.matches_path(path));
        let api_generic_body = api.is_some()
            && matches!(
                *req.method(),
                wafi_http_types::Method::POST
                    | wafi_http_types::Method::PUT
                    | wafi_http_types::Method::PATCH
            )
            && !crate::api::generic::carries_credentials(
                req.headers().keys().map(|k| k.as_str()),
                req.uri().query().unwrap_or(""),
            );
        let content_type = if inspection.is_some()
            || api_operation.is_some()
            || graphql_guard.is_some()
            || api_generic_body
        {
            req.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        } else {
            None
        };
        let multiple_content_types = req.headers().get_all(header::CONTENT_TYPE).iter().count() > 1;
        let invalid_content_type = req
            .headers()
            .get_all(header::CONTENT_TYPE)
            .iter()
            .any(|v| v.to_str().is_err());
        let antivirus = if has_body {
            inspection
                .filter(|i| {
                    i.scan_uploads && crate::security::antivirus::scannable_headers(req.headers())
                })
                .and(policy.antivirus.as_ref())
        } else {
            None
        };
        Self {
            api_operation,
            graphql_guard,
            api_generic_body,
            content_type,
            multiple_content_types,
            invalid_content_type,
            antivirus,
        }
    }
}

/// The GraphQL guard's reading of a request: its values for the WAF
/// (`GQL_ARGS`, `GQL_VARS`), or why it refuses.
pub(super) fn read_graphql(
    gql: &crate::api::GraphQlGuard,
    parts: &wafi_http_types::request::Parts,
    content_type: Option<&str>,
    ambiguous_content_type: bool,
    body: &[u8],
) -> (
    Option<crate::waf::ProtocolValues>,
    Option<crate::api::GraphQlRefusal>,
) {
    if ambiguous_content_type {
        let refusal = crate::api::GraphQlRefusal {
            rule: "graphql.malformed_payload".into(),
            status: 400,
            message: "ambiguous or non-ASCII Content-Type header on GraphQL request".into(),
            operation: None,
        };
        return (None, Some(refusal));
    }
    match gql.inspect(
        parts.method.as_str(),
        parts.uri.query().unwrap_or(""),
        content_type,
        body,
    ) {
        Ok(report) => (gql.protocol_values(report), None),
        Err(refusal) => (None, Some(refusal)),
    }
}

/// The GraphQL refusal or API-description violation that refuses a request.
pub(super) enum ApiRefusal {
    GraphQl(crate::api::GraphQlRefusal),
    Contract(crate::api::ContractDeviation),
}

/// Audit the GraphQL guard's refusal and the API-description violations the
/// body checks noted (detect records them, block refuses): the one that
/// refuses, the GraphQL refusal first.
#[allow(clippy::too_many_arguments)]
pub(super) async fn api_verdicts(
    app: &App,
    ctx: &mut RequestContext,
    parts: &wafi_http_types::request::Parts,
    ip: std::net::IpAddr,
    api: Option<&Arc<crate::api::SiteApi>>,
    graphql: Option<&crate::api::GraphQlGuard>,
    graphql_refusal: Option<crate::api::GraphQlRefusal>,
    violations: Vec<crate::api::ContractDeviation>,
) -> Option<ApiRefusal> {
    if let (Some(gql), Some(refusal)) = (graphql, graphql_refusal) {
        crate::edge_guard::ensure_request_id(ctx);
        let block = gql.config.mode == crate::api::Mode::Block;
        let detail = match &refusal.operation {
            Some(op) => format!("op={op} {}", refusal.message),
            None => refusal.message.clone(),
        };
        let event = SecurityEvent::new(
            ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            if block { "block" } else { "detect" },
            "api_graphql",
            if block { refusal.status } else { 0 },
        )
        .rule(&refusal.rule)
        .detail(detail);
        app.security.refused(event, ip, false).await;
        if block {
            return Some(ApiRefusal::GraphQl(refusal));
        }
    }
    let mut first = None;
    for violation in violations {
        let action = api.map_or(crate::api::Mode::Detect, |a| {
            a.config.action_for(violation.kind)
        });
        if action == crate::api::Mode::Off {
            continue;
        }
        crate::edge_guard::ensure_request_id(ctx);
        let block = action == crate::api::Mode::Block;
        let source = if violation.signal == "bola_suspect" {
            "api_bola"
        } else {
            "api"
        };
        let event = SecurityEvent::new(
            ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            if block { "block" } else { "detect" },
            source,
            if block { violation.status } else { 0 },
        )
        .rule(violation.kind.as_str())
        .detail(app.security.audit.violation_detail(&violation));
        app.security.refused(event, ip, false).await;
        if block && first.is_none() {
            first = Some(violation);
        }
    }
    first.map(ApiRefusal::Contract)
}

/// Where a WAF inspection of a body from `ip` runs: inline under
/// `edge.waf_offload_bytes`, else on the compute pool ([`crate::compute`])
/// under the client's fair share.
pub fn waf_offload(app: &App, ip: std::net::IpAddr) -> crate::compute::Offload {
    crate::compute::Offload::new(
        &app.compute.waf,
        app.config.edge.waf_offload_bytes,
        app.compute.client_key(ip),
    )
}

/// The compute pool refused a body's API-description check, which
/// did not run: the request is shed, as one whose body could not be decoded.
fn body_checks_busy(app: &App, site: &Site, log: Logged) -> Response {
    app.metrics
        .bulkhead_rejected
        .with_label_values(&[site.name.as_str(), "check_pool"])
        .inc();
    log.finish(app, site, 503, None, "rejected:check_busy");
    shed_503(1, "gateway busy")
}

/// One of the request-body checks, in the order they decide: the first
/// that refuses answers, and the rest do not run
/// (docs/performance/architecture.md §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyCheck {
    /// The WAF's body phase (CRS's argument rules).
    Waf,
    /// `scan_uploads`: the body through the antivirus.
    Antivirus,
    /// The site's API description: the body against its operation.
    Api,
}

/// The request-body checks of one request: what each needs, and which are
/// configured. Only configured checks run, so a site without them pays
/// nothing.
pub(super) struct BodyChecks<'a> {
    pub(super) app: &'a Arc<App>,
    pub(super) site: &'a Arc<Site>,
    pub(super) parts: &'a wafi_http_types::request::Parts,
    pub(super) peer: SocketAddr,
    pub(super) ip: std::net::IpAddr,
    pub(super) waf: Option<&'a Arc<crate::waf::Waf>>,
    pub(super) mode: Mode,
    pub(super) content_type: Option<&'a str>,
    pub(super) multiple_content_types: bool,
    pub(super) antivirus: Option<&'a crate::security::antivirus::AntivirusConfig>,
    pub(super) api_operation: Option<&'a crate::api::ApiOperation>,
    /// The contract-free body check applies (a write without credentials
    /// on a site with API protection).
    pub(super) api_generic_body: bool,
    /// Whether the body was read (otherwise the checks see an empty body,
    /// and the WAF's body phase runs only if the edge guard left it
    /// pending).
    pub(super) body_read: bool,
    /// The GraphQL guard's values for the WAF (`GQL_ARGS`, `GQL_VARS`).
    pub(super) protocol_values: Option<&'a crate::waf::ProtocolValues>,
    /// A GraphQL endpoint: a WAF refusal is a GraphQL-spec error.
    pub(super) graphql: bool,
}

/// What a body check answers when it refuses (the response, already logged
/// and audited) or notes (an API-description violation, acted on after the
/// rest: refused in block mode, recorded in detect mode).
enum BodyAnswer {
    Refused(Response),
    Api(Vec<crate::api::ContractDeviation>),
}

/// One request's state as its body checks run: what they read, the request
/// context they audit with, and the log line the refusing check finishes.
struct BodyCx<'a> {
    checks: &'a BodyChecks<'a>,
    ctx: &'a mut RequestContext,
    /// Taken by the check that finishes the line (a refusal).
    log: Option<Logged>,
    body: &'a Bytes,
}

/// The request-body checks, by precedence (today's order: the WAF first, the
/// API description last). Each costs nothing on a request it is not
/// configured for.
static BODY_PIPELINE: std::sync::LazyLock<wafi_inspect::Pipeline<BodyCheck>> =
    std::sync::LazyLock::new(|| {
        wafi_inspect::Pipeline::new(
            vec![BodyCheck::Waf, BodyCheck::Antivirus, BodyCheck::Api],
            wafi_inspect::VerdictPolicy::default(),
        )
    });

impl<'a> wafi_inspect::Check<BodyCx<'a>> for BodyCheck {
    type Refusal = BodyAnswer;

    fn id(&self) -> &'static str {
        match self {
            BodyCheck::Waf => "waf",
            BodyCheck::Antivirus => "antivirus",
            BodyCheck::Api => "api",
        }
    }

    /// Which check's refusal answers when several would refuse: the order
    /// the gateway has always used (docs/performance/architecture.md §10).
    fn precedence(&self) -> wafi_inspect::Precedence {
        wafi_inspect::Precedence(match self {
            BodyCheck::Waf => 0,
            BodyCheck::Antivirus => 1,
            BodyCheck::Api => 2,
        })
    }

    fn enabled(&self, cx: &BodyCx<'a>) -> bool {
        let c = cx.checks;
        match self {
            // With no body read, the WAF's body phase runs only if the edge
            // guard left it pending.
            BodyCheck::Waf => {
                c.waf.is_some()
                    && c.mode != Mode::Off
                    && (c.body_read
                        || c.parts
                            .extensions
                            .get::<crate::edge_guard::WafBodyPending>()
                            .is_some())
            }
            BodyCheck::Antivirus => c.body_read && c.antivirus.is_some(),
            BodyCheck::Api => c.api_operation.is_some() || c.api_generic_body,
        }
    }

    async fn check(&self, cx: &mut BodyCx<'a>) -> wafi_inspect::Decision<BodyAnswer> {
        use wafi_inspect::Decision;
        let c = cx.checks;
        let (app, site, parts, ip, body) = (c.app, c.site, c.parts, c.ip, cx.body);
        match self {
            BodyCheck::Waf => {
                let waf = c.waf.expect("configured");
                crate::edge_guard::ensure_request_id(cx.ctx);
                if let Some((tag, denial)) = Box::pin(body_phase(
                    app,
                    cx.ctx,
                    waf,
                    c.mode,
                    parts,
                    c.peer,
                    (body, c.protocol_values),
                ))
                .await
                {
                    let mut log = cx.log.take().expect("one refusal finishes the line");
                    log.set_waf(tag);
                    log.finish(app, site, denial.status, None, "rejected:waf");
                    let response = if c.graphql {
                        graphql_denial(&denial)
                    } else {
                        let head = (&parts.uri, &parts.headers);
                        crate::edge_guard::waf_refusal(app, cx.ctx, head, &denial, None)
                    };
                    return Decision::Refuse(BodyAnswer::Refused(response));
                }
                Decision::Allow
            }
            BodyCheck::Antivirus => {
                use crate::security::antivirus::ScanError;
                let av = c.antivirus.expect("configured");
                // If multiple Content-Type headers were supplied, pass `None`
                // so `scan_body` scans the full raw body instead of trusting
                // only the first header's boundary parameter.
                let av_ct = (!c.multiple_content_types)
                    .then_some(c.content_type)
                    .flatten();
                match Box::pin(crate::security::antivirus::scan_body(av, av_ct, body)).await {
                    Ok(crate::security::antivirus::Scan::Clean) => Decision::Allow,
                    Ok(crate::security::antivirus::Scan::Infected { signature, part }) => {
                        tracing::warn!(%ip, site = %site.name, %signature, %part, "malware upload blocked");
                        let event = SecurityEvent::new(
                            cx.ctx,
                            parts.method.as_str(),
                            &parts.uri,
                            &parts.headers,
                            "block",
                            "antivirus",
                            403,
                        );
                        app.security
                            .refused(event.detail(format!("{signature} in {part}")), ip, true)
                            .await;
                        let log = cx.log.take().expect("one refusal finishes the line");
                        log.finish(app, site, 403, None, "rejected:malware");
                        Decision::Refuse(BodyAnswer::Refused(crate::refusal::mark(status(
                            StatusCode::FORBIDDEN,
                            "upload rejected: malware detected",
                        ))))
                    }
                    Err(ScanError::Refused(e)) => {
                        tracing::warn!(%ip, site = %site.name, error = %format!("{e:#}"), "upload refused: not passed by the antivirus");
                        let event = SecurityEvent::new(
                            cx.ctx,
                            parts.method.as_str(),
                            &parts.uri,
                            &parts.headers,
                            "block",
                            "antivirus",
                            403,
                        );
                        app.security
                            .refused(event.detail(format!("not scanned: {e:#}")), ip, false)
                            .await;
                        let log = cx.log.take().expect("one refusal finishes the line");
                        log.finish(app, site, 403, None, "rejected:unscannable");
                        Decision::Refuse(BodyAnswer::Refused(crate::refusal::mark(status(
                            StatusCode::FORBIDDEN,
                            "upload rejected: it could not be scanned",
                        ))))
                    }
                    Err(ScanError::Unavailable(e)) if av.fail_open => {
                        tracing::warn!(error = %format!("{e:#}"), "upload not scanned (antivirus unavailable; failing open)");
                        Decision::Allow
                    }
                    Err(ScanError::Unavailable(e)) => {
                        tracing::error!(error = %format!("{e:#}"), "upload refused: antivirus unavailable");
                        let log = cx.log.take().expect("one refusal finishes the line");
                        log.finish(app, site, 503, None, "rejected:antivirus_unavailable");
                        Decision::Refuse(BodyAnswer::Refused(status(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "uploads cannot be scanned right now; try again later",
                        )))
                    }
                }
            }
            BodyCheck::Api => {
                // The API-description check parses and walks the whole body:
                // a long one on the compute pool, as its WAF inspection (an
                // empty one inline). The contract-free check runs with it.
                let contract = c.api_operation.map(|op| {
                    (
                        Arc::clone(&op.operation),
                        op.path_values.clone(),
                        op.query_values.clone(),
                    )
                });
                let max_items = c.api_operation.and_then(|op| op.max_array_items);
                let generic = c.api_generic_body.then(|| parts.method.as_str().to_owned());
                let (content_type, owned) = (c.content_type.map(str::to_owned), body.clone());
                let check = crate::compute::Offload::new(
                    &app.compute.check,
                    app.config.edge.waf_offload_bytes,
                    app.compute.client_key(crate::tap::offload_ip(cx.ctx)),
                );
                match check
                    .run(owned.len(), move || {
                        let mut violations = contract.map_or_else(Vec::new, |(op, path, query)| {
                            op.evaluate_body_contract(
                                content_type.as_deref(),
                                &owned,
                                &path,
                                &query,
                            )
                        });
                        if let Some(max) = max_items {
                            violations.extend(crate::api::resources::check_arrays(
                                content_type.as_deref(),
                                &owned,
                                max,
                            ));
                        }
                        if let Some(method) = generic {
                            // Without credentials, by construction.
                            violations.extend(crate::api::generic::check_body(
                                &method,
                                false,
                                content_type.as_deref(),
                                &owned,
                            ));
                        }
                        violations
                    })
                    .await
                {
                    Ok(violations) if !violations.is_empty() => {
                        Decision::Note(BodyAnswer::Api(violations))
                    }
                    Ok(_) => Decision::Allow,
                    Err(crate::compute::Busy(_)) => {
                        let log = cx.log.take().expect("one refusal finishes the line");
                        Decision::Refuse(BodyAnswer::Refused(body_checks_busy(app, site, log)))
                    }
                }
            }
        }
    }
}

impl BodyChecks<'_> {
    /// Run the configured checks on `body` through the body-check pipeline
    /// ([`BODY_PIPELINE`]). `Err` is the response of the first that refused
    /// (logged and audited); `Ok` gives the log back with all API-description
    /// deviations to act on after the others (detect mode records them, block
    /// mode refuses).
    /// Note a body sent to an operation that takes none, for the inventory's
    /// drift: on the request's mark, and on the endpoint if already recorded
    /// (mirrored requests are, before their body).
    fn observe_undeclared_body(&self, body: &Bytes) {
        let undeclared = self
            .parts
            .extensions
            .get::<crate::api::ApiOperation>()
            .is_some_and(|op| !op.operation.takes_body());
        let grpc = self
            .content_type
            .is_some_and(|ct| ct.starts_with("application/grpc"));
        if !undeclared || body.is_empty() || !self.body_read || grpc {
            return;
        }
        if let Some(mark) = self.parts.extensions.get::<crate::api::UndeclaredBody>() {
            mark.note();
        }
        let policy = self.app.security.policy.load();
        if let Some(api) = policy.api(&self.site.name)
            && api.config.discover
        {
            let path = crate::security::policy::normalize_path(self.parts.uri.path());
            let method = self.parts.method.as_str();
            api.inventory
                .observe_undeclared_body(method, &path, self.content_type);
        }
    }

    /// Feed the API inventory what the body's fields look like, where it
    /// learns (`discover`): for kind and login suggestions, never for
    /// verdicts.
    fn observe_shapes(&self, body: &Bytes) {
        self.observe_undeclared_body(body);
        let json = self
            .content_type
            .is_some_and(crate::api::is_json_content_type);
        let form = self.content_type.is_some_and(|ct| {
            let essence = ct.split(';').next().unwrap_or_default().trim();
            essence.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
        if !self.body_read || !(json || form) || body.len() > 128 * 1024 {
            return;
        }
        let policy = self.app.security.policy.load();
        if let Some(api) = policy.api(&self.site.name)
            && api.config.discover
        {
            let path = crate::security::policy::normalize_path(self.parts.uri.path());
            let method = self.parts.method.as_str();
            if json {
                api.inventory.observe_body(method, &path, body, self.ip);
            }
            api.inventory
                .observe_login_fields(method, &path, json, body);
        }
    }

    pub(super) async fn run(
        &self,
        ctx: &mut RequestContext,
        log: Logged,
        body: &Bytes,
    ) -> Result<(Logged, Vec<crate::api::ContractDeviation>), Response> {
        self.observe_shapes(body);
        let mut cx = BodyCx {
            checks: self,
            ctx,
            log: Some(log),
            body,
        };
        let run = BODY_PIPELINE.run(&mut cx).await;
        if let Some((_, answer)) = run.refused {
            return Err(match answer {
                BodyAnswer::Refused(response) => response,
                // An API violation is a note, never a refusal.
                BodyAnswer::Api(_) => unreachable!("the API check notes"),
            });
        }
        let violations = run
            .notes
            .into_iter()
            .find_map(|(_, answer)| match answer {
                BodyAnswer::Api(violations) => Some(violations),
                BodyAnswer::Refused(_) => None,
            })
            .unwrap_or_default();
        Ok((cx.log.expect("no refusal finished the line"), violations))
    }
}

/// A WAF refusal of a GraphQL request, as a GraphQL-spec error
/// (`{"errors":[...]}`, code `waf`).
fn graphql_denial(denial: &crate::security::Denial) -> Response {
    let mut response = crate::api::GraphQlRefusal {
        rule: "waf".to_string(),
        status: denial.status,
        message: "request blocked by security policy".to_string(),
        operation: None,
    }
    .into_response();
    if let Some(secs) = denial.retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, secs.into());
    }
    response
}

pub(super) fn waf_busy(app: &App, mode: Mode) -> Option<(String, crate::security::Denial)> {
    app.metrics
        .bulkhead_rejected
        .with_label_values(&["waf", "waf_pool"])
        .inc();
    tracing::warn!(
        mode = mode.as_str(),
        "WAF threads busy: a large body was not inspected"
    );
    (mode == Mode::Block).then(|| {
        (
            "waf_busy".to_owned(),
            crate::security::Denial {
                status: 503,
                source: "waf",
                rule: Some("waf_busy".into()),
                action: "block",
                retry_after: Some(1),
            },
        )
    })
}

#[cfg(test)]
mod tests {
    /// A body check runs inline under the threshold, on another thread at or
    /// over it, and always inline with a threshold of 0.
    #[tokio::test(flavor = "current_thread")]
    async fn body_checks_run_off_the_core_when_long() {
        let here = std::thread::current().id();
        let compute = crate::compute::Compute::global(&crate::config::Edge::default());
        let ran = |offload, len| {
            let offload = crate::compute::Offload::new(&compute.check, offload, 0);
            async move { offload.run(len, || std::thread::current().id()).await }
        };
        assert_eq!(ran(16 << 10, 100).await.unwrap(), here);
        assert_ne!(ran(16 << 10, 16 << 10).await.unwrap(), here);
        assert_eq!(ran(0, 1 << 30).await.unwrap(), here);
    }
}
