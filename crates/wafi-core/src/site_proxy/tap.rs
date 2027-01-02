//! The body checks of a tap site's mirrored request (`crate::tap`): the
//! proxy's, on the bytes held, nothing forwarded.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;

use super::body_checks::{
    ApiRefusal, BodyChecks, BodyPlan, api_verdicts, decode_offloaded, read_graphql,
};
use super::{is_websocket, request_log};
use crate::App;
use crate::edge_guard::GuardPass;
use crate::scope::ScopeKey;
use crate::security::audit::SecurityEvent;
use crate::tap::Outcome;
use crate::waf::Mode;

/// A body over the route's `max_body_bytes`, which inline is refused (413)
/// before it is read.
pub(crate) async fn refuse_tapped_size(app: &Arc<App>, pass: GuardPass) -> Outcome {
    let GuardPass {
        req,
        site,
        route,
        mut ctx,
        ..
    } = pass;
    let Some(site) = site else {
        return Outcome::Error;
    };
    let log = request_log(app, &mut ctx, &req, req.uri().path());
    crate::edge_guard::ensure_request_id(&mut ctx);
    let (method, uri) = (req.method().as_str(), req.uri());
    let scope = site.scope_of(route);
    let limit = site.body_limit(route);
    let event = SecurityEvent::body_limit(&ctx, method, uri, req.headers(), scope, limit);
    app.security.refused(event, ctx.ip, false).await;
    log.finish(app, &site, 413, None, "rejected:body_too_large");
    Outcome::WouldBlock
}

/// The body checks of a mirrored request that passed the guard.
pub(crate) async fn judge_tapped(
    app: &Arc<App>,
    peer: SocketAddr,
    pass: GuardPass,
    body: Bytes,
) -> Outcome {
    let GuardPass {
        req,
        site,
        route,
        mut ctx,
        policy,
        api,
    } = pass;
    let Some(site) = site else {
        return Outcome::Error;
    };
    let mut log = request_log(app, &mut ctx, &req, req.uri().path());
    let scope = req.extensions().get::<ScopeKey>().cloned();
    let waf = app.waf();
    let mode = if ctx.skip_waf {
        Mode::Off
    } else {
        policy.waf_mode(scope.as_ref())
    };
    if let Some(api) = &api {
        crate::edge_guard::discover_tapped(api, &req, ctx.ip);
    }
    // gRPC messages and WebSocket upgrades are judged by what precedes them.
    let framed = crate::grpc::is_grpc(req.headers()) || is_websocket(&req);
    let has_body = !framed && crate::edge_guard::declares_body(req.headers(), req.body());
    let inspection = scope.as_ref().and_then(|s| policy.inspection(s)).cloned();
    let path = req.uri().path().to_string();
    let BodyPlan {
        api_operation,
        graphql_guard,
        api_generic_body,
        content_type,
        multiple_content_types,
        invalid_content_type,
        antivirus,
    } = BodyPlan::new(
        &req,
        &path,
        api.as_ref().filter(|_| !framed),
        inspection.as_deref(),
        &policy,
        has_body,
    );
    let api_operation = api_operation.filter(|_| !framed);
    let (parts, _) = req.into_parts();
    let mut inspected = Bytes::new();
    let mut _decoded = None;
    if has_body
        && (mode != Mode::Off
            || antivirus.is_some()
            || api_operation.is_some()
            || api_generic_body
            || graphql_guard.is_some())
    {
        let offload = crate::tap::offload_ip(&ctx);
        match decode_offloaded(
            app,
            site.body_limit(route),
            &parts.headers,
            &body,
            &app.tap.bodies,
            offload,
        )
        .await
        {
            Ok(Ok((None, _))) => inspected = body.clone(),
            Ok(Ok((Some(decoded), permit))) => {
                inspected = Bytes::from(decoded);
                _decoded = permit;
            }
            Ok(Err(crate::coding::CodingError::BudgetExceeded)) | Err(_) => {
                log.finish(app, &site, 503, None, "tap:error:busy");
                return Outcome::Error;
            }
            Ok(Err(e)) => {
                crate::edge_guard::ensure_request_id(&mut ctx);
                let event = SecurityEvent::new(
                    &ctx,
                    parts.method.as_str(),
                    &parts.uri,
                    &parts.headers,
                    "block",
                    "content_coding",
                    e.status().as_u16(),
                );
                app.security
                    .refused(event.detail(e.message()), ctx.ip, false)
                    .await;
                log.finish(
                    app,
                    &site,
                    e.status().as_u16(),
                    None,
                    "rejected:content_coding",
                );
                return Outcome::refused(e.status());
            }
        }
    }
    let ambiguous = multiple_content_types || invalid_content_type;
    let (protocol_values, graphql_refusal) = graphql_guard.map_or((None, None), |gql| {
        read_graphql(gql, &parts, content_type.as_deref(), ambiguous, &inspected)
    });
    let checks = BodyChecks {
        app,
        site: &site,
        parts: &parts,
        peer,
        ip: ctx.ip,
        waf: waf.as_ref(),
        mode,
        content_type: content_type.as_deref(),
        multiple_content_types,
        antivirus,
        api_operation: api_operation.as_ref(),
        api_generic_body: has_body && api_generic_body,
        body_read: has_body,
        protocol_values: protocol_values.as_ref(),
        graphql: graphql_guard.is_some(),
    };
    let violations = match Box::pin(checks.run(&mut ctx, log, &inspected)).await {
        Ok((kept, violations)) => {
            log = kept;
            violations
        }
        // Audited and logged by the check that refused.
        Err(response) => return Outcome::refused(response.status()),
    };
    let ip = ctx.ip;
    match api_verdicts(
        app,
        &mut ctx,
        &parts,
        ip,
        api.as_ref(),
        graphql_guard,
        graphql_refusal,
        violations,
    )
    .await
    {
        Some(refusal) => {
            let reason = match refusal {
                ApiRefusal::GraphQl(_) => "rejected:api_graphql",
                ApiRefusal::Contract(_) => "rejected:api",
            };
            log.finish(app, &site, 403, None, reason);
            Outcome::WouldBlock
        }
        None => {
            log.finish(app, &site, 204, None, "tap:passed");
            Outcome::Passed
        }
    }
}
