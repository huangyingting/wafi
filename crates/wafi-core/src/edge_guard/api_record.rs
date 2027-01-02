//! What the guard records for API protection: the request, and once it is
//! answered the response.

use crate::App;
use crate::paths::PathCase;
use crate::security::policy::normalize_path;
use std::net::IpAddr;
use std::sync::Arc;
use wafi_http::router::Request;
use wafi_http_types::header;

pub(super) struct ApiRequestMeta {
    pub(super) query: String,
    pub(super) content_type: Option<String>,
    pub(super) notable_headers: Vec<String>,
    pub(super) headers: Vec<(String, String)>,
    pub(super) principal_id: Option<String>,
    pub(super) actor: crate::api::ActorIdentity,
    pub(super) matched_op: Option<Arc<crate::api::Operation>>,
    /// For a body sent to an operation that takes none ([`watch_body`]).
    pub(super) body: Option<crate::api::UndeclaredBody>,
    /// The object the request names, for BOLA.
    pub(super) access: Option<crate::api::ObjectAccess>,
}

pub(super) fn capture_api_request_meta(
    req: &Request,
    api: &crate::api::SiteApi,
    ip: IpAddr,
    ja4: Option<&str>,
) -> ApiRequestMeta {
    let query = req.uri().query().unwrap_or("").to_string();
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut notable_headers = Vec::new();
    let mut headers = Vec::new();
    for (k, v) in req.headers() {
        let kl = k.as_str().to_ascii_lowercase();
        let vs = String::from_utf8_lossy(v.as_bytes()).into_owned();
        if crate::api::is_notable_api_header(&kl) && notable_headers.len() < 16 {
            notable_headers.push(kl.clone());
        }
        headers.push((kl, vs));
    }
    let principal_id = req
        .extensions()
        .get::<crate::ext::Principal>()
        .map(|p| p.id.clone());
    let cookie_hdr = crate::api::collect_cookie_header(req.headers());
    let session_cookies: &[String] = api
        .bola
        .as_ref()
        .map_or(&[], |b| b.config.session_cookies.as_slice());
    let actor = crate::api::ActorIdentity::resolve(
        principal_id.as_deref(),
        cookie_hdr.as_deref(),
        session_cookies,
        ip,
        ja4,
    );
    let matched_op = req
        .extensions()
        .get::<crate::api::ApiOperation>()
        .map(|o| Arc::clone(&o.operation));
    let access = api.bola.as_ref().and_then(|bola| {
        let mut access = crate::api::extract_object_access(
            req.method().as_str(),
            &normalize_path(req.uri().path()),
            &query,
            &headers,
            matched_op.as_deref(),
            principal_id.as_deref(),
            &bola.config.id_query_params,
        )?;
        // Before the request is forwarded: its response names the object.
        access.unissued =
            Some(bola.is_unissued_object(&actor, &access, crate::security::state::now()));
        Some(access)
    });
    ApiRequestMeta {
        query,
        content_type,
        notable_headers,
        headers,
        principal_id,
        actor,
        matched_op,
        body: None,
        access,
    }
}

/// Where the inventory records a request to an operation that takes no body,
/// let the body check note one sent.
pub(super) fn watch_body(req: &mut Request, meta: &mut ApiRequestMeta) {
    if meta.matched_op.as_ref().is_some_and(|op| !op.takes_body()) {
        let body = crate::api::UndeclaredBody::default();
        req.extensions_mut().insert(body.clone());
        meta.body = Some(body);
    }
}

/// Ask the instances sharing Redis about the object IDs a request names
/// (`api.bola.provenance`), before it is forwarded.
pub(super) async fn consult_shared(
    app: &App,
    site: &str,
    api: &crate::api::SiteApi,
    meta: Option<&mut ApiRequestMeta>,
) {
    if let (Some(bola), Some(meta)) = (&api.bola, meta)
        && let Some(access) = &mut meta.access
    {
        app.security
            .consult_provenance(site, bola, &meta.actor, access)
            .await;
    }
}

/// Feed a tap site's API inventory a request alone: no response, so status 0
/// (counted in no status class).
pub(crate) fn discover_tapped(api: &crate::api::SiteApi, req: &Request, ip: IpAddr) {
    if !api.config.discover {
        return;
    }
    let meta = capture_api_request_meta(req, api, ip, None);
    api.inventory.record_detailed(
        api.config.max_endpoints,
        req.method().as_str(),
        &normalize_path(req.uri().path()),
        &meta.query,
        meta.content_type.as_deref(),
        &meta.notable_headers,
        Some(ip),
        authenticated(api, &meta),
        0,
        crate::security::state::now(),
    );
}

/// One definition of "authenticated" (security/practices.md §1.2): when
/// `require_verified_principal` is enabled, never trust raw client headers.
pub(super) fn authenticated(api: &crate::api::SiteApi, meta: &ApiRequestMeta) -> bool {
    if api.config.require_verified_principal {
        meta.principal_id.is_some()
    } else {
        meta.principal_id.is_some()
            || meta
                .headers
                .iter()
                .any(|(k, v)| (k == "authorization" || k == "x-api-key") && !v.trim().is_empty())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_post_response(
    app: &App,
    ip: IpAddr,
    site_name: &str,
    track_api: &Option<Arc<crate::api::SiteApi>>,
    seen: &Option<ApiRequestMeta>,
    observe: bool,
    method: &wafi_http_types::Method,
    path: &str,
    path_case: PathCase,
    status: u16,
    response_content_type: Option<&str>,
) {
    if let (Some(api), Some(meta)) = (track_api, seen) {
        let now = crate::security::state::now();
        let authenticated = authenticated(api, meta);
        if api.config.discover
            && let Some(regression) = api.inventory.record_detailed(
                api.config.max_endpoints,
                method.as_str(),
                path,
                &meta.query,
                meta.content_type.as_deref(),
                &meta.notable_headers,
                Some(ip),
                authenticated,
                status,
                now,
            )
            && api.config.action_for(regression.kind) != crate::api::Mode::Off
        {
            app.security.record_api_deviation(
                site_name,
                ip,
                method.as_str(),
                path,
                status,
                regression,
            );
        }
        if meta
            .body
            .as_ref()
            .is_some_and(crate::api::UndeclaredBody::noted)
        {
            api.inventory.observe_undeclared_body(
                method.as_str(),
                path,
                meta.content_type.as_deref(),
            );
        }
        // Zero-buffering response status & Content-Type contract check.
        if let Some(op) = &meta.matched_op {
            let resp_devs = op.check_response_contract(status, response_content_type, None);
            for dev in resp_devs {
                if api.config.action_for(dev.kind) != crate::api::Mode::Off {
                    app.security.record_api_deviation(
                        site_name,
                        ip,
                        method.as_str(),
                        path,
                        status,
                        dev,
                    );
                }
            }
        }
        if let Some(bola) = &api.bola {
            if let Some(op) = &meta.matched_op
                && (200..400).contains(&status)
            {
                bola.record_visit(&meta.actor, op.id, now);
                if api.current_spec().is_some_and(|s| s.is_prerequisite(op.id)) {
                    app.security
                        .share_visit(site_name, &meta.actor, op.id, bola.session_secs());
                }
            }
            if let Some(access) = meta.access.clone() {
                let security = app.security.clone();
                let api_owned = Arc::clone(api);
                let site_owned = site_name.to_string();
                let actor_owned = meta.actor.clone();
                let path_owned = path.to_string();
                tokio::spawn(async move {
                    security
                        .observe_bola(
                            &site_owned,
                            &api_owned,
                            actor_owned,
                            access,
                            status,
                            ip,
                            &path_owned,
                        )
                        .await;
                });
            }
        }
    }
    if observe
        && app
            .security
            .observes(method.as_str(), path, path_case, status)
    {
        let security = app.security.clone();
        let method = method.clone();
        let path = path.to_string();
        tokio::spawn(async move {
            security
                .observe(ip, method.as_str(), &path, path_case, status)
                .await
        });
    }
}
