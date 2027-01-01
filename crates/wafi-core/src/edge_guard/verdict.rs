//! What the guard does with a WAF verdict: count, log, audit, and refuse or
//! challenge.

use super::truncate_str;
use crate::App;
use crate::scope::ScopeKey;
use crate::security::Denial;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::waf::Mode;
use crate::waf::Verdict;
use wafi_http_types::HeaderMap;
use wafi_http_types::Uri;
use wafi_http_types::header;

/// Whether the request holds a clearance of the browser challenge.
pub(super) fn cleared(app: &App, ctx: &RequestContext, headers: &HeaderMap) -> bool {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    crate::security::challenge::cookie_value(headers).is_some_and(|cookie| {
        app.security.challenger.cleared(
            cookie,
            ctx.site.as_deref().unwrap_or_default(),
            ctx.ip,
            user_agent,
            crate::security::state::now(),
        )
    })
}

/// Count, log and audit a WAF verdict, under the mode and scope of the
/// request (its site and route, #175). Returns the request log tag and, in
/// block mode, the denial (already audited and, for a block, counted toward
/// auto-ban). A verdict of capabilities in `detect` only is recorded, never
/// refused. A `challenge` verdict is denied (action `challenge`) unless the
/// request holds a clearance.
pub async fn waf_verdict(
    app: &App,
    ctx: &RequestContext,
    (mode, scope): (Mode, Option<&ScopeKey>),
    verdict: &Verdict,
    request: (&str, &Uri, &HeaderMap),
    source: &'static str,
) -> (String, Option<Denial>) {
    let mode = if verdict.detect_only {
        mode.min(Mode::Detect)
    } else {
        mode
    };
    let (method, uri, headers) = request;
    let rules = verdict.rules.join(",");
    app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
    for rule in &verdict.rules {
        app.metrics
            .waf_rules
            .with_label_values(&[rule.as_str()])
            .inc();
    }
    let ip = ctx.ip;
    let shown = app.security.audit.redacted_path(uri.path());
    let path = truncate_str(&shown, 200);
    let found = (!verdict.findings.is_empty()).then(|| {
        let list: Vec<String> = verdict.findings.iter().map(ToString::to_string).collect();
        app.security.audit.redacted_text(list.join("; "))
    });
    tracing::warn!(%ip, site = ?ctx.site, mode = mode.as_str(), rules = %rules, findings = found.as_deref(), path = %path, request_id = %ctx.request_id, "WAF match");
    let block = mode == Mode::Block && !verdict.challenge;
    let passed = mode == Mode::Block && verdict.challenge && cleared(app, ctx, headers);
    let challenged = mode == Mode::Block && verdict.challenge && !passed;
    let site = scope
        .map(|s| &*s.site)
        .or(ctx.site.as_deref())
        .unwrap_or(ctx.host.as_str());
    // The semantic rules that found something are counted with the
    // verdict's: a suggestion excludes their findings' classes.
    let inspections = verdict
        .findings
        .iter()
        .map(|f| &f.rule)
        .filter(|rule| !verdict.rules.contains(rule));
    let mut counted: Vec<&String> = verdict.rules.iter().collect();
    for rule in inspections {
        if !counted.contains(&rule) {
            counted.push(rule);
        }
    }
    for rule in counted {
        let mut variables: Vec<&str> = verdict
            .variables
            .iter()
            .filter(|(r, _)| r == rule)
            .map(|(_, v)| v.as_str())
            .collect();
        let classes: Vec<(&str, &str)> = verdict
            .findings
            .iter()
            .filter(|f| &f.rule == rule)
            .map(|f| (f.variable.as_str(), f.class))
            .collect();
        for &(variable, _) in &classes {
            if !variables.contains(&variable) {
                variables.push(variable);
            }
        }
        app.security.rule_stats.record(
            "waf",
            rule,
            &crate::security::rule_stats::Hit {
                site,
                route: scope.and_then(|s| s.route.as_deref()),
                path: &shown,
                blocked: block,
                request_id: &ctx.request_id,
                variables: &variables,
                classes: &classes,
            },
        );
    }
    let mut event = SecurityEvent::new(
        ctx,
        method,
        uri,
        headers,
        match (block, challenged) {
            (true, _) => "block",
            (_, true) => "challenge",
            _ => "detect",
        },
        source,
        match (block, challenged) {
            (true, _) => verdict.status,
            (_, true) => 403,
            _ => 0,
        },
    );
    if passed {
        event = event.detail("challenge passed");
    }
    event.waf_rules = verdict.rules.clone();
    event.waf_findings = verdict.findings.clone();
    if let Some(scope) = scope {
        event.route = scope.route.as_deref().map(str::to_string);
        event.site = Some(scope.site.to_string());
    }
    event.profile = Some(app.security.policy.load().profile_of(scope).to_string());
    app.security.refused(event, ip, block).await;
    if challenged {
        app.metrics.rejected.with_label_values(&["challenge"]).inc();
    }
    let denial = (block || challenged).then_some(Denial {
        status: if challenged { 403 } else { verdict.status },
        source: "waf",
        rule: None,
        action: if challenged { "challenge" } else { "block" },
        retry_after: None,
    });
    let tag = if challenged {
        "challenge"
    } else {
        mode.as_str()
    };
    (format!("{tag}:{rules}"), denial)
}
