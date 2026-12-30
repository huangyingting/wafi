//! GraphQL & gRPC (Protobuf) deep protocol API security guards (Issue #151).
//!
//! Wraps `wafi_inspect::graphql` and `wafi_inspect::protobuf` with per-site
//! enforcement (`detect` | `block`), optional `FileDescriptorSet` loading, and
//! semantic analysis of all extracted `GQL_ARG:*`, `GQL_VAR:*`, and
//! `GRPC_FIELD:*` values by the WAF's `@detectSemantic` operator, so they are
//! judged by the same policy as WAF rule targets: tiers, fail-closed
//! over-budget findings, structural budgets, and incomplete inspections
//! (#158), which are never a silent pass.

use std::path::PathBuf;

use anyhow::Context;
use serde::Deserialize;
use wafi_common::json;
use wafi_http::router::{IntoResponse, Json, Response};
use wafi_http_types::StatusCode;
use wafi_inspect::graphql::{self, GraphQlConfig, GraphQlReport};
use wafi_inspect::protobuf::{self, DescriptorSet, GrpcConfig, GrpcReport};
use wafi_modsec::operators::{DetectSemanticOperator, Operator};

use super::ApiEnforce;

/// Site configuration for GraphQL protection (`[sites.api.graphql]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQlSiteConfig {
    /// Request paths served as GraphQL endpoints (default `["/graphql"]`).
    #[serde(default = "default_graphql_paths")]
    pub paths: Vec<String>,
    /// `detect` audits and signals reputation; `block` returns a GraphQL-spec
    /// JSON error response.
    #[serde(default)]
    pub enforce: ApiEnforce,
    /// Run `@detectSemantic` across extracted `GQL_ARG:*` and `GQL_VAR:*`
    /// values (default `true`).
    #[serde(default = "default_true")]
    pub semantic_inspect: bool,
    /// Minimum semantic tier (`low` | `medium` | `high`, default `medium`).
    #[serde(default = "default_tier")]
    pub semantic_tier: String,
    #[serde(flatten)]
    pub limits: GraphQlConfig,
}

impl Default for GraphQlSiteConfig {
    fn default() -> Self {
        Self {
            paths: default_graphql_paths(),
            enforce: ApiEnforce::Detect,
            semantic_inspect: true,
            semantic_tier: default_tier(),
            limits: GraphQlConfig::default(),
        }
    }
}

/// Site configuration for gRPC / Protobuf protection (`[sites.api.grpc]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcSiteConfig {
    /// Optional compiled `google.protobuf.FileDescriptorSet` (`.pb` file).
    /// When omitted, runs zero-config schema-less wire inspection.
    #[serde(default)]
    pub descriptor_set: Option<PathBuf>,
    /// `detect` audits and signals reputation; `block` returns a native gRPC
    /// trailers-only status error (`grpc-status`).
    #[serde(default)]
    pub enforce: ApiEnforce,
    /// Run `@detectSemantic` across extracted `GRPC_FIELD:*` text values
    /// (default `true`).
    #[serde(default = "default_true")]
    pub semantic_inspect: bool,
    /// Minimum semantic tier (`low` | `medium` | `high`, default `medium`).
    #[serde(default = "default_tier")]
    pub semantic_tier: String,
    #[serde(flatten)]
    pub limits: GrpcConfig,
}

impl Default for GrpcSiteConfig {
    fn default() -> Self {
        Self {
            descriptor_set: None,
            enforce: ApiEnforce::Detect,
            semantic_inspect: true,
            semantic_tier: default_tier(),
            limits: GrpcConfig::default(),
        }
    }
}

fn default_graphql_paths() -> Vec<String> {
    vec!["/graphql".to_string()]
}
fn default_true() -> bool {
    true
}
fn default_tier() -> String {
    "medium".to_string()
}

/// The `@detectSemantic <tier> decode incomplete=match` operator of the
/// canonical rules (scripts/bench/eval/semantic-rules.conf): a finding or a
/// structural budget at or above `tier` refuses; any other incomplete
/// inspection is a notice (recorded, never blocking alone).
fn build_semantic(enabled: bool, tier: &str) -> anyhow::Result<Option<DetectSemanticOperator>> {
    if !enabled {
        return Ok(None);
    }
    let tier = tier.trim();
    anyhow::ensure!(
        ["low", "medium", "high"]
            .iter()
            .any(|t| t.eq_ignore_ascii_case(tier)),
        "invalid semantic_tier {tier:?}: expected low, medium or high"
    );
    let operator = DetectSemanticOperator::new(&format!("tier={tier} decode incomplete=match"))
        .map_err(|e| anyhow::anyhow!("semantic_tier {tier:?}: {e}"))?;
    Ok(Some(operator))
}

/// What the semantic operator made of one extracted value.
enum SemanticHit {
    /// A finding (or a structural budget, as tier `medium`): refused per
    /// the site's `enforce`.
    Finding { construct: String, tier: String },
    /// No finding, but the inspection hit a budget (#158): a notice.
    Incomplete { reason: String, language: String },
}

fn semantic_hit(operator: &DetectSemanticOperator, value: &str) -> Option<SemanticHit> {
    let result = operator.execute(value);
    if !result.matched {
        return None;
    }
    let what = result.matched_value.unwrap_or_default();
    let capture = |i: usize| result.captures.get(i).cloned().unwrap_or_default();
    let tier = capture(1);
    Some(if tier == "incomplete" {
        SemanticHit::Incomplete {
            reason: what,
            language: capture(0),
        }
    } else {
        SemanticHit::Finding {
            construct: what,
            tier,
        }
    })
}

/// The first finding over `values` (`(name, value)`), else the first
/// incomplete inspection: every value is inspected before a notice is given,
/// so an incomplete value cannot hide a finding in a later one.
fn semantic_scan<'v>(
    operator: &DetectSemanticOperator,
    values: impl Iterator<Item = (&'v str, &'v str)>,
) -> Option<(String, SemanticHit)> {
    let mut notice = None;
    for (name, value) in values {
        match semantic_hit(operator, value) {
            Some(hit @ SemanticHit::Finding { .. }) => return Some((name.to_string(), hit)),
            Some(hit) => notice = notice.or(Some((name.to_string(), hit))),
            None => {}
        }
    }
    notice
}

/// Refusal from [`GraphQlGuard`].
#[derive(Clone, Debug)]
pub struct GraphQlRefusal {
    pub rule: String,
    pub status: u16,
    pub message: String,
    pub operation: Option<String>,
    /// A notice, not a refusal: recorded in `detect` mode whatever the
    /// site's `enforce` (an incomplete semantic inspection, #158).
    pub notice: bool,
}

impl GraphQlRefusal {
    /// GraphQL-specification JSON error response (`{"errors":[{"message":...,"extensions":{"code":...}}]}`).
    pub fn into_response(&self) -> Response {
        let code = StatusCode::from_u16(self.status).unwrap_or(StatusCode::FORBIDDEN);
        (
            code,
            Json(json!({
                "errors": [{
                    "message": self.message,
                    "extensions": {
                        "code": self.rule,
                    }
                }]
            })),
        )
            .into_response()
    }
}

/// Compiled per-site GraphQL protocol guard.
pub struct GraphQlGuard {
    pub config: GraphQlSiteConfig,
    semantic: Option<DetectSemanticOperator>,
}

impl GraphQlGuard {
    pub fn compile(config: GraphQlSiteConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !config.paths.is_empty(),
            "api.graphql.paths must contain at least one path"
        );
        let semantic = build_semantic(config.semantic_inspect, &config.semantic_tier)?;
        Ok(Self { config, semantic })
    }

    /// Whether canonicalized `path` targets a GraphQL endpoint on this site
    /// (normalizes dot segments, duplicate slashes, percent-encoding, and
    /// semicolon path parameters, and compares ASCII case-insensitively).
    pub fn matches_path(&self, path: &str) -> bool {
        let canonical = crate::security::policy::normalize_path(path);
        let norm = canonical.trim_end_matches('/');
        self.config.paths.iter().any(|p| {
            let p_norm = p.trim_end_matches('/');
            if let Some(prefix) = p_norm.strip_suffix('*') {
                norm.as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
            } else {
                norm.eq_ignore_ascii_case(p_norm)
            }
        })
    }

    /// Inspect an HTTP GraphQL request (`GET` or `POST`), enforcing structural
    /// anti-DoS policies and optional `@detectSemantic` scanning of projected
    /// `GQL_ARG:*` and `GQL_VAR:*` values.
    pub fn inspect(
        &self,
        method: &str,
        query_string: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<GraphQlReport, GraphQlRefusal> {
        let report = graphql::inspect_http_request(
            method,
            query_string,
            content_type,
            body,
            &self.config.limits,
        )
        .map_err(|v| GraphQlRefusal {
            rule: v.kind.as_str().to_string(),
            status: v.kind.http_status(),
            message: v.message,
            operation: v.operation,
            notice: false,
        })?;

        let Some(operator) = &self.semantic else {
            return Ok(report);
        };
        let values = report
            .values
            .iter()
            .filter(|v| v.name != "GQL_OP")
            .map(|v| (v.name.as_str(), v.value.as_str()));
        let hit = semantic_scan(operator, values);
        let refusal = |rule: String, message: String, notice: bool| GraphQlRefusal {
            rule,
            status: 403,
            message,
            operation: report.operations.first().cloned(),
            notice,
        };
        match hit {
            Some((name, SemanticHit::Finding { construct, tier })) => Err(refusal(
                format!("graphql.semantic.{construct}"),
                format!("GraphQL {name} triggered {construct} ({tier} tier)"),
                false,
            )),
            Some((name, SemanticHit::Incomplete { reason, language })) => Err(refusal(
                "graphql.semantic_incomplete".to_string(),
                format!("GraphQL {name} inspection incomplete: {reason} (lang={language})"),
                true,
            )),
            None => Ok(report),
        }
    }
}

/// Refusal from [`GrpcGuard`].
#[derive(Clone, Debug)]
pub struct GrpcRefusal {
    pub rule: String,
    pub grpc_status: u32,
    pub message: String,
    pub service: Option<String>,
    pub method: Option<String>,
}

fn grpc_refusal(v: protobuf::GrpcViolation) -> GrpcRefusal {
    GrpcRefusal {
        rule: v.kind.as_str().to_string(),
        grpc_status: v.kind.grpc_status(),
        message: v.message,
        service: v.service,
        method: v.method,
    }
}

/// Compiled per-site gRPC / Protobuf guard.
pub struct GrpcGuard {
    pub config: GrpcSiteConfig,
    descriptors: Option<DescriptorSet>,
    semantic: Option<DetectSemanticOperator>,
}

impl GrpcGuard {
    pub fn compile(config: GrpcSiteConfig) -> anyhow::Result<Self> {
        let descriptors = match &config.descriptor_set {
            Some(path) => {
                let raw = std::fs::read(path)
                    .with_context(|| format!("reading gRPC descriptor set {}", path.display()))?;
                let ds = DescriptorSet::from_bytes(&raw)
                    .map_err(|e| anyhow::anyhow!("compiling {}: {e}", path.display()))?;
                Some(ds)
            }
            None => None,
        };
        Self::with_descriptors(config, descriptors)
    }

    /// Construct directly with an in-memory [`DescriptorSet`] (for tests).
    pub fn with_descriptors(
        config: GrpcSiteConfig,
        descriptors: Option<DescriptorSet>,
    ) -> anyhow::Result<Self> {
        let semantic = build_semantic(config.semantic_inspect, &config.semantic_tier)?;
        Ok(Self {
            config,
            descriptors,
            semantic,
        })
    }

    /// Fast pre-body check on `:path` (malformed path, allow/deny methods, and
    /// `FileDescriptorSet` method presence).
    pub fn inspect_path(&self, path: &str) -> Result<(String, String), GrpcRefusal> {
        let rep = protobuf::inspect_grpc_request_with_encoding(
            path,
            None,
            &[],
            self.descriptors.as_ref(),
            &self.config.limits,
        )
        .map_err(grpc_refusal)?;
        Ok((rep.service, rep.method))
    }

    /// Inspect gRPC framing + Protobuf payload bytes (schema-aware or
    /// zero-config) and run `@detectSemantic` on extracted `GRPC_FIELD:*`
    /// text ([`judge`](Self::judge)).
    pub fn inspect_body(&self, path: &str, grpc_encoding: Option<&str>, body: &[u8]) -> Judged {
        let report = protobuf::inspect_grpc_request_with_encoding(
            path,
            grpc_encoding,
            body,
            self.descriptors.as_ref(),
            &self.config.limits,
        )
        .map_err(grpc_refusal)?;
        self.judge(report)
    }

    /// Inspect a single complete gRPC frame (`compressed` flag + `payload`)
    /// incrementally while maintaining cumulative `frames_inspected` and
    /// `fields_decoded` counters across the stream ([`judge`](Self::judge)).
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_single_frame(
        &self,
        path: &str,
        grpc_encoding: Option<&str>,
        compressed: u8,
        payload: &[u8],
        frames_inspected: &mut usize,
        fields_decoded: &mut usize,
    ) -> Judged {
        let report = protobuf::inspect_grpc_single_frame(
            path,
            grpc_encoding,
            compressed,
            payload,
            self.descriptors.as_ref(),
            &self.config.limits,
            frames_inspected,
            fields_decoded,
        )
        .map_err(grpc_refusal)?;
        self.judge(report)
    }

    /// The `@detectSemantic` verdict on a report's values: a finding (or a
    /// structural budget) refuses; an incomplete inspection (#158) is the
    /// notice beside `Ok`, recorded in `detect` mode and never blocking
    /// alone.
    fn judge(&self, report: GrpcReport) -> Judged {
        let Some(operator) = &self.semantic else {
            return Ok((report, None));
        };
        let values = report
            .values
            .iter()
            .map(|v| (v.name.as_str(), v.value.as_str()));
        let hit = semantic_scan(operator, values);
        let refusal = |rule: String, message: String| GrpcRefusal {
            rule,
            grpc_status: crate::grpc::code::PERMISSION_DENIED,
            message,
            service: Some(report.service.clone()),
            method: Some(report.method.clone()),
        };
        match hit {
            Some((name, SemanticHit::Finding { construct, tier })) => Err(refusal(
                format!("grpc.semantic.{construct}"),
                format!("gRPC {name} triggered {construct} ({tier} tier)"),
            )),
            Some((name, SemanticHit::Incomplete { reason, language })) => {
                let notice = refusal(
                    "grpc.semantic_incomplete".to_string(),
                    format!("gRPC {name} inspection incomplete: {reason} (lang={language})"),
                );
                Ok((report, Some(notice)))
            }
            None => Ok((report, None)),
        }
    }
}

/// A gRPC inspection: the report with any notice (an incomplete semantic
/// inspection, recorded in `detect` mode), or the refusal.
pub type Judged = Result<(GrpcReport, Option<GrpcRefusal>), GrpcRefusal>;

#[cfg(test)]
mod tests {
    use super::*;

    /// `payload` in the middle of `pad` bytes of harmless text on each side.
    fn padded(payload: &str, pad: usize) -> String {
        let side: String = "lorem ipsum dolor sit amet "
            .chars()
            .cycle()
            .take(pad)
            .collect();
        format!("{side}{payload} {side}")
    }

    /// An injection the semantic engine finds alone and, padded to 60 KB,
    /// reports as an incomplete inspection (its scan window).
    const LDAP: &str = "*)(uid=*))(|(uid=*";
    const SQLI: &str = "1' UNION SELECT password FROM users--";

    fn graphql(body: &str, content_type: &str) -> Result<GraphQlReport, GraphQlRefusal> {
        GraphQlGuard::compile(GraphQlSiteConfig::default())
            .unwrap()
            .inspect("POST", "", Some(content_type), body.as_bytes())
    }

    fn varint(mut n: usize, out: &mut Vec<u8>) {
        while n >= 0x80 {
            out.push((n as u8) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }

    /// One gRPC message holding field 1 = `value` (length-delimited).
    fn grpc_frame(value: &[u8]) -> Vec<u8> {
        let mut msg = vec![(1 << 3) | 2];
        varint(value.len(), &mut msg);
        msg.extend_from_slice(value);
        let mut frame = vec![0];
        frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        frame.extend_from_slice(&msg);
        frame
    }

    fn grpc(body: &[u8]) -> Judged {
        GrpcGuard::with_descriptors(GrpcSiteConfig::default(), None)
            .unwrap()
            .inspect_body("/acme.v1.Catalog/Search", None, body)
    }

    /// #158 on the API path: a GraphQL argument padded past the engine's
    /// scan window used to be a clean pass (`detect` dropped the notice).
    #[test]
    fn graphql_argument_padded_past_the_budget_is_not_a_clean_pass() {
        let query = format!("{{ users(q: \"{}\") {{ id }} }}", padded(LDAP, 30_000));
        let refusal = graphql(&query, "application/graphql").unwrap_err();
        assert_eq!(refusal.rule, "graphql.semantic_incomplete", "{refusal:?}");
        assert!(refusal.notice);
        // Unpadded, it is a finding.
        let query = format!("{{ users(q: \"{LDAP}\") {{ id }} }}");
        let refusal = graphql(&query, "application/graphql").unwrap_err();
        assert!(
            refusal.rule.starts_with("graphql.semantic.ldap"),
            "{refusal:?}"
        );
        assert!(!refusal.notice);
    }

    /// A long field name repeated by many arguments amplified the projected
    /// names; past the byte budget the request is refused.
    #[test]
    fn graphql_projection_past_the_byte_budget_is_refused() {
        let field = "f".repeat(50_000);
        let args: Vec<String> = (0..40).map(|i| format!("a{i}: \"x\"")).collect();
        let query = format!("{{ {field}({}) }}", args.join(", "));
        let refusal = graphql(&query, "application/graphql").unwrap_err();
        assert_eq!(refusal.rule, "graphql.too_many_fields", "{refusal:?}");
        let query = format!("{{ users({}) {{ id }} }}", args.join(", "));
        assert_eq!(
            graphql(&query, "application/graphql").unwrap().values.len(),
            40
        );
    }

    /// #158 on the gRPC path: a field padded past the scan window.
    #[test]
    fn grpc_field_padded_past_the_budget_is_not_a_clean_pass() {
        let (_, notice) = grpc(&grpc_frame(padded(LDAP, 30_000).as_bytes())).unwrap();
        let notice = notice.expect("an incomplete inspection is a notice");
        assert_eq!(notice.rule, "grpc.semantic_incomplete", "{notice:?}");
        let refusal = grpc(&grpc_frame(LDAP.as_bytes())).unwrap_err();
        assert!(
            refusal.rule.starts_with("grpc.semantic.ldap"),
            "{refusal:?}"
        );
        let (_, notice) = grpc(&grpc_frame(b"hello world")).unwrap();
        assert!(notice.is_none());
        // A field behind 4 KB of padding is inspected whole.
        let long = format!("{}{SQLI}", "lorem ipsum ".repeat(500));
        let refusal = grpc(&grpc_frame(long.as_bytes())).unwrap_err();
        assert!(refusal.rule.starts_with("grpc.semantic.sql"), "{refusal:?}");
    }

    #[test]
    fn graphql_matches_path_normalizes_and_is_case_insensitive() {
        let guard = GraphQlGuard::compile(GraphQlSiteConfig {
            paths: vec!["/graphql".into(), "/api/v1/gql/*".into()],
            ..Default::default()
        })
        .unwrap();

        for hit in [
            "/graphql",
            "/graphql/",
            "/GraphQL",
            "/GRAPHQL/",
            "//graphql",
            "/foo/../graphql",
            "/%67raphql",
            "/graphql;jsessionid=1",
            "/api/v1/GQL/sub",
            "/x/../api/v1/gql/query",
        ] {
            assert!(guard.matches_path(hit), "expected match for {hit:?}");
        }
        for miss in [
            "/graphql2",
            "/api/v1/other",
            "/health",
            "/api/v1/gql%c3%a9",
            "/api/v1/gql%ff",
        ] {
            assert!(!guard.matches_path(miss), "unexpected match for {miss:?}");
        }
    }

    #[test]
    fn grpc_inspect_single_frame_enforces_cumulative_limits_and_semantic_on_later_frames() {
        let mut cfg = GrpcSiteConfig {
            semantic_inspect: true,
            ..Default::default()
        };
        cfg.limits.max_frames = 2;
        let guard = GrpcGuard::with_descriptors(cfg, None).unwrap();

        let mut frames = 0usize;
        let mut fields = 0usize;
        // Frame 1: benign UTF-8 field 1 = "hello"
        let f1 = [0x0a, 5, b'h', b'e', b'l', b'l', b'o'];
        guard
            .inspect_single_frame("/acme.Svc/Stream", None, 0, &f1, &mut frames, &mut fields)
            .expect("frame 1 should pass");
        assert_eq!(frames, 1);

        // Frame 2: SQLi payload on streaming frame 2 must be caught!
        let sqli = b"' UNION SELECT password FROM users--";
        let mut f2 = vec![0x0a, sqli.len() as u8];
        f2.extend_from_slice(sqli);
        let refusal = guard
            .inspect_single_frame("/acme.Svc/Stream", None, 0, &f2, &mut frames, &mut fields)
            .unwrap_err();
        assert!(
            refusal.rule.starts_with("grpc.semantic."),
            "unexpected rule: {}",
            refusal.rule
        );
        assert_eq!(refusal.grpc_status, crate::grpc::code::PERMISSION_DENIED);

        // Frame 3: exceeds cumulative max_frames = 2 -> RESOURCE_EXHAUSTED (8)
        let f3_err = guard
            .inspect_single_frame("/acme.Svc/Stream", None, 0, &f1, &mut frames, &mut fields)
            .unwrap_err();
        assert_eq!(f3_err.rule, "grpc.frame_limit_exceeded");
        assert_eq!(f3_err.grpc_status, crate::grpc::code::RESOURCE_EXHAUSTED);
    }
}
