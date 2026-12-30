//! GraphQL & gRPC (Protobuf) deep protocol API security guards (Issue #151).
//!
//! Wraps `wafi_inspect::graphql` and `wafi_inspect::protobuf` with per-site
//! enforcement (`detect` | `block`) of their structural policies and
//! optional `FileDescriptorSet` loading. The string values they extract
//! (`GQL_ARG:*`, `GQL_VAR:*`, `GRPC_FIELD:*`) go to the WAF's request-body
//! phase as `GQL_ARGS`, `GQL_VARS` and `GRPC_FIELDS`
//! ([`crate::waf::Waf::check_body_after_with`]), so rules inspect them with
//! the one `@detectSemantic` policy: tiers, structural budgets, incomplete
//! inspections (#158), audit evidence and anomaly score
//! (scripts/bench/eval/semantic-rules.conf).
//!
//! The frames of a gRPC stream after the first ones arrive once the WAF's
//! transaction is over: the gRPC guard judges those itself, with the same
//! operator and policy ([`GrpcGuard::inspect_single_frame`]), as it does
//! every frame when the WAF does not take the values.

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
use crate::waf::ProtocolValues;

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
    /// Give the extracted `GQL_ARG:*` and `GQL_VAR:*` values to the WAF's
    /// rules as `GQL_ARGS` and `GQL_VARS` (default `true`).
    #[serde(default = "default_true")]
    pub semantic_inspect: bool,
    /// Ignored (a warning at load): the WAF rule's `@detectSemantic` tier
    /// decides.
    #[serde(default)]
    pub semantic_tier: Option<String>,
    #[serde(flatten)]
    pub limits: GraphQlConfig,
}

impl Default for GraphQlSiteConfig {
    fn default() -> Self {
        Self {
            paths: default_graphql_paths(),
            enforce: ApiEnforce::Detect,
            semantic_inspect: true,
            semantic_tier: None,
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
    /// Inspect the extracted `GRPC_FIELD:*` text values (default `true`):
    /// the WAF's rules take the first frames' as `GRPC_FIELDS`; the guard
    /// judges the rest (and all of them without the WAF) with
    /// `@detectSemantic`.
    #[serde(default = "default_true")]
    pub semantic_inspect: bool,
    /// Minimum tier of the guard's own `@detectSemantic` inspection (`low` |
    /// `medium` | `high`, default `medium`).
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
}

impl GraphQlGuard {
    pub fn compile(config: GraphQlSiteConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !config.paths.is_empty(),
            "api.graphql.paths must contain at least one path"
        );
        if let Some(tier) = &config.semantic_tier {
            tracing::warn!(
                semantic_tier = %tier,
                "api.graphql.semantic_tier is ignored: the WAF's @detectSemantic rules judge the values"
            );
        }
        Ok(Self { config })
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
    /// anti-DoS policies.
    pub fn inspect(
        &self,
        method: &str,
        query_string: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<GraphQlReport, GraphQlRefusal> {
        graphql::inspect_http_request(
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
        })
    }

    /// The report's `GQL_ARG:*` and `GQL_VAR:*` values for the WAF
    /// (`GQL_ARGS`, `GQL_VARS`), with `semantic_inspect`.
    pub fn protocol_values(&self, report: GraphQlReport) -> Option<ProtocolValues> {
        protocol_values(
            self.config.semantic_inspect,
            report
                .values
                .into_iter()
                .filter(|v| v.name != "GQL_OP")
                .map(|v| (v.name, v.value)),
        )
    }
}

/// The values for the WAF, if `enabled` and there are any.
fn protocol_values(
    enabled: bool,
    values: impl Iterator<Item = (String, String)>,
) -> Option<ProtocolValues> {
    let values: Vec<(String, String)> = values.collect();
    (enabled && !values.is_empty()).then(|| values.into())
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

    /// [`inspect_single_frame`](Self::inspect_single_frame) without the
    /// semantic verdict: for a frame whose values go to the WAF
    /// ([`protocol_values`](Self::protocol_values)).
    pub fn extract_single_frame(
        &self,
        path: &str,
        grpc_encoding: Option<&str>,
        (compressed, payload): (u8, &[u8]),
        frames_inspected: &mut usize,
        fields_decoded: &mut usize,
    ) -> Result<GrpcReport, GrpcRefusal> {
        protobuf::inspect_grpc_single_frame(
            path,
            grpc_encoding,
            compressed,
            payload,
            self.descriptors.as_ref(),
            &self.config.limits,
            frames_inspected,
            fields_decoded,
        )
        .map_err(grpc_refusal)
    }

    /// The report's `GRPC_FIELD:*` values for the WAF (`GRPC_FIELDS`), with
    /// `semantic_inspect`.
    pub fn protocol_values(&self, report: GrpcReport) -> Option<ProtocolValues> {
        protocol_values(
            self.config.semantic_inspect,
            report.values.into_iter().map(|v| (v.name, v.value)),
        )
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

    fn json_string(s: &str) -> String {
        json::to_string(&json::Value::String(s.to_string())).unwrap()
    }

    /// The guard judges no GraphQL value: each goes to the WAF whole
    /// (`GQL_ARGS`, `GQL_VARS`), where the semantic rules inspect it (the
    /// padded-argument case: wafi-modsec's
    /// `canonical_semantic_rules_inspect_protocol_values`).
    #[test]
    fn graphql_values_go_to_the_waf_whole() {
        let guard = GraphQlGuard::compile(GraphQlSiteConfig::default()).unwrap();
        let long = format!("{}{SQLI}", "a ".repeat(3_000));
        // The GraphQL string literal, escaped again inside the JSON `query`.
        let inner = json_string(&json_string(&long));
        let body = format!(
            r#"{{"query":"query S($q: String) {{ users(q: $q, r: {}) {{ id }} }}","operationName":"S","variables":{{"q":{}}}}}"#,
            &inner[1..inner.len() - 1],
            json_string(&long)
        );
        let report = guard
            .inspect("POST", "", Some("application/json"), body.as_bytes())
            .unwrap();
        let values = guard.protocol_values(report).unwrap();
        assert!(
            values.iter().all(|(name, _)| name != "GQL_OP"),
            "{values:?}"
        );
        for name in ["GQL_VAR:q", "GQL_ARG:users.r"] {
            assert!(
                values.iter().any(|(n, v)| n == name && *v == long),
                "{name} in {values:?}"
            );
        }
        let off = GraphQlGuard::compile(GraphQlSiteConfig {
            semantic_inspect: false,
            ..Default::default()
        })
        .unwrap();
        let report = off
            .inspect("POST", "", Some("application/json"), body.as_bytes())
            .unwrap();
        assert!(off.protocol_values(report).is_none());
        // Nor padded LDAP: no verdict here.
        let query = format!("{{ users(q: \"{}\") {{ id }} }}", padded(LDAP, 30_000));
        assert!(graphql(&query, "application/graphql").is_ok());
    }

    /// A frame for the WAF is extracted, not judged.
    #[test]
    fn grpc_frames_for_the_waf_are_extracted_whole() {
        let guard = GrpcGuard::with_descriptors(GrpcSiteConfig::default(), None).unwrap();
        let frame = grpc_frame(SQLI.as_bytes());
        let (mut frames, mut fields) = (0, 0);
        let report = guard
            .extract_single_frame(
                "/acme.v1.Catalog/Search",
                None,
                (0, &frame[5..]),
                &mut frames,
                &mut fields,
            )
            .unwrap();
        let values = guard.protocol_values(report).unwrap();
        assert_eq!(
            &values[..],
            &[("GRPC_FIELD:1".to_string(), SQLI.to_string())]
        );
        assert_eq!(frames, 1);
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

    /// Instructions per GraphQL request through the guard and the WAF with
    /// the canonical semantic rules (callgrind; `GQL_BENCH_N` requests after
    /// setup, run once with 0 to subtract it).
    #[test]
    #[ignore]
    fn graphql_request_cost() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let waf = crate::waf::Waf::load(&crate::waf::WafConfig {
            mode: crate::waf::WafMode::Block,
            rules: vec![
                root.join("deploy/gateway/waf/wafi-engine.conf"),
                root.join("scripts/bench/eval/semantic-rules.conf"),
            ],
        })
        .unwrap()
        .unwrap();
        let guard = GraphQlGuard::compile(GraphQlSiteConfig::default()).unwrap();
        let mut headers = wafi_http_types::HeaderMap::new();
        headers.insert("host", "api.test".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        let bodies = [
            r#"{"query":"query Search($q: String!, $after: String) { products(query: $q, first: 20, after: $after, sort: \"price_asc\") { edges { node { id name price } } } }","operationName":"Search","variables":{"q":"red running shoes","after":"Y3Vyc29yOjQw"}}"#,
            r#"{"query":"mutation Update($input: ProfileInput!) { updateProfile(id: \"u-1842\", input: $input) { id } }","variables":{"input":{"name":"Alice Smith","email":"alice@example.com","bio":"Coffee, hiking and distributed systems."}}}"#,
            r#"{"query":"{ viewer { id orders(status: \"shipped\", first: 10) { id total } } }"}"#,
            r#"{"query":"mutation Add($p: ProductInput!) { addProduct(note: \"Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a\", input: $p) { id } }","variables":{"p":{"title":"Trail runner","description":"Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop. Lightweight trail running shoe with a breathable mesh upper, a rock plate, and a 6 mm drop."}}}"#,
        ];
        let n: usize = std::env::var("GQL_BENCH_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut blocked = 0;
        for i in 0..n {
            let body = bodies[i % bodies.len()].as_bytes();
            let head = crate::waf::RequestHead {
                method: "POST",
                uri: "/graphql",
                version: "HTTP/1.1",
                headers: &headers,
                authority: None,
                peer: "203.0.113.7:5000".parse().unwrap(),
            };
            let report = guard
                .inspect("POST", "", Some("application/json"), body)
                .unwrap();
            let values = guard.protocol_values(report);
            let values = values.as_deref().unwrap_or(&[]);
            blocked += usize::from(waf.check_body_with(&head, body, values).is_some());
        }
        assert_eq!(blocked, 0);
    }
}
