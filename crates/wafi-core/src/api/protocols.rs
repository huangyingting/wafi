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
//! (crates/wafi-core/waf/semantic.conf).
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

use super::Mode;
use crate::waf::ProtocolValues;

/// Site configuration for GraphQL protection (`[sites.<name>.api.graphql]`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GraphQlSiteConfig {
    /// Request paths served as GraphQL endpoints (default `["/graphql"]`).
    #[serde(default = "default_graphql_paths")]
    pub paths: Vec<String>,
    /// `off`, `detect` (audit, reputation) or `block` (a GraphQL-spec JSON
    /// error response). The values the guard extracts go to the WAF's
    /// rules (`GQL_ARGS`, `GQL_VARS`) whatever the mode.
    #[serde(default)]
    pub mode: Mode,
    #[serde(flatten)]
    pub limits: GraphQlConfig,
}

impl Default for GraphQlSiteConfig {
    fn default() -> Self {
        Self {
            paths: default_graphql_paths(),
            mode: Mode::Detect,
            limits: GraphQlConfig::default(),
        }
    }
}

/// Site configuration for gRPC / Protobuf protection (`[sites.<name>.api.grpc]`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrpcSiteConfig {
    /// Optional compiled `google.protobuf.FileDescriptorSet` (`.pb` file).
    /// When omitted, runs zero-config schema-less wire inspection.
    #[serde(default)]
    pub descriptor_set: Option<PathBuf>,
    /// `detect` audits and signals reputation; `block` returns a native gRPC
    /// trailers-only status error (`grpc-status`).
    #[serde(default)]
    pub mode: Mode,
    #[serde(flatten)]
    pub limits: GrpcConfig,
}

impl Default for GrpcSiteConfig {
    fn default() -> Self {
        Self {
            descriptor_set: None,
            mode: Mode::Detect,
            limits: GrpcConfig::default(),
        }
    }
}

fn default_graphql_paths() -> Vec<String> {
    vec!["/graphql".to_string()]
}

/// The operator of the WAF's semantic rules (`@detectSemantic medium decode
/// incomplete=match`, crates/wafi-core/waf/semantic.conf): a finding or a
/// structural budget refuses; any other incomplete inspection is a notice
/// (recorded, never blocking alone).
fn semantic_operator() -> DetectSemanticOperator {
    DetectSemanticOperator::new("medium decode incomplete=match")
        .expect("the semantic rules' operator arguments parse")
}

/// What the semantic operator made of one extracted value.
enum SemanticHit {
    /// A finding (or a structural budget, as tier `medium`): refused per
    /// the site's `mode`.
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
    /// (`GQL_ARGS`, `GQL_VARS`).
    pub fn protocol_values(&self, report: GraphQlReport) -> Option<ProtocolValues> {
        protocol_values(
            report
                .values
                .into_iter()
                .filter(|v| v.name != "GQL_OP")
                .map(|v| (v.name, v.value)),
        )
    }
}

/// The values for the WAF, if there are any.
fn protocol_values(values: impl Iterator<Item = (String, String)>) -> Option<ProtocolValues> {
    let values: Vec<(String, String)> = values.collect();
    (!values.is_empty()).then(|| values.into())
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

/// The fields, and repeated items, of one message the WAF reads whatever
/// lower limit the guard is set to.
const WAF_MIN_ITEMS: usize = 1_000;

/// Compiled per-site gRPC / Protobuf guard.
pub struct GrpcGuard {
    pub config: GrpcSiteConfig,
    descriptors: Option<DescriptorSet>,
    semantic: DetectSemanticOperator,
    /// The limits that bound reading one message, without those on methods,
    /// schema or the call ([`waf_values`](Self::waf_values)).
    one_message: GrpcConfig,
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
        let semantic = semantic_operator();
        // What the guard's per-field limits refuse, the WAF still reads: only
        // the message's size and depth, and far more fields, bound it.
        let limits = &config.limits;
        let one_message = GrpcConfig {
            max_string_bytes: limits.max_message_bytes,
            max_fields: limits.max_fields.max(WAF_MIN_ITEMS),
            max_repeated_items: limits.max_repeated_items.max(WAF_MIN_ITEMS),
            max_frames: 1,
            reject_unknown_fields: false,
            allow_compressed: true,
            allow_methods: Vec::new(),
            deny_methods: Vec::new(),
            lenient_guesses: true,
            ..config.limits.clone()
        };
        Ok(Self {
            config,
            descriptors,
            semantic,
            one_message,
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

    /// Every text field of one message, for the WAF's rules, whatever the
    /// guard's mode made of it: `report`, the guard's own reading, and one
    /// without a schema where that is missing or skips unknown fields.
    /// `None`: the message cannot be read, so no rule can be asked about it.
    pub(crate) fn waf_values(
        &self,
        path: &str,
        grpc_encoding: Option<&str>,
        (compressed, payload): (u8, &[u8]),
        report: Option<GrpcReport>,
    ) -> Option<Vec<(String, String)>> {
        let read = |path, descriptors| {
            protobuf::inspect_grpc_single_frame(
                path,
                grpc_encoding,
                compressed,
                payload,
                descriptors,
                &self.one_message,
                &mut 0,
                &mut 0,
            )
        };
        let skips_fields = self.descriptors.is_some() && !self.config.limits.reject_unknown_fields;
        let guard_read = report.is_some();
        let mut reports = Vec::from_iter(report);
        if !guard_read || skips_fields {
            reports.push(read("/waf.Waf/Message", None).ok()?);
        }
        // The schema's field names, for the rules that target them.
        if !guard_read
            && let Some(descriptors) = &self.descriptors
            && let Ok(named) = read(path, Some(descriptors))
        {
            reports.push(named);
        }
        Some(
            reports
                .into_iter()
                .flat_map(|r| r.values)
                .map(|v| (v.name, v.value))
                .collect(),
        )
    }

    /// A message of the JSON codec, decompressed, for the WAF to judge as a
    /// JSON body, whatever the guard made of it; `None`: it cannot be read.
    pub(crate) fn waf_message<'a>(
        &self,
        grpc_encoding: Option<&str>,
        (compressed, payload): (u8, &'a [u8]),
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        protobuf::grpc_message(grpc_encoding, compressed, payload, &self.one_message).ok()
    }

    /// [`extract_single_frame`](Self::extract_single_frame) for the codec of
    /// the call: protobuf, or JSON (`json`).
    pub(crate) fn read_frame(
        &self,
        json: bool,
        path: &str,
        grpc_encoding: Option<&str>,
        frame: (u8, &[u8]),
        frames_inspected: &mut usize,
        fields_decoded: &mut usize,
    ) -> Result<GrpcReport, GrpcRefusal> {
        if !json {
            return self.extract_single_frame(
                path,
                grpc_encoding,
                frame,
                frames_inspected,
                fields_decoded,
            );
        }
        protobuf::inspect_grpc_json_frame(
            path,
            grpc_encoding,
            frame.0,
            frame.1,
            self.descriptors.as_ref(),
            &self.config.limits,
            frames_inspected,
            fields_decoded,
        )
        .map_err(grpc_refusal)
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

    /// The report's `GRPC_FIELD:*` values for the WAF (`GRPC_FIELDS`).
    pub fn protocol_values(&self, report: GrpcReport) -> Option<ProtocolValues> {
        protocol_values(report.values.into_iter().map(|v| (v.name, v.value)))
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
    pub(crate) fn judge(&self, report: GrpcReport) -> Judged {
        let operator = &self.semantic;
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

    /// Protobuf field `number`, length-delimited, holding `value`.
    fn entry(number: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![(number << 3) | 2];
        varint(value.len(), &mut out);
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn the_wafs_reading_of_a_message_is_not_held_to_the_guards_own_limits() {
        let guard = GrpcGuard::with_descriptors(GrpcSiteConfig::default(), None).unwrap();
        // Past max_string_bytes (64 KiB), and past max_fields (512).
        let long = entry(1, "lorem ipsum ".repeat(9_000).as_bytes());
        let many: Vec<u8> = (0..600)
            .flat_map(|i| entry(1, format!("v{i}").as_bytes()))
            .collect();
        for (body, last) in [(long, "lorem ipsum "), (many, "v599")] {
            let guards = guard.extract_single_frame("/t.S/F", None, (0, &body), &mut 0, &mut 0);
            assert!(guards.is_err());
            let values = guard.waf_values("/t.S/F", None, (0, &body), None).unwrap();
            assert!(values.iter().any(|v| v.1.ends_with(last)));
        }
        // Each level of nesting takes at most the message's bytes as text.
        let mut nested = entry(1, "lorem ipsum ".repeat(6_000).as_bytes());
        for _ in 0..14 {
            nested = entry(1, &nested);
        }
        let values = guard
            .waf_values("/t.S/F", None, (0, &nested), None)
            .unwrap();
        let text: usize = values.iter().map(|v| v.1.len()).sum();
        assert!(
            text <= guard.config.limits.max_depth * nested.len(),
            "{text}"
        );
    }

    /// A text that also reads as a message of more fields than the limit: the
    /// guess is dropped, not the message, and all of the text is judged.
    #[test]
    fn a_guessed_reading_of_a_text_never_makes_a_message_unreadable() {
        let guard = GrpcGuard::with_descriptors(GrpcSiteConfig::default(), None).unwrap();
        let read = |body: &[u8]| guard.waf_values("/t.S/F", None, (0, body), None).unwrap();
        // The same field over and over: few values, however many fields.
        let text = entry(1, b"hello").repeat(3_000);
        let values = read(&entry(1, &text));
        assert!(values.iter().any(|v| v.1.as_bytes() == text));
        assert!(values.iter().any(|v| v.1 == "hello"), "{}", values.len());
        // More distinct values than a guess may add: the text is judged in
        // pieces, the last of them holding its end.
        let mut text: Vec<u8> = (0..4_000)
            .flat_map(|i| entry(1, format!("v{i:05}").as_bytes()))
            .collect();
        text.extend_from_slice(&entry(1, SQLI.as_bytes()));
        let values = read(&entry(1, &text));
        assert!(values.len() < 1_100, "{}", values.len());
        assert!(values.iter().any(|v| v.1.as_bytes() == text));
        assert!(
            values
                .iter()
                .any(|v| v.1.len() < 9_000 && v.1.contains(SQLI))
        );
        let total: usize = values.iter().map(|v| v.1.len()).sum();
        assert!(total < 4 * text.len(), "{total}");
        // Nested past the depth limit: judged as text, not refused.
        let mut deep = b"lorem ipsum".to_vec();
        for _ in 0..40 {
            deep = entry(1, &deep);
        }
        assert!(read(&deep).iter().any(|v| v.1.ends_with("lorem ipsum")));
        // The message's own fields are still limited, and bytes that are not
        // text are read as a message only.
        let many: Vec<u8> = (0..1_100).flat_map(|_| entry(1, b"a")).collect();
        assert_eq!(guard.waf_values("/t.S/F", None, (0, &many), None), None);
        let binary = entry(1, &[many, vec![0x0a, 2, 0xff, 0xfe]].concat());
        assert_eq!(guard.waf_values("/t.S/F", None, (0, &binary), None), None);
    }

    #[test]
    fn the_wafs_reading_of_a_message_keeps_the_fields_a_schema_skips() {
        // Service `t.S`, method `F`, on a message `M` of one string `a`.
        let field = [entry(1, b"a"), vec![3 << 3, 1, 5 << 3, 9]].concat();
        let message = [entry(1, b"M"), entry(2, &field)].concat();
        let method = [entry(1, b"F"), entry(2, b".t.M"), entry(3, b".t.M")].concat();
        let service = [entry(1, b"S"), entry(2, &method)].concat();
        let file = [entry(2, b"t"), entry(4, &message), entry(6, &service)].concat();
        let descriptors = DescriptorSet::from_bytes(&entry(1, &file)).unwrap();
        let mut config = GrpcSiteConfig::default();
        config.limits.reject_unknown_fields = false;
        let guard = GrpcGuard::with_descriptors(config, Some(descriptors)).unwrap();
        let body = [entry(1, b"declared"), entry(9, b"undeclared")].concat();
        let guards = guard
            .extract_single_frame("/t.S/F", None, (0, &body), &mut 0, &mut 0)
            .unwrap();
        assert_eq!(guards.values.len(), 1);
        // With the guard's own reading, and without one.
        for report in [Some(guards), None] {
            let values = guard
                .waf_values("/t.S/F", None, (0, &body), report)
                .unwrap();
            for text in ["declared", "undeclared"] {
                assert!(values.iter().any(|v| v.1 == text), "{values:?}");
            }
            assert!(values.iter().any(|v| v.0 == "GRPC_FIELD:a"), "{values:?}");
        }
        assert_eq!(
            guard.waf_values("/t.S/F", None, (0, &[0xff; 4]), None),
            None
        );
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
        let mut cfg = GrpcSiteConfig::default();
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
        let waf = crate::waf::Waf::load(
            &crate::waf::WafConfig {
                crs: None,
                semantic: true,
                before_crs: Vec::new(),
                rules: vec![],
            },
            1 << 20,
            "",
        )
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
                scope: None,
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
