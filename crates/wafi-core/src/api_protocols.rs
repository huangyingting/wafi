//! GraphQL & gRPC (Protobuf) deep protocol API security guards (Issue #151).
//!
//! Wraps `wafi_inspect::graphql` and `wafi_inspect::protobuf` with per-site
//! enforcement (`detect` | `block`), optional `FileDescriptorSet` loading, and
//! `wafi_semantic::Engine` payload analysis on all extracted `GQL_ARG:*`,
//! `GQL_VAR:*`, and `GRPC_FIELD:*` values.

use std::path::PathBuf;

use anyhow::Context;
use serde::Deserialize;
use wafi_common::json;
use wafi_http::router::{IntoResponse, Json, Response};
use wafi_http_types::StatusCode;
use wafi_inspect::graphql::{self, GraphQlConfig, GraphQlReport};
use wafi_inspect::protobuf::{self, DescriptorSet, GrpcConfig, GrpcReport};
use wafi_semantic::{Config as SemanticConfig, Engine as SemanticEngine, Tier};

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
    /// Run `wafi-semantic` across extracted `GQL_ARG:*` and `GQL_VAR:*` values
    /// (default `true`).
    #[serde(default = "default_true")]
    pub semantic_inspect: bool,
    /// Minimum `wafi-semantic` tier (`low` | `medium` | `high`, default `medium`).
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
    /// Run `wafi-semantic` across extracted `GRPC_FIELD:*` text values
    /// (default `true`).
    #[serde(default = "default_true")]
    pub semantic_inspect: bool,
    /// Minimum `wafi-semantic` tier (`low` | `medium` | `high`, default `medium`).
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

fn build_semantic_engine(enabled: bool, tier_str: &str) -> anyhow::Result<Option<SemanticEngine>> {
    if !enabled {
        return Ok(None);
    }
    let tier = Tier::parse(tier_str.trim()).ok_or_else(|| {
        anyhow::anyhow!("invalid semantic_tier {tier_str:?}: expected low, medium or high")
    })?;
    let mut cfg = SemanticConfig::default().with_decode();
    cfg.min_tier = tier;
    Ok(Some(SemanticEngine::new(cfg)))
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
    semantic: Option<SemanticEngine>,
}

impl GraphQlGuard {
    pub fn compile(config: GraphQlSiteConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !config.paths.is_empty(),
            "api.graphql.paths must contain at least one path"
        );
        let semantic = build_semantic_engine(config.semantic_inspect, &config.semantic_tier)?;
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
    /// anti-DoS policies and optional `wafi-semantic` scanning of projected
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
        })?;

        if let Some(engine) = &self.semantic {
            for val in &report.values {
                if val.name == "GQL_OP" {
                    continue;
                }
                if let Some(hit) = engine.detect(val.value.as_bytes()) {
                    return Err(GraphQlRefusal {
                        rule: format!("graphql.semantic.{}", hit.finding.construct),
                        status: 403,
                        message: format!(
                            "GraphQL {} triggered {} ({} tier)",
                            val.name,
                            hit.finding.construct,
                            hit.finding.tier.as_str()
                        ),
                        operation: report.operations.first().cloned(),
                    });
                }
            }
        }
        Ok(report)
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

/// Compiled per-site gRPC / Protobuf guard.
pub struct GrpcGuard {
    pub config: GrpcSiteConfig,
    descriptors: Option<DescriptorSet>,
    semantic: Option<SemanticEngine>,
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
        let semantic = build_semantic_engine(config.semantic_inspect, &config.semantic_tier)?;
        Ok(Self {
            config,
            descriptors,
            semantic,
        })
    }

    /// Construct directly with an in-memory [`DescriptorSet`] (for tests).
    pub fn with_descriptors(
        config: GrpcSiteConfig,
        descriptors: Option<DescriptorSet>,
    ) -> anyhow::Result<Self> {
        let semantic = build_semantic_engine(config.semantic_inspect, &config.semantic_tier)?;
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
        .map_err(|v| GrpcRefusal {
            rule: v.kind.as_str().to_string(),
            grpc_status: v.kind.grpc_status(),
            message: v.message,
            service: v.service,
            method: v.method,
        })?;
        Ok((rep.service, rep.method))
    }

    /// Inspect gRPC framing + Protobuf payload bytes (schema-aware or
    /// zero-config) and run `wafi-semantic` on extracted `GRPC_FIELD:*` text.
    pub fn inspect_body(
        &self,
        path: &str,
        grpc_encoding: Option<&str>,
        body: &[u8],
    ) -> Result<GrpcReport, GrpcRefusal> {
        let report = protobuf::inspect_grpc_request_with_encoding(
            path,
            grpc_encoding,
            body,
            self.descriptors.as_ref(),
            &self.config.limits,
        )
        .map_err(|v| GrpcRefusal {
            rule: v.kind.as_str().to_string(),
            grpc_status: v.kind.grpc_status(),
            message: v.message,
            service: v.service,
            method: v.method,
        })?;

        if let Some(engine) = &self.semantic {
            for field in &report.values {
                if let Some(hit) = engine.detect(field.value.as_bytes()) {
                    return Err(GrpcRefusal {
                        rule: format!("grpc.semantic.{}", hit.finding.construct),
                        grpc_status: crate::grpc::code::PERMISSION_DENIED,
                        message: format!(
                            "gRPC {} triggered {} ({} tier)",
                            field.name,
                            hit.finding.construct,
                            hit.finding.tier.as_str()
                        ),
                        service: Some(report.service.clone()),
                        method: Some(report.method.clone()),
                    });
                }
            }
        }
        Ok(report)
    }

    /// Inspect a single complete gRPC frame (`compressed` flag + `payload`)
    /// incrementally while maintaining cumulative `frames_inspected` and
    /// `fields_decoded` counters across the stream.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_single_frame(
        &self,
        path: &str,
        grpc_encoding: Option<&str>,
        compressed: u8,
        payload: &[u8],
        frames_inspected: &mut usize,
        fields_decoded: &mut usize,
    ) -> Result<GrpcReport, GrpcRefusal> {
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
        .map_err(|v| GrpcRefusal {
            rule: v.kind.as_str().to_string(),
            grpc_status: v.kind.grpc_status(),
            message: v.message,
            service: v.service,
            method: v.method,
        })?;

        if let Some(engine) = &self.semantic {
            for field in &report.values {
                if let Some(hit) = engine.detect(field.value.as_bytes()) {
                    return Err(GrpcRefusal {
                        rule: format!("grpc.semantic.{}", hit.finding.construct),
                        grpc_status: crate::grpc::code::PERMISSION_DENIED,
                        message: format!(
                            "gRPC {} triggered {} ({} tier)",
                            field.name,
                            hit.finding.construct,
                            hit.finding.tier.as_str()
                        ),
                        service: Some(report.service.clone()),
                        method: Some(report.method.clone()),
                    });
                }
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
