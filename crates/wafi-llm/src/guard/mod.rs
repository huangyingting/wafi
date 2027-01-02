//! LLM traffic protection: sensitive data and credentials in prompts and
//! completions (log, redact or block), prompt-injection heuristics, and
//! Azure AI Content Safety. Streams are filtered as they flow: text is
//! released only once no detector could still match across the boundary.

pub mod content_safety;
pub mod detectors;
pub mod injection;
pub mod injection_model;
pub mod normalize;

mod api_shapes;
#[cfg(test)]
mod cross_oracle;
mod cross_scan;
#[cfg(test)]
mod cross_tests;
mod encoded;
mod join;
mod json_escape;
mod place;
mod request;
mod response;
mod schema;
mod stage;
mod stitch;
mod stream;

pub use self::place::{Place, Unread};
pub(crate) use self::schema::MAX_CONTENT_PARTS_PER_MESSAGE;
pub use self::stream::StreamFilter;

use serde::Deserialize;
use wafi_common::json::Value;

use self::content_safety::{ContentSafety, ContentSafetyConfig};
use self::injection::InjectionDetector;
use self::injection_model::{InjectionModel, InjectionModelConfig};
use self::json_escape::{trailing_incomplete_json_escape, unescape_json_with_map};
use self::stage::Stage;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Off,
    /// Record (audit log, request log) and pass.
    Detect,
    /// Replace the text with `[REDACTED:<kind>]`.
    Redact,
    Block,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Detect => "detect",
            Mode::Redact => "redact",
            Mode::Block => "block",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageConfig {
    /// Personal data (`pii_types`).
    #[serde(default)]
    pub pii: Mode,
    /// Credentials: API keys, tokens, private keys, connection strings.
    #[serde(default)]
    pub secrets: Mode,
    /// Prompt-injection heuristics (input only; log or block).
    #[serde(default)]
    pub injection: Mode,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Input,
    Output,
    #[default]
    Both,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternConfig {
    pub name: String,
    pub regex: String,
    pub mode: Mode,
    #[serde(default)]
    pub scope: Scope,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Prompts (all message roles; injection: user and tool messages).
    #[serde(default)]
    pub input: StageConfig,
    /// Completions, streamed or not.
    #[serde(default)]
    pub output: StageConfig,
    /// Personal-data detectors; default all but ip_address.
    pub pii_types: Option<Vec<String>>,
    /// Your own patterns (project names, customer IDs, ...).
    #[serde(default)]
    pub patterns: Vec<PatternConfig>,
    pub content_safety: Option<ContentSafetyConfig>,
    /// Prompt-injection classifier run in the gateway (user and tool
    /// messages).
    pub injection_model: Option<InjectionModelConfig>,
}

#[inline]
fn is_tool_arg_name(name: &str) -> bool {
    name == "function_call" || name.starts_with("tool:") || name.starts_with("tool_custom:")
}

/// What inspection found (kinds and modes only, never the values).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// "<mode>:<kind>" entries, deduplicated.
    pub findings: Vec<String>,
    /// A check could not run and was let through (`fail_open`).
    pub unchecked: bool,
}

impl Report {
    fn add(&mut self, mode: Mode, kind: &str) {
        let entry = format!("{}:{kind}", mode.as_str());
        if !self.findings.contains(&entry) {
            self.findings.push(entry);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// Whether an answer with these findings may be served again: checked,
    /// and nothing found but what was redacted from it.
    pub(crate) fn repeatable(&self) -> bool {
        !self.unchecked && self.findings.iter().all(|f| f.starts_with("redact:"))
    }

    pub fn summary(&self) -> String {
        self.findings.join(",")
    }

    /// The strongest action taken.
    pub fn action(&self) -> &'static str {
        if self.findings.iter().any(|f| f.starts_with("block:")) {
            "block"
        } else if self.findings.iter().any(|f| f.starts_with("redact:")) {
            "redact"
        } else {
            "detect"
        }
    }
}

/// A refused prompt.
#[derive(Debug, PartialEq, Eq)]
pub struct Blocked {
    /// 400 for content, 503 when a required check is unavailable.
    pub status: u16,
    pub reason: String,
    pub report: Report,
}

pub struct LlmGuard {
    input: Stage,
    output: Stage,
    injection: Mode,
    injections: InjectionDetector,
    content_safety: Option<ContentSafety>,
    injection_model: Option<InjectionModel>,
    /// Judges tool and function results in `injection_model`'s place.
    tool_model: Option<InjectionModel>,
    generation: u64,
}

trait OutputSink {
    fn push_key(&mut self, k: &str);
    fn push_value(&mut self, field: &str, v: &str);
}

impl OutputSink for String {
    fn push_key(&mut self, k: &str) {
        if !self.is_empty() {
            self.push('\n');
        }
        self.push_str(k);
    }

    fn push_value(&mut self, _field: &str, v: &str) {
        if !self.is_empty() {
            self.push('\n');
        }
        self.push_str(v);
    }
}

#[derive(Default)]
struct ExtraStreamSink {
    text: String,
    keys: Vec<String>,
    values: Vec<(String, String)>,
}

impl OutputSink for ExtraStreamSink {
    fn push_key(&mut self, k: &str) {
        self.text.push_key(k);
        self.keys.push(k.to_string());
    }

    fn push_value(&mut self, field: &str, v: &str) {
        self.text.push_value(field, v);
        self.values.push((field.to_string(), v.to_string()));
    }
}

impl LlmGuard {
    pub fn compile(config: &LlmConfig) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !matches!(config.input.injection, Mode::Redact),
            "llm.input.injection can be off, log or block"
        );
        anyhow::ensure!(
            config.output.injection == Mode::Off,
            "llm.output.injection is not supported"
        );
        for p in &config.patterns {
            anyhow::ensure!(!p.name.is_empty(), "llm.patterns need a name");
        }
        Ok(Self {
            input: Stage::compile(&config.input, config, Scope::Input)?,
            output: Stage::compile(&config.output, config, Scope::Output)?,
            injection: config.input.injection,
            injections: InjectionDetector::default(),
            content_safety: config
                .content_safety
                .clone()
                .map(ContentSafety::new)
                .transpose()?,
            injection_model: config
                .injection_model
                .clone()
                .map(InjectionModel::load)
                .transpose()
                .map_err(|e| e.context("llm.injection_model"))?,
            tool_model: config
                .injection_model
                .as_ref()
                .map(InjectionModel::load_tool)
                .transpose()
                .map_err(|e| e.context("llm.injection_model"))?
                .flatten(),
            generation: {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
        })
    }

    /// Which compiled guard this is: a reloaded policy's differs.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub fn injection_model(&self) -> Option<&InjectionModel> {
        self.injection_model.as_ref()
    }

    /// The model judging tool results, when one is configured.
    pub fn tool_model(&self) -> Option<&InjectionModel> {
        self.tool_model.as_ref()
    }

    /// Whether completions need inspecting.
    pub fn inspects_output(&self) -> bool {
        !self.output.is_empty()
            || self
                .content_safety
                .as_ref()
                .is_some_and(|c| c.config.check_output)
    }

    /// With output protection on, a request may not ask for log
    /// probabilities (see [`schema::drop_logprobs`]): the parameters are removed.
    /// True when it had asked.
    pub fn strip_logprob_params(&self, json: &mut Value) -> bool {
        if !self.inspects_output() {
            return false;
        }
        let Some(fields) = json.as_object_mut() else {
            return false;
        };
        let mut asked = false;
        for name in schema::LOGPROB_PARAMS {
            if let Some(value) = fields.remove(name) {
                asked |= !matches!(value, Value::Null | Value::Bool(false));
            }
        }
        asked
    }

    /// The filter for a streamed completion, when output is protected.
    pub fn stream_filter(self: &std::sync::Arc<Self>, chat: bool) -> Option<StreamFilter> {
        self.inspects_output()
            .then(|| StreamFilter::new(self.clone(), chat))
    }
}

#[cfg(test)]
mod tests;
