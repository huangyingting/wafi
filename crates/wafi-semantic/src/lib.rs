//! Semantic detection: does a value, placed where an application might put
//! it, form a working attack in that language? (`docs/waf/semantic-engine.md`)
//!
//! Pipeline per inspected value:
//! `value -> 1 decode (bounded) -> 2 guess (byte profile) -> 3 analyse (per language) -> 4 judge -> finding`
//!
//! Pure and I/O-free: byte slices in, findings out. Every analyser and decoder
//! is linear in its input, iterative (no unbounded recursion), and budgeted.
#![forbid(unsafe_code)]

pub mod code;
pub mod context;
pub mod declarative;
pub mod decode;
pub mod deser;
pub(crate) mod js;
pub mod ldap;
pub mod lookup;
pub mod nosql;
pub mod path;
pub mod profile;
pub mod response;
pub mod shell;
pub mod sql;
pub mod ssrf;
pub mod template;
pub mod xml;
pub mod xpath;
pub mod xss;

use decode::{DecodeConfig, DecodeStep, Variant};
use profile::{ByteClass, ByteProfile};

/// How sure and how dangerous a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Suspicious tokens only.
    Low,
    /// A valid injection fragment.
    Medium,
    /// A complete, dangerous construct.
    High,
}

impl Tier {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Target attack language / analyser family (13 dedicated languages, #164).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Language {
    Sql = 0,
    Lookup = 1,
    Path = 2,
    Xss = 3,
    Shell = 4,
    Template = 5,
    NoSql = 6,
    Ssrf = 7,
    Xml = 8,
    Deser = 9,
    Ldap = 10,
    XPath = 11,
    Code = 12,
}

impl Language {
    pub const ALL: [Language; 13] = [
        Language::Sql,
        Language::Lookup,
        Language::Path,
        Language::Xss,
        Language::Shell,
        Language::Template,
        Language::NoSql,
        Language::Ssrf,
        Language::Xml,
        Language::Deser,
        Language::Ldap,
        Language::XPath,
        Language::Code,
    ];

    pub const PHASE1: [Language; 3] = [Language::Sql, Language::Lookup, Language::Path];
    pub const PHASE2: [Language; 2] = [Language::Xss, Language::Shell];
    pub const PHASE3: [Language; 4] = [
        Language::Template,
        Language::NoSql,
        Language::Ssrf,
        Language::Xml,
    ];
    pub const PHASE4: [Language; 4] = [
        Language::Deser,
        Language::Ldap,
        Language::XPath,
        Language::Code,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Lookup => "lookup",
            Self::Path => "path",
            Self::Xss => "xss",
            Self::Shell => "shell",
            Self::Template => "template",
            Self::NoSql => "nosql",
            Self::Ssrf => "ssrf",
            Self::Xml => "xml",
            Self::Deser => "deser",
            Self::Ldap => "ldap",
            Self::XPath => "xpath",
            Self::Code => "code",
        }
    }

    /// Parse a language name or common WAF alias (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sql" | "sqli" => Some(Self::Sql),
            "lookup" | "log4j" | "el" | "spel" | "ognl" => Some(Self::Lookup),
            "path" | "lfi" | "traversal" => Some(Self::Path),
            "xss" | "html" | "js" => Some(Self::Xss),
            "shell" | "rce" | "cmd" | "cmdi" => Some(Self::Shell),
            "template" | "ssti" => Some(Self::Template),
            "nosql" | "mongo" | "mongodb" => Some(Self::NoSql),
            "ssrf" | "url" => Some(Self::Ssrf),
            "xml" | "xxe" => Some(Self::Xml),
            "deser" | "deserialization" | "deserialize" | "proto" => Some(Self::Deser),
            "ldap" | "ldapi" => Some(Self::Ldap),
            "xpath" | "xpathi" => Some(Self::XPath),
            "code" | "codei" | "php" => Some(Self::Code),
            _ => None,
        }
    }

    /// Transitional parser for rule configurations (#164): legacy umbrella names
    /// (`nosql`, `lookup`, `xml`, `template`) expand to include their split-out
    /// Phase 4 sibling (`Deser`, `Ldap`, `XPath`, `Code`) and return `used_legacy = true`.
    pub fn parse_compat(s: &str) -> Option<(LanguageSet, bool)> {
        let lang = Self::parse(s)?;
        match lang {
            Self::NoSql => Some((LanguageSet::single(Self::NoSql).with(Self::Deser), true)),
            Self::Lookup => Some((LanguageSet::single(Self::Lookup).with(Self::Ldap), true)),
            Self::Xml => Some((LanguageSet::single(Self::Xml).with(Self::XPath), true)),
            Self::Template => Some((LanguageSet::single(Self::Template).with(Self::Code), true)),
            other => Some((LanguageSet::single(other), false)),
        }
    }

    #[inline]
    const fn bit(self) -> u16 {
        1u16 << (self as u8)
    }
}

/// Bitset of enabled [`Language`] analysers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanguageSet(u16);

impl LanguageSet {
    pub const EMPTY: Self = Self(0);
    pub const PHASE1: Self =
        Self(Language::Sql.bit() | Language::Lookup.bit() | Language::Path.bit());
    pub const PHASE2: Self = Self(Language::Xss.bit() | Language::Shell.bit());
    pub const PHASE3: Self = Self(
        Language::Template.bit()
            | Language::NoSql.bit()
            | Language::Ssrf.bit()
            | Language::Xml.bit(),
    );
    pub const PHASE4: Self = Self(
        Language::Deser.bit() | Language::Ldap.bit() | Language::XPath.bit() | Language::Code.bit(),
    );
    pub const ALL: Self = Self(Self::PHASE1.0 | Self::PHASE2.0 | Self::PHASE3.0 | Self::PHASE4.0);

    #[inline]
    pub const fn single(lang: Language) -> Self {
        Self(lang.bit())
    }

    #[inline]
    pub const fn with(self, lang: Language) -> Self {
        Self(self.0 | lang.bit())
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn without(self, lang: Language) -> Self {
        Self(self.0 & !lang.bit())
    }

    #[inline]
    pub const fn contains(self, lang: Language) -> bool {
        (self.0 & lang.bit()) != 0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = Language> {
        Language::ALL
            .into_iter()
            .filter(move |&lang| self.contains(lang))
    }
}

impl Default for LanguageSet {
    fn default() -> Self {
        Self::ALL
    }
}

/// What a single language analyser found in one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub tier: Tier,
    /// Stable name of the construct, such as `sql.union_select`.
    pub construct: &'static str,
    /// Where the value was assumed to be spliced, such as `single_quoted`.
    pub context: &'static str,
    /// The bytes of the input (or decoded variant) that hold the injected part.
    pub span: std::ops::Range<usize>,
}

impl Finding {
    /// Whether this finding is a fail-closed budget exhaustion report.
    pub fn is_over_budget(&self) -> bool {
        self.construct.ends_with(".over_budget")
    }
}

/// Record that inspection did not cover the entire input due to a budget cap (#158).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompleteInspection {
    /// Language whose budget was reached, or `None` for decoding / engine-wide budgets.
    pub language: Option<Language>,
    /// Stable machine-readable reason (`scan_bytes_truncated`, `decode_budget`, `engine_work_budget`, etc.).
    pub reason: &'static str,
    /// Bytes actually inspected before hitting the cap.
    pub scanned_bytes: usize,
    /// Total length of the input or variant.
    pub input_bytes: usize,
}

/// Outcome of inspecting a single value with one [`Analyser`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalysisOutcome {
    pub finding: Option<Finding>,
    pub incomplete: Option<IncompleteInspection>,
}

/// A finding emitted by the multi-language [`Engine`], carrying language,
/// decoding provenance, matched snippet, and secondary language matches (#167).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedFinding {
    pub language: Language,
    pub finding: Finding,
    /// Sequence of decoding steps applied to reach the matched variant (empty
    /// when matched on the raw input).
    pub decode_path: Vec<DecodeStep>,
    /// Bounded UTF-8 snippet (`<= 128` bytes) sliced from the exact raw or decoded
    /// variant at `finding.span`, so callers can audit what matched even after decoding.
    pub matched_snippet: String,
    /// True when `finding.span` indexes directly into the original raw input bytes.
    pub span_is_raw: bool,
    /// `finding.span` in the raw input: the span itself for a raw finding,
    /// mapped back through the decoder's splices for a decoded one (bounds
    /// inside a decoded region widen to the region). `None` only for
    /// caller-supplied variants, whose origin is unknown (#167).
    pub raw_span: Option<std::ops::Range<usize>>,
    /// Other languages that also produced a finding at the same tier on this value.
    pub also_matched: LanguageSet,
}

/// Complete inspection result for one value, separating findings from incomplete
/// inspection notices (#158, #167).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InspectionReport {
    /// Single highest-tier finding across all enabled languages.
    pub best: Option<DetailedFinding>,
    /// Highest-tier finding per matching language.
    pub findings: Vec<DetailedFinding>,
    /// Any budget/truncation limits encountered during decoding or analysis.
    pub incomplete: Vec<IncompleteInspection>,
}

impl InspectionReport {
    /// True when every enabled analyser and decoder ran to completion without truncation.
    pub fn is_complete(&self) -> bool {
        self.incomplete.is_empty()
    }
}

/// Extract a bounded `<= 128`-byte UTF-8 lossy snippet for `bytes[span]`.
pub(crate) fn make_snippet(bytes: &[u8], span: std::ops::Range<usize>) -> String {
    const MAX_SNIPPET_BYTES: usize = 128;
    let start = span.start.min(bytes.len());
    let end = span.end.min(bytes.len()).max(start);
    let sub = &bytes[start..end.min(start + MAX_SNIPPET_BYTES)];
    let mut s = String::from_utf8_lossy(sub).into_owned();
    if s.len() > MAX_SNIPPET_BYTES {
        let mut cut = MAX_SNIPPET_BYTES;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// Common contract implemented by every semantic language analyser.
pub trait Analyser: Send + Sync {
    fn language(&self) -> Language;
    /// Step 2 (guess): O(1) check against precomputed byte classes.
    fn maybe_matches(&self, profile: &ByteProfile) -> bool;
    /// Steps 3–4 (analyse + judge): bounded, linear-time, non-recursive.
    fn detect(&self, input: &[u8]) -> Option<Finding>;
    /// Steps 3–4 reusing an already-computed [`ByteProfile`] for `input`.
    fn detect_with_profile(&self, input: &[u8], _profile: &ByteProfile) -> Option<Finding> {
        self.detect(input)
    }
    /// Steps 3–4 returning both any finding and any incomplete-inspection notice (#158).
    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        AnalysisOutcome {
            finding: self.detect_with_profile(input, profile),
            incomplete: None,
        }
    }
}

/// Configuration for the multi-language semantic [`Engine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub languages: LanguageSet,
    pub min_tier: Tier,
    /// Optional bounded decoding pass before analysis (`None` inspects raw bytes only).
    pub decode: Option<DecodeConfig>,
    /// The values are texts that people write (parameters, not headers or
    /// cookies): a harmless command in a Markdown code span of a sentence
    /// (``Use `kubectl get pods` to ...``) is reported as
    /// `shell.markdown_code_span` at [`Tier::Low`] whatever `min_tier` is, so
    /// that a rule can log it (#177). Default `false`.
    pub markdown: bool,
    /// Whether `*.over_budget` findings are reported (default `true`, fail-closed).
    pub fail_closed_over_budget: bool,
    /// Cumulative work budget (in analysed variant-bytes across all analysers)
    /// per value; prevents CPU amplification across large multi-variant inputs (#157).
    pub max_work_bytes: usize,
    /// Optional out-of-band (OAST) callback domains (e.g. `interact.sh`,
    /// `oastify.com`, `burpcollaborator.net`) flagged as `Tier::High`
    /// (`ssrf.oast_domain`) by [`Language::Ssrf`]. Empty by default.
    pub ssrf_oast_domains: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            languages: LanguageSet::ALL,
            min_tier: Tier::Medium,
            decode: None,
            markdown: false,
            fail_closed_over_budget: true,
            max_work_bytes: 64 * 1024 * 1024,
            ssrf_oast_domains: Vec::new(),
        }
    }
}

impl Config {
    /// Enable bounded decoding with default budgets.
    pub fn with_decode(mut self) -> Self {
        self.decode = Some(DecodeConfig::default());
        self
    }

    /// Accept harmless commands in Markdown code spans ([`Config::markdown`]).
    pub fn with_markdown(mut self) -> Self {
        self.markdown = true;
        self
    }

    pub fn with_languages(mut self, languages: LanguageSet) -> Self {
        self.languages = languages;
        self
    }

    pub fn with_min_tier(mut self, min_tier: Tier) -> Self {
        self.min_tier = min_tier;
        self
    }

    pub fn with_max_work_bytes(mut self, max_work_bytes: usize) -> Self {
        self.max_work_bytes = max_work_bytes;
        self
    }

    /// Configure opt-in OAST / external callback domains for SSRF detection.
    pub fn with_ssrf_oast_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.ssrf_oast_domains = domains
            .into_iter()
            .map(|d| d.into().trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        self
    }
}

/// Multi-language semantic detection pipeline (`decode -> guess -> analyse -> judge`).
#[derive(Debug, Clone)]
pub struct Engine {
    config: Config,
}

static ALL_ANALYSERS: [&dyn Analyser; 13] = [
    &sql::SqlAnalyser,
    &lookup::LookupAnalyser,
    &path::PathAnalyser,
    &xss::XssAnalyser,
    &shell::ShellAnalyser,
    &template::TemplateAnalyser,
    &nosql::NoSqlAnalyser,
    &ssrf::SsrfAnalyser,
    &xml::XmlAnalyser,
    &deser::DeserAnalyser,
    &ldap::LdapAnalyser,
    &xpath::XPathAnalyser,
    &code::CodeAnalyser,
];

/// Evaluation order for [`Engine::detect`]: outermost container languages first
/// so compound payloads (e.g. XXE wrapping `file://`, JNDI wrapping `ldap://`,
/// XMLDecoder/XStream before generic XSS, PHP/Python code before XSS, SSTI
/// wrapping shell/path, shell wrapping `/etc/passwd`, SSRF wrapping paths)
/// attribute cleanly to the primary injection language.
const DETECT_ORDER: [Language; 13] = [
    Language::Xml,
    Language::Lookup,
    Language::Template,
    Language::Deser,
    Language::Code,
    Language::Xss,
    Language::NoSql,
    Language::Sql,
    Language::XPath,
    Language::Ldap,
    Language::Shell,
    Language::Ssrf,
    Language::Path,
];

/// Return the built-in analyser for `language`.
pub fn analyser(language: Language) -> &'static dyn Analyser {
    ALL_ANALYSERS[language as usize]
}

impl Default for Engine {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl Engine {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Run enabled analysers across the raw value (and decoded variants if
    /// configured) and return the single highest-tier finding at or above
    /// `config.min_tier`.
    pub fn detect(&self, input: &[u8]) -> Option<DetailedFinding> {
        self.detect_with_languages(input, self.config.languages)
    }

    /// Run enabled analysers and return a full [`InspectionReport`] including
    /// all per-language findings, matched snippets, secondary language attribution,
    /// and any [`IncompleteInspection`] notices (#158, #167).
    pub fn inspect(&self, input: &[u8]) -> InspectionReport {
        self.inspect_with_languages(input, self.config.languages)
    }

    /// Inspect `input` reusing caller-supplied pre-decoded variants (e.g. from
    /// `wafi-inspect`'s shared decoder), avoiding duplicate decoding (#161, #167).
    pub fn inspect_with_variants(
        &self,
        input: &[u8],
        external_variants: &[Variant],
    ) -> InspectionReport {
        self.inspect_internal(
            input,
            self.config.languages,
            self.config.languages,
            Some(external_variants),
        )
    }

    /// Context-aware detection for a single request field (surface + optional name/content-type/kind).
    pub fn detect_field(
        &self,
        ctx: &context::FieldContext<'_>,
        value: &[u8],
    ) -> Option<DetailedFinding> {
        context::detect_field(self, ctx, value)
    }

    /// Context-aware full inspection for a single request field.
    pub fn inspect_field(&self, ctx: &context::FieldContext<'_>, value: &[u8]) -> InspectionReport {
        context::inspect_field(self, ctx, value)
    }

    /// Whole-request semantic analysis with surface-aware detection, deterministic
    /// cross-surface HPP split-payload assembly, and conservative correlation.
    pub fn detect_request(&self, fields: &[context::Field<'_>]) -> context::RequestVerdict {
        context::detect_request(self, fields)
    }

    pub(crate) fn detect_with_languages(
        &self,
        input: &[u8],
        languages: LanguageSet,
    ) -> Option<DetailedFinding> {
        if input.is_empty() || languages.is_empty() {
            return None;
        }
        let raw_profile = ByteProfile::of(input);
        let mut best: Option<DetailedFinding> = None;
        let mut work_left = self.config.max_work_bytes;
        let mut incomplete = Vec::new();
        self.inspect_slice_with_profile_langs(
            input,
            0,
            &raw_profile,
            &[],
            languages,
            &mut work_left,
            &mut best,
            None,
            &mut incomplete,
        );
        if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
            return best;
        }
        if let Some(ref dcfg) = self.config.decode {
            let decoded = decode::decode_variants_with_profile(input, &raw_profile, dcfg);
            let mut in_parts = vec![false; decoded.variants.len()];
            for (k, (variant, vprofile)) in
                decoded.variants.iter().zip(&decoded.profiles).enumerate()
            {
                if work_left == 0 {
                    if best.is_none()
                        && self.config.fail_closed_over_budget
                        && Tier::Medium >= self.config.min_tier
                        && let Some(lang) =
                            DETECT_ORDER.into_iter().find(|&l| languages.contains(l))
                    {
                        best = Some(Self::make_engine_over_budget(
                            lang,
                            &variant.bytes,
                            &variant.path,
                        ));
                    }
                    break;
                }
                self.inspect_variant(
                    variant,
                    vprofile,
                    decoded.changes.get(k).and_then(Option::as_ref),
                    &mut in_parts[..=k],
                    languages,
                    &mut work_left,
                    &mut best,
                    None,
                    &mut incomplete,
                );
                if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
                    break;
                }
            }
        }
        if let Some(ref mut b) = best {
            self.fill_raw_span(input, b);
        }
        best
    }

    /// Map a decoded finding's span back to `input` by replaying its decode
    /// path with splices recorded (`decode::span_map`, #167).
    fn fill_raw_span(&self, input: &[u8], d: &mut DetailedFinding) {
        if d.raw_span.is_some() || d.decode_path.is_empty() {
            return;
        }
        if let Some(ref dcfg) = self.config.decode
            && let Some((_, map)) = decode::span_map(input, &d.decode_path, dcfg)
        {
            d.raw_span = Some(map.to_raw(d.finding.span.clone()));
        }
    }

    pub(crate) fn inspect_with_languages(
        &self,
        input: &[u8],
        languages: LanguageSet,
    ) -> InspectionReport {
        self.inspect_internal(input, languages, languages, None)
    }

    pub(crate) fn inspect_with_raw_and_variant_languages(
        &self,
        input: &[u8],
        raw_languages: LanguageSet,
        variant_languages: LanguageSet,
    ) -> InspectionReport {
        self.inspect_internal(input, raw_languages, variant_languages, None)
    }

    fn make_engine_over_budget(
        lang: Language,
        bytes: &[u8],
        path: &[DecodeStep],
    ) -> DetailedFinding {
        DetailedFinding {
            language: lang,
            finding: Finding {
                tier: Tier::Medium,
                construct: "engine.over_budget",
                context: "engine",
                span: 0..bytes.len(),
            },
            decode_path: path.to_vec(),
            matched_snippet: make_snippet(bytes, 0..bytes.len()),
            span_is_raw: path.is_empty(),
            raw_span: path.is_empty().then_some(0..bytes.len()),
            also_matched: LanguageSet::EMPTY,
        }
    }

    fn inspect_internal(
        &self,
        input: &[u8],
        raw_languages: LanguageSet,
        variant_languages: LanguageSet,
        external_variants: Option<&[Variant]>,
    ) -> InspectionReport {
        if input.is_empty() || (raw_languages.is_empty() && variant_languages.is_empty()) {
            return InspectionReport::default();
        }
        let raw_profile = ByteProfile::of(input);
        let mut per_lang: [Option<DetailedFinding>; 13] = Default::default();
        let mut unused_best = None;
        let mut work_left = self.config.max_work_bytes;
        let mut incomplete = Vec::new();

        self.inspect_slice_with_profile_langs(
            input,
            0,
            &raw_profile,
            &[],
            raw_languages,
            &mut work_left,
            &mut unused_best,
            Some(&mut per_lang),
            &mut incomplete,
        );

        let owned_variants;
        let owned_profiles: Vec<ByteProfile>;
        let mut changes = Vec::new();
        let (variants, profiles): (&[Variant], &[ByteProfile]) =
            if let Some(ext) = external_variants {
                owned_profiles = ext.iter().map(|v| ByteProfile::of(&v.bytes)).collect();
                (ext, &owned_profiles)
            } else if let Some(ref dcfg) = self.config.decode {
                let decoded = decode::decode_variants_with_profile(input, &raw_profile, dcfg);
                if decoded.over_budget {
                    incomplete.push(IncompleteInspection {
                        language: None,
                        reason: "decode_budget",
                        scanned_bytes: input.len(),
                        input_bytes: input.len(),
                    });
                }
                owned_variants = decoded.variants;
                owned_profiles = decoded.profiles;
                changes = decoded.changes;
                (&owned_variants, &owned_profiles)
            } else {
                (&[], &[])
            };

        let mut in_parts = vec![false; variants.len()];
        for (k, (variant, vprofile)) in variants.iter().zip(profiles).enumerate() {
            if work_left == 0 {
                incomplete.push(IncompleteInspection {
                    language: None,
                    reason: "engine_work_budget",
                    scanned_bytes: self.config.max_work_bytes,
                    input_bytes: input.len(),
                });
                if self.config.fail_closed_over_budget
                    && Tier::Medium >= self.config.min_tier
                    && per_lang.iter().all(Option::is_none)
                    && let Some(lang) = DETECT_ORDER
                        .into_iter()
                        .find(|&l| variant_languages.contains(l))
                {
                    per_lang[lang as usize] = Some(Self::make_engine_over_budget(
                        lang,
                        &variant.bytes,
                        &variant.path,
                    ));
                }
                break;
            }
            self.inspect_variant(
                variant,
                vprofile,
                changes.get(k).and_then(Option::as_ref),
                &mut in_parts[..=k],
                variant_languages,
                &mut work_left,
                &mut unused_best,
                Some(&mut per_lang),
                &mut incomplete,
            );
        }

        // Caller-supplied variants have no known origin in `input`.
        if external_variants.is_none() {
            for d in per_lang.iter_mut().flatten() {
                self.fill_raw_span(input, d);
            }
        }

        // Choose primary `best` in `DETECT_ORDER` and populate `also_matched` (#167).
        let mut best: Option<DetailedFinding> = None;
        for lang in DETECT_ORDER {
            if let Some(ref cand) = per_lang[lang as usize]
                && best
                    .as_ref()
                    .is_none_or(|cur| cand.finding.tier > cur.finding.tier)
            {
                best = Some(cand.clone());
            }
        }
        if let Some(ref mut b) = best {
            let mut also = LanguageSet::EMPTY;
            for lang in DETECT_ORDER {
                if lang != b.language
                    && let Some(ref cand) = per_lang[lang as usize]
                    && cand.finding.tier >= b.finding.tier
                {
                    also = also.with(lang);
                }
            }
            b.also_matched = also;
        }

        let findings: Vec<DetailedFinding> = per_lang.into_iter().flatten().collect();
        InspectionReport {
            best,
            findings,
            incomplete,
        }
    }

    /// Run enabled analysers across the raw value (and decoded variants if
    /// configured) and return the highest-tier finding per matching language
    /// at or above `config.min_tier`.
    pub fn analyze(&self, input: &[u8]) -> Vec<DetailedFinding> {
        self.inspect(input).findings
    }

    /// Analyse a decoded variant: whole, or, when it is binary and its
    /// changes are sparse, only the segments around them
    /// ([`variant_regions`], #171).
    #[allow(clippy::too_many_arguments)]
    fn inspect_variant(
        &self,
        variant: &Variant,
        profile: &ByteProfile,
        changes: Option<&decode::Changes>,
        read_in_parts: &mut [bool],
        languages: LanguageSet,
        work_left: &mut usize,
        best: &mut Option<DetailedFinding>,
        mut per_lang: Option<&mut [Option<DetailedFinding>; 13]>,
        incomplete: &mut Vec<IncompleteInspection>,
    ) {
        // Parts whose bytes the variant it was decoded from had, read in
        // parts too, were read there: only parts holding a change of the
        // last decoding are new.
        let regions = changes
            .filter(|_| profile.has_any(ByteClass::Nul as u32 | ByteClass::Control as u32))
            .and_then(|c| {
                let parent_in_parts = c.parent.is_some_and(|p| read_in_parts[p]);
                variant_regions(
                    &variant.bytes,
                    &c.all,
                    parent_in_parts.then_some(&c.last[..]),
                )
            });
        if let Some(slot) = read_in_parts.last_mut() {
            *slot = regions.is_some();
        }
        let Some(regions) = regions else {
            self.inspect_slice_with_profile_langs(
                &variant.bytes,
                0,
                profile,
                &variant.path,
                languages,
                work_left,
                best,
                per_lang,
                incomplete,
            );
            return;
        };
        // A segment read alone has a start the value does not have (a
        // quote or a comment opening it), so only its High findings count;
        // a lower one is a notice (`segment_finding`), never silent.
        let languages = match per_lang.as_deref() {
            Some(slots) => languages.iter().fold(LanguageSet::EMPTY, |set, lang| {
                match &slots[lang as usize] {
                    Some(d) if d.finding.tier == Tier::High => set,
                    _ => set.with(lang),
                }
            }),
            None => languages,
        };
        let mut found: [Option<DetailedFinding>; 13] = Default::default();
        let mut notices = Vec::new();
        let mut unused = None;
        for r in regions {
            let part = &variant.bytes[r.clone()];
            self.inspect_slice_with_profile_langs(
                part,
                r.start,
                &ByteProfile::of(part),
                &variant.path,
                languages,
                work_left,
                &mut unused,
                Some(&mut found),
                &mut notices,
            );
        }
        for lang in DETECT_ORDER {
            let Some(d) = found[lang as usize].take() else {
                continue;
            };
            if d.finding.tier < Tier::High {
                notices.push(IncompleteInspection {
                    language: Some(lang),
                    reason: "segment_finding",
                    scanned_bytes: variant.bytes.len(),
                    input_bytes: variant.bytes.len(),
                });
            } else if let Some(slots) = per_lang.as_deref_mut() {
                let slot = &mut slots[lang as usize];
                if slot
                    .as_ref()
                    .is_none_or(|cur| cur.finding.tier < Tier::High)
                {
                    *slot = Some(d);
                }
            } else if best
                .as_ref()
                .is_none_or(|cur| cur.finding.tier < Tier::High)
            {
                *best = Some(d);
            }
        }
        // One notice of a kind per variant, its size the variant's.
        for mut n in notices {
            if !incomplete[..].iter().any(|m| {
                m.language == n.language
                    && m.reason == n.reason
                    && m.input_bytes == variant.bytes.len()
            }) {
                n.input_bytes = variant.bytes.len();
                incomplete.push(n);
            }
        }
    }

    /// Analyse `bytes`, which start at `offset` of the value or variant
    /// `path` made (findings' spans are in that value's offsets).
    #[allow(clippy::too_many_arguments)]
    fn inspect_slice_with_profile_langs(
        &self,
        bytes: &[u8],
        offset: usize,
        profile: &ByteProfile,
        path: &[DecodeStep],
        languages: LanguageSet,
        work_left: &mut usize,
        best: &mut Option<DetailedFinding>,
        mut per_lang: Option<&mut [Option<DetailedFinding>; 13]>,
        incomplete: &mut Vec<IncompleteInspection>,
    ) {
        if bytes.is_empty() || languages.is_empty() {
            return;
        }
        // A span on a decoded variant is mapped back once the result is
        // known (`fill_raw_span`): only for findings, not on every variant.
        let raw_span = |span: &std::ops::Range<usize>| path.is_empty().then(|| span.clone());
        for lang in DETECT_ORDER {
            let a = ALL_ANALYSERS[lang as usize];
            if !languages.contains(lang) {
                continue;
            }
            if let Some(slots) = per_lang.as_deref()
                && slots[lang as usize]
                    .as_ref()
                    .is_some_and(|cur| cur.finding.tier == Tier::High)
            {
                continue;
            }
            if !a.maybe_matches(profile) {
                continue;
            }
            let cost = bytes.len().max(1);
            if *work_left == 0 {
                incomplete.push(IncompleteInspection {
                    language: Some(lang),
                    reason: "engine_work_budget",
                    scanned_bytes: 0,
                    input_bytes: bytes.len(),
                });
                if self.config.fail_closed_over_budget && Tier::Medium >= self.config.min_tier {
                    let ob = DetailedFinding {
                        language: lang,
                        finding: Finding {
                            tier: Tier::Medium,
                            construct: "engine.over_budget",
                            context: "engine",
                            span: offset..offset + bytes.len(),
                        },
                        decode_path: path.to_vec(),
                        matched_snippet: make_snippet(bytes, 0..bytes.len()),
                        span_is_raw: path.is_empty(),
                        raw_span: raw_span(&(offset..offset + bytes.len())),
                        also_matched: LanguageSet::EMPTY,
                    };
                    if let Some(slots) = per_lang.as_deref_mut() {
                        let slot = &mut slots[lang as usize];
                        if slot.is_none() {
                            *slot = Some(ob);
                        }
                    } else if best.is_none() {
                        *best = Some(ob);
                    }
                }
                return;
            }
            *work_left = work_left.saturating_sub(cost);

            let outcome = if lang == Language::Ssrf && !self.config.ssrf_oast_domains.is_empty() {
                ssrf::inspect_with_profile_and_oast(bytes, profile, &self.config.ssrf_oast_domains)
            } else if lang == Language::Shell && self.config.markdown {
                let (outcome, again) = shell::inspect_prose(bytes, profile);
                if again {
                    *work_left = work_left.saturating_sub(3 * cost);
                }
                outcome
            } else {
                a.inspect_with_profile(bytes, profile)
            };
            if let Some(inc) = outcome.incomplete {
                incomplete.push(inc);
            }
            let Some(finding) = outcome.finding else {
                continue;
            };
            if finding.is_over_budget() && !self.config.fail_closed_over_budget {
                continue;
            }
            if finding.tier < self.config.min_tier && finding.construct != shell::MARKDOWN_CODE_SPAN
            {
                continue;
            }
            let matched_snippet = make_snippet(bytes, finding.span.clone());
            let finding = Finding {
                span: finding.span.start + offset..finding.span.end + offset,
                ..finding
            };
            let raw_span = raw_span(&finding.span);
            let detailed = DetailedFinding {
                language: lang,
                finding,
                decode_path: path.to_vec(),
                matched_snippet,
                span_is_raw: path.is_empty(),
                raw_span,
                also_matched: LanguageSet::EMPTY,
            };
            if let Some(slots) = per_lang.as_deref_mut() {
                let slot = &mut slots[lang as usize];
                if slot
                    .as_ref()
                    .is_none_or(|cur| detailed.finding.tier > cur.finding.tier)
                {
                    *slot = Some(detailed);
                }
            } else if best
                .as_ref()
                .is_none_or(|cur| detailed.finding.tier > cur.finding.tier)
            {
                *best = Some(detailed);
                if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
                    return;
                }
            }
        }
    }
}

/// Whether `b` ends a segment of a binary value: a C0 control byte other
/// than whitespace (tab, line feed, vertical tab, form feed, carriage
/// return), or DEL. No language the analysers read carries a construct
/// across one: they are syntax errors in JavaScript, SQL, XML and template
/// expressions, and end a shell command's name (#171).
#[inline]
fn is_segment_boundary(b: u8) -> bool {
    matches!(b, 0..=8 | 0x0e..=0x1f | 0x7f)
}

/// The parts of a decoded variant to analyse when it differs from the raw
/// value (already analysed whole) only at `changes`: each change with the
/// segment around it, up to and including the boundary byte on each side
/// ([`is_segment_boundary`]); parts closer than 16 bytes are joined.
/// `None` (analyse the variant whole) when the parts would cover half of
/// it or more: a text value is one segment, so only binary values with
/// sparse changes are read in parts. Linear: each scan for a boundary
/// stops at the previous part's end or the next change's start. With
/// `new`, only the parts holding one of those changes are returned.
fn variant_regions(
    bytes: &[u8],
    changes: &[std::ops::Range<usize>],
    new: Option<&[std::ops::Range<usize>]>,
) -> Option<Vec<std::ops::Range<usize>>> {
    const JOIN_GAP: usize = 16;
    if changes.is_empty() {
        return None;
    }
    let mut regions: Vec<std::ops::Range<usize>> = Vec::new();
    let mut covered = 0usize;
    for c in changes {
        let (a, b) = (c.start.min(bytes.len()), c.end.min(bytes.len()));
        let floor = regions.last().map_or(0, |r| r.end);
        if a < floor {
            // Inside the previous part: extend it past this change.
            let last = regions.last_mut().expect("floor > 0");
            if b > last.end {
                let end = bytes[b..]
                    .iter()
                    .position(|&x| is_segment_boundary(x))
                    .map_or(bytes.len(), |p| b + p + 1);
                covered += end - last.end;
                last.end = end;
            }
            continue;
        }
        let start = bytes[floor..a]
            .iter()
            .rposition(|&x| is_segment_boundary(x))
            .map_or(floor, |p| floor + p);
        let end = bytes[b..]
            .iter()
            .position(|&x| is_segment_boundary(x))
            .map_or(bytes.len(), |p| b + p + 1);
        match regions.last_mut() {
            Some(last) if start <= last.end + JOIN_GAP => {
                covered += end - last.end;
                last.end = end;
            }
            _ => {
                covered += end - start;
                regions.push(start..end);
            }
        }
        if 2 * covered >= bytes.len() {
            return None;
        }
    }
    if let Some(new) = new {
        let mut k = 0;
        regions.retain(|r| {
            while new.get(k).is_some_and(|n| n.end <= r.start) {
                k += 1;
            }
            new.get(k).is_some_and(|n| n.start < r.end)
        });
    }
    Some(regions)
}

/// Detect the highest-tier attack across all languages on raw `input` (`Tier::Medium` minimum).
pub fn detect(input: &[u8]) -> Option<DetailedFinding> {
    Engine::default().detect(input)
}

/// Analyse `input` across all languages (`Tier::Medium` minimum), returning at
/// most one finding per language.
pub fn analyze(input: &[u8]) -> Vec<DetailedFinding> {
    Engine::default().analyze(input)
}
