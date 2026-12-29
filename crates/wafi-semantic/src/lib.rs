//! Semantic detection: does a value, placed where an application might put
//! it, form a working attack in that language? (`docs/waf-semantic-engine.md`)
//!
//! Pipeline per inspected value:
//! `value -> 1 decode (bounded) -> 2 guess (byte profile) -> 3 analyse (per language) -> 4 judge -> finding`
//!
//! Pure and I/O-free: byte slices in, findings out. Every analyser and decoder
//! is linear in its input, iterative (no unbounded recursion), and budgeted.
#![forbid(unsafe_code)]

pub mod context;
pub mod decode;
pub(crate) mod deser;
pub(crate) mod js;
pub(crate) mod ldap;
pub mod lookup;
pub mod nosql;
pub mod path;
pub mod profile;
pub mod shell;
pub mod sql;
pub mod ssrf;
pub mod template;
pub mod xml;
pub mod xss;

use decode::{DecodeConfig, DecodeStep};
use profile::ByteProfile;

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

/// Target attack language / analyser family.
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
}

impl Language {
    pub const ALL: [Language; 9] = [
        Language::Sql,
        Language::Lookup,
        Language::Path,
        Language::Xss,
        Language::Shell,
        Language::Template,
        Language::NoSql,
        Language::Ssrf,
        Language::Xml,
    ];

    pub const PHASE1: [Language; 3] = [Language::Sql, Language::Lookup, Language::Path];
    pub const PHASE2: [Language; 2] = [Language::Xss, Language::Shell];
    pub const PHASE3: [Language; 4] = [
        Language::Template,
        Language::NoSql,
        Language::Ssrf,
        Language::Xml,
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
            _ => None,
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
    pub const ALL: Self = Self(Self::PHASE1.0 | Self::PHASE2.0 | Self::PHASE3.0);

    #[inline]
    pub const fn single(lang: Language) -> Self {
        Self(lang.bit())
    }

    #[inline]
    pub const fn with(self, lang: Language) -> Self {
        Self(self.0 | lang.bit())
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

/// A finding emitted by the multi-language [`Engine`], carrying language and
/// decoding provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedFinding {
    pub language: Language,
    pub finding: Finding,
    /// Sequence of decoding steps applied to reach the matched variant (empty
    /// when matched on the raw input).
    pub decode_path: Vec<DecodeStep>,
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
}

/// Configuration for the multi-language semantic [`Engine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub languages: LanguageSet,
    pub min_tier: Tier,
    /// Optional bounded decoding pass before analysis (`None` inspects raw bytes only).
    pub decode: Option<DecodeConfig>,
    /// Whether `*.over_budget` findings are reported (default `true`, fail-closed).
    pub fail_closed_over_budget: bool,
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
            fail_closed_over_budget: true,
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

    pub fn with_languages(mut self, languages: LanguageSet) -> Self {
        self.languages = languages;
        self
    }

    pub fn with_min_tier(mut self, min_tier: Tier) -> Self {
        self.min_tier = min_tier;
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

static ALL_ANALYSERS: [&dyn Analyser; 9] = [
    &sql::SqlAnalyser,
    &lookup::LookupAnalyser,
    &path::PathAnalyser,
    &xss::XssAnalyser,
    &shell::ShellAnalyser,
    &template::TemplateAnalyser,
    &nosql::NoSqlAnalyser,
    &ssrf::SsrfAnalyser,
    &xml::XmlAnalyser,
];

/// Evaluation order for [`Engine::detect`]: outermost container languages first
/// so compound payloads (e.g. XXE wrapping `file://`, JNDI wrapping `ldap://`,
/// SSTI wrapping shell/path, shell wrapping `/etc/passwd`, SSRF wrapping paths)
/// attribute to the outer injection language rather than an inner leaf.
const DETECT_ORDER: [Language; 9] = [
    Language::Xml,
    Language::Lookup,
    Language::Template,
    Language::Xss,
    Language::NoSql,
    Language::Sql,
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

    /// Context-aware detection for a single request field (surface + optional name/content-type).
    pub fn detect_field(
        &self,
        ctx: &context::FieldContext<'_>,
        value: &[u8],
    ) -> Option<DetailedFinding> {
        context::detect_field(self, ctx, value)
    }

    /// Whole-request semantic analysis with surface-aware detection, HTTP Parameter Pollution
    /// (HPP) duplicate-key split-payload assembly, and cross-field tier correlation.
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
        self.inspect_slice_with_profile_langs(input, &raw_profile, &[], languages, &mut best, None);
        if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
            return best;
        }
        if let Some(ref dcfg) = self.config.decode {
            let decoded = decode::decode_variants_with_profile(input, &raw_profile, dcfg);
            for variant in decoded.variants {
                let vprofile = ByteProfile::of(&variant.bytes);
                self.inspect_slice_with_profile_langs(
                    &variant.bytes,
                    &vprofile,
                    &variant.path,
                    languages,
                    &mut best,
                    None,
                );
                if best.as_ref().is_some_and(|b| b.finding.tier == Tier::High) {
                    break;
                }
            }
        }
        best
    }

    /// Run enabled analysers across the raw value (and decoded variants if
    /// configured) and return the highest-tier finding per matching language
    /// at or above `config.min_tier`.
    pub fn analyze(&self, input: &[u8]) -> Vec<DetailedFinding> {
        if input.is_empty() || self.config.languages.is_empty() {
            return Vec::new();
        }
        let raw_profile = ByteProfile::of(input);
        let mut per_lang: [Option<DetailedFinding>; 9] = Default::default();
        let mut unused_best = None;
        self.inspect_slice_with_profile(
            input,
            &raw_profile,
            &[],
            &mut unused_best,
            Some(&mut per_lang),
        );
        if let Some(ref dcfg) = self.config.decode {
            let decoded = decode::decode_variants_with_profile(input, &raw_profile, dcfg);
            for variant in decoded.variants {
                let vprofile = ByteProfile::of(&variant.bytes);
                self.inspect_slice_with_profile(
                    &variant.bytes,
                    &vprofile,
                    &variant.path,
                    &mut unused_best,
                    Some(&mut per_lang),
                );
            }
        }
        per_lang.into_iter().flatten().collect()
    }

    fn inspect_slice_with_profile(
        &self,
        bytes: &[u8],
        profile: &ByteProfile,
        path: &[DecodeStep],
        best: &mut Option<DetailedFinding>,
        per_lang: Option<&mut [Option<DetailedFinding>; 9]>,
    ) {
        self.inspect_slice_with_profile_langs(
            bytes,
            profile,
            path,
            self.config.languages,
            best,
            per_lang,
        );
    }

    fn inspect_slice_with_profile_langs(
        &self,
        bytes: &[u8],
        profile: &ByteProfile,
        path: &[DecodeStep],
        languages: LanguageSet,
        best: &mut Option<DetailedFinding>,
        mut per_lang: Option<&mut [Option<DetailedFinding>; 9]>,
    ) {
        if bytes.is_empty() || languages.is_empty() {
            return;
        }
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
            let finding = if lang == Language::Ssrf && !self.config.ssrf_oast_domains.is_empty() {
                ssrf::detect_with_profile_and_oast(bytes, profile, &self.config.ssrf_oast_domains)
            } else {
                a.detect_with_profile(bytes, profile)
            };
            let Some(finding) = finding else {
                continue;
            };
            if finding.is_over_budget() && !self.config.fail_closed_over_budget {
                continue;
            }
            if finding.tier < self.config.min_tier {
                continue;
            }
            let detailed = DetailedFinding {
                language: lang,
                finding,
                decode_path: path.to_vec(),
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

/// Detect the highest-tier attack across all languages on raw `input` (`Tier::Medium` minimum).
pub fn detect(input: &[u8]) -> Option<DetailedFinding> {
    Engine::default().detect(input)
}

/// Analyse `input` across all languages (`Tier::Medium` minimum), returning at
/// most one finding per language.
pub fn analyze(input: &[u8]) -> Vec<DetailedFinding> {
    Engine::default().analyze(input)
}
