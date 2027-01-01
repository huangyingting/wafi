//! Streaming HTTP Response-side leakage, DLP, and Request–Response L2 semantic
//! correlation engine (`wafi-semantic::response`, issue #147).
//!
//! Design boundaries:
//! - Pure Rust, zero I/O, `#![forbid(unsafe_code)]`, O(1) memory (`256 B` rolling
//!   tail overlap across TCP/body chunks), bounded prefix scan (`64 KiB` default).
//! - Never runs the Request-side attack grammars blindly on responses.
//! - L0 gate skips binary/media/font/SSE responses in nanoseconds.
//! - L1 detects high-signal leakage (DB errors, multi-frame stack traces, raw
//!   server source/`.env`, OS files, cloud metadata) and structured secrets DLP
//!   (PEM private keys, high-entropy cloud credentials with placeholder filtering;
//!   PII opt-in with mandatory context anchors; no default JWT alerting).
//! - L2 activates only when a lightweight `RequestTrace` is present, confirming
//!   SQLi/LFI/RCE/SSRF/reflected-XSS exploits (with a streaming HTML context
//!   state machine tracked from byte 0 — never blind `±256 B` slicing and never
//!   low-entropy `{{7*7}} -> 49` arithmetic probes).

mod detectors;
use detectors::{
    contains_json_key_ci, find_cloud_secret, find_context_anchored_card,
    find_context_anchored_cn_id, find_etc_passwd_or_shadow, find_pem_private_key,
    find_raw_source_leak, find_rce_command_echo, find_sql_error, find_stack_trace, probe_is_active,
};

use crate::profile::{contains_ci, find_ci};
use std::ops::Range;
use std::sync::LazyLock;
use wafi_common::multi_literal::MultiLiteral;

use crate::{Language, LanguageSet, Tier, make_snippet};

const TAIL_OVERLAP: usize = 384;
const HTML_HIST_CAP: usize = 130;

/// Configuration for [`ResponseScanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseConfig {
    /// Maximum prefix bytes inspected per response (default: 64 KiB).
    pub max_scan_bytes: usize,
    /// Detect DB errors, multi-frame stack traces, raw source/`.env`, OS files, cloud metadata.
    pub enable_error_leak: bool,
    /// Detect PEM private keys, cloud API keys, and credential-bearing DB URIs.
    pub enable_dlp_secrets: bool,
    /// Detect context-anchored credit card PANs (Luhn + BIN + context) and national IDs (default: false).
    pub enable_dlp_pii: bool,
    /// Enable L2 request–response confirmation when a [`RequestTrace`] is provided.
    pub enable_correlation: bool,
    /// Minimum tier reported (default: `Tier::Medium`).
    pub min_tier: Tier,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self {
            max_scan_bytes: 64 * 1024,
            enable_error_leak: true,
            enable_dlp_secrets: true,
            enable_dlp_pii: false,
            enable_correlation: true,
            min_tier: Tier::Medium,
        }
    }
}

/// Lightweight (`< 256 B`) request-side suspicion summary carried into Phase 3/4
/// for L2 attack confirmation (#147 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTrace<'a> {
    /// Languages that produced a `Low`/`Medium` suspicious signal on the request.
    pub languages: LanguageSet,
    /// Highest tier observed on the request side.
    pub max_tier: Tier,
    /// Optional bounded (`<= 128 B`) XSS probe payload from the request for
    /// streaming HTML-context reflection confirmation.
    pub xss_probe: Option<&'a [u8]>,
}

impl<'a> RequestTrace<'a> {
    pub const fn new(languages: LanguageSet, max_tier: Tier) -> Self {
        Self {
            languages,
            max_tier,
            xss_probe: None,
        }
    }

    pub fn with_xss_probe(mut self, probe: &'a [u8]) -> Self {
        self.xss_probe = Some(&probe[..probe.len().min(128)]);
        self
    }
}

/// High-level category of a response-side finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ResponseCategory {
    SqlError = 0,
    StackTrace = 1,
    SourceLeak = 2,
    OsFileLeak = 3,
    CloudMetadata = 4,
    PrivateKey = 5,
    CloudSecret = 6,
    PiiCard = 7,
    PiiId = 8,
    ConfirmedSqli = 9,
    ConfirmedLfi = 10,
    ConfirmedRce = 11,
    ConfirmedSsrf = 12,
    ConfirmedReflectedXss = 13,
    HeaderLeak = 14,
}

impl ResponseCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SqlError => "sql_error",
            Self::StackTrace => "stack_trace",
            Self::SourceLeak => "source_leak",
            Self::OsFileLeak => "os_file_leak",
            Self::CloudMetadata => "cloud_metadata",
            Self::PrivateKey => "private_key",
            Self::CloudSecret => "cloud_secret",
            Self::PiiCard => "pii_card",
            Self::PiiId => "pii_id",
            Self::ConfirmedSqli => "confirmed_sqli",
            Self::ConfirmedLfi => "confirmed_lfi",
            Self::ConfirmedRce => "confirmed_rce",
            Self::ConfirmedSsrf => "confirmed_ssrf",
            Self::ConfirmedReflectedXss => "confirmed_reflected_xss",
            Self::HeaderLeak => "header_leak",
        }
    }
}

/// A finding emitted by [`ResponseScanner`] or [`inspect_headers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseFinding {
    pub category: ResponseCategory,
    pub tier: Tier,
    pub construct: &'static str,
    pub span: Range<usize>,
    pub matched_snippet: String,
}

#[inline]
fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Strictly parse a single unambiguous RFC 9110 `type/subtype` Content-Type header.
/// Returns `None` on empty, comma-folded, CFWS/commented, or malformed headers so L0
/// callers fail closed (`true`).
fn parse_strict_single_media_type(content_type: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = content_type.trim_ascii();
    if trimmed.is_empty() {
        return None;
    }
    // Fail closed on commas (including inside quoted params), RFC 2045 comments,
    // backslash escapes, or control bytes.
    if trimmed
        .iter()
        .any(|&b| matches!(b, b',' | b'(' | b')' | b'\\' | b'\r' | b'\n' | 0))
    {
        return None;
    }
    let mut parts = trimmed.split(|&b| b == b';');
    let media = parts.next()?.trim_ascii();
    let slash = media.iter().position(|&b| b == b'/')?;
    let ty = &media[..slash];
    let sub = &media[slash + 1..];
    if ty.is_empty()
        || sub.is_empty()
        || !ty.iter().all(|&b| is_rfc9110_tchar(b))
        || !sub.iter().all(|&b| is_rfc9110_tchar(b))
    {
        return None;
    }
    // Validate optional `; key=val` parameters so stray quotes fail closed.
    for param in parts {
        let p = param.trim_ascii();
        if p.is_empty() {
            continue;
        }
        let eq = p.iter().position(|&b| b == b'=')?;
        let name = p[..eq].trim_ascii();
        let val = p[eq + 1..].trim_ascii();
        if name.is_empty() || val.is_empty() || !name.iter().all(|&b| is_rfc9110_tchar(b)) {
            return None;
        }
        if val.starts_with(b"\"") {
            if val.len() < 2
                || !val.ends_with(b"\"")
                || val[1..val.len() - 1]
                    .iter()
                    .any(|&b| b == b'"' || b < 0x20 || b == 0x7f)
            {
                return None;
            }
        } else if !val.iter().all(|&b| is_rfc9110_tchar(b)) {
            return None;
        }
    }
    Some((ty, sub))
}

/// L0 gate: return `true` when `content_type` is an inspectable text/structured
/// payload (rejecting only strictly valid binary downloads, images, media, fonts,
/// PDFs, and SSE; failing closed on empty, comma-folded, or malformed headers).
pub fn is_inspectable_content_type(content_type: &[u8]) -> bool {
    let Some((ty, sub)) = parse_strict_single_media_type(content_type) else {
        return true;
    };
    if ty.eq_ignore_ascii_case(b"text") {
        return !sub.eq_ignore_ascii_case(b"event-stream");
    }
    if ty.eq_ignore_ascii_case(b"application")
        && (sub.eq_ignore_ascii_case(b"json")
            || sub.eq_ignore_ascii_case(b"xml")
            || sub.eq_ignore_ascii_case(b"xhtml+xml")
            || sub.eq_ignore_ascii_case(b"javascript")
            || sub.eq_ignore_ascii_case(b"x-javascript")
            || sub.eq_ignore_ascii_case(b"x-www-form-urlencoded")
            || sub.eq_ignore_ascii_case(b"problem+json")
            || sub.eq_ignore_ascii_case(b"problem+xml"))
    {
        return true;
    }
    // Generic `+json` / `+xml` media subtypes (e.g. `application/vnd.api+json`, `application/soap+xml`).
    (sub.len() >= 5 && sub[sub.len() - 5..].eq_ignore_ascii_case(b"+json"))
        || (sub.len() >= 4 && sub[sub.len() - 4..].eq_ignore_ascii_case(b"+xml"))
}

fn is_html_content_type(content_type: &[u8]) -> bool {
    let Some((ty, sub)) = parse_strict_single_media_type(content_type) else {
        return true;
    };
    (ty.eq_ignore_ascii_case(b"text") && sub.eq_ignore_ascii_case(b"html"))
        || (ty.eq_ignore_ascii_case(b"application") && sub.eq_ignore_ascii_case(b"xhtml+xml"))
}

/// Phase 3 response-header inspection (server/runtime version disclosure and CRLF injection).
pub fn inspect_headers(headers: &[(&str, &[u8])], min_tier: Tier) -> Vec<ResponseFinding> {
    let mut out = Vec::new();
    for &(name, val) in headers {
        if val.contains(&b'\r') || val.contains(&b'\n') {
            if Tier::High >= min_tier {
                out.push(ResponseFinding {
                    category: ResponseCategory::HeaderLeak,
                    tier: Tier::High,
                    construct: "resp.header_crlf",
                    span: 0..val.len(),
                    matched_snippet: make_snippet(val, 0..val.len()),
                });
            }
            continue;
        }
        if name.eq_ignore_ascii_case("x-powered-by")
            && val.iter().any(u8::is_ascii_digit)
            && Tier::Low >= min_tier
        {
            out.push(ResponseFinding {
                category: ResponseCategory::HeaderLeak,
                tier: Tier::Low,
                construct: "resp.version_header",
                span: 0..val.len(),
                matched_snippet: make_snippet(val, 0..val.len()),
            });
        }
    }
    out
}

/// Streaming HTML5 context state tracked monotonically from byte 0 so L2
/// reflected-XSS confirmation never loses outer `<script>` or `<!--` state (#147).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlState {
    Data,
    TagOpen,
    MarkupDeclOpen,
    MarkupDeclDash,
    BogusMarkupDecl,
    TagName,
    BeforeAttr,
    AttrValQuoted(u8),
    /// Comment state carrying the saturated count of bytes seen since `<!--`.
    Comment(u8),
    ScriptData,
    StyleData,
}

impl HtmlState {
    #[inline]
    fn is_comment(self) -> bool {
        matches!(self, Self::Comment(_))
    }
}

#[derive(Debug, Clone)]
struct StreamingHtmlState {
    state: HtmlState,
    tag_buf: [u8; 16],
    tag_len: usize,
    closing_tag: bool,
    recent: [u8; 12],
    recent_len: usize,
}

impl Default for StreamingHtmlState {
    fn default() -> Self {
        Self {
            state: HtmlState::Data,
            tag_buf: [0; 16],
            tag_len: 0,
            closing_tag: false,
            recent: [0; 12],
            recent_len: 0,
        }
    }
}

impl StreamingHtmlState {
    fn push_recent(&mut self, b: u8) {
        if self.recent_len < self.recent.len() {
            self.recent[self.recent_len] = b;
            self.recent_len += 1;
        } else {
            self.recent.copy_within(1.., 0);
            self.recent[self.recent.len() - 1] = b;
        }
    }

    fn recent_ends_ci(&self, pat: &[u8]) -> bool {
        self.recent_len >= pat.len()
            && self.recent[self.recent_len - pat.len()..self.recent_len].eq_ignore_ascii_case(pat)
    }

    fn recent_closes_rawtext_tag(&self, tag_prefix: &[u8]) -> bool {
        if self.recent_len == 0 || self.recent[self.recent_len - 1] != b'>' {
            return false;
        }
        let mut end = self.recent_len - 1;
        while end > 0 && self.recent[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        end >= tag_prefix.len()
            && self.recent[end - tag_prefix.len()..end].eq_ignore_ascii_case(tag_prefix)
    }

    fn advance_byte(&mut self, b: u8) {
        self.push_recent(b);
        match self.state {
            HtmlState::Data => {
                if b == b'<' {
                    self.state = HtmlState::TagOpen;
                    self.tag_len = 0;
                    self.closing_tag = false;
                }
            }
            HtmlState::TagOpen => {
                if b == b'!' {
                    self.state = HtmlState::MarkupDeclOpen;
                } else if b == b'/' {
                    self.closing_tag = true;
                    self.state = HtmlState::TagName;
                } else if b.is_ascii_alphabetic() {
                    self.tag_buf[0] = b.to_ascii_lowercase();
                    self.tag_len = 1;
                    self.state = HtmlState::TagName;
                } else {
                    self.state = HtmlState::Data;
                }
            }
            HtmlState::MarkupDeclOpen => {
                self.state = match b {
                    b'-' => HtmlState::MarkupDeclDash,
                    b'>' => HtmlState::Data,
                    _ => HtmlState::BogusMarkupDecl,
                };
            }
            HtmlState::MarkupDeclDash => {
                self.state = match b {
                    b'-' => HtmlState::Comment(0),
                    b'>' => HtmlState::Data,
                    _ => HtmlState::BogusMarkupDecl,
                };
            }
            HtmlState::BogusMarkupDecl => {
                if b == b'>' {
                    self.state = HtmlState::Data;
                }
            }
            HtmlState::TagName => {
                if b.is_ascii_alphanumeric() || b == b'-' {
                    if self.tag_len < self.tag_buf.len() {
                        self.tag_buf[self.tag_len] = b.to_ascii_lowercase();
                        self.tag_len += 1;
                    }
                } else if b == b'>' {
                    let name = &self.tag_buf[..self.tag_len];
                    self.state = if !self.closing_tag && name == b"script" {
                        HtmlState::ScriptData
                    } else if !self.closing_tag && name == b"style" {
                        HtmlState::StyleData
                    } else {
                        HtmlState::Data
                    };
                } else {
                    self.state = HtmlState::BeforeAttr;
                }
            }
            HtmlState::BeforeAttr => {
                if b == b'\'' || b == b'"' {
                    self.state = HtmlState::AttrValQuoted(b);
                } else if b == b'>' {
                    let name = &self.tag_buf[..self.tag_len];
                    self.state = if !self.closing_tag && name == b"script" {
                        HtmlState::ScriptData
                    } else if !self.closing_tag && name == b"style" {
                        HtmlState::StyleData
                    } else {
                        HtmlState::Data
                    };
                }
            }
            HtmlState::AttrValQuoted(q) => {
                if b == q {
                    self.state = HtmlState::BeforeAttr;
                }
            }
            HtmlState::Comment(after_open) => {
                let closed = (after_open == 0 && b == b'>')
                    || (after_open == 1 && b == b'>' && self.recent_ends_ci(b"--->"))
                    || (after_open >= 2 && self.recent_ends_ci(b"-->"))
                    || (after_open >= 3 && self.recent_ends_ci(b"--!>"));
                if closed {
                    self.state = HtmlState::Data;
                } else {
                    self.state = HtmlState::Comment(after_open.saturating_add(1));
                }
            }
            HtmlState::ScriptData => {
                if self.recent_closes_rawtext_tag(b"</script") {
                    self.state = HtmlState::Data;
                }
            }
            HtmlState::StyleData => {
                if self.recent_closes_rawtext_tag(b"</style") {
                    self.state = HtmlState::Data;
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedactMode {
    None,
    KeepPrefix,
    Full,
}

/// The database-error signatures, the first [`SQL_SIGNATURES`] of
/// [`LITERALS`], in the order they are preferred.
const SQL_SIGNATURES: usize = 25;

/// Every string the L1 detectors search a whole window for, found in one
/// pass ([`Hits`]); matched in either ASCII case.
const LITERALS: &[&[u8]] = &[
    b"you have an error in your sql syntax",
    b"mysqlsyntaxerrorexception",
    b"com.mysql.jdbc.exceptions",
    b"warning: mysql_",
    b"warning: mysqli_",
    b"<b>warning</b>:  mysql_",
    b"<b>warning</b>: mysql_",
    b"<b>warning</b>:  mysqli_",
    b"<b>warning</b>: mysqli_",
    b"error:  syntax error at or near",
    b"error: syntax error at or near",
    b"pg::syntaxerror",
    b"org.postgresql.util.psqlexception",
    b"unterminated quoted string at or near",
    b"unclosed quotation mark after the character string",
    b"microsoft ole db provider for sql server",
    b"odbc sql server driver",
    b"ora-00933:",
    b"ora-00936:",
    b"ora-00942:",
    b"ora-01756:",
    b"ora-00904:",
    b"sqlite3::sqlexception",
    b"sqlite3.operationalerror:",
    b"sqlite_error:",
    // Stack traces.
    b"traceback (most recent call last):",
    b"panic:",
    b"file ",
    b"fatal error:",
    b"parse error:",
    b"uncaught error:",
    b"<b>fatal error</b>:",
    b"<b>parse error</b>:",
    b"<b>uncaught error</b>:",
    b".java:",
    b"server error in '/' application.",
    b"goroutine ",
    // Files, source and metadata.
    b"[extensions]",
    b"[fonts]",
    b"[mci extensions]",
    b"; for 16-bit app support",
    b"path=/",
    b"home=/",
    b"user=",
    b"root:x:0:0:",
    b"root:$",
    b"db_password=",
    b"database_url=",
    b"app_key=",
    b"aws_secret_access_key=",
    b"redis_password=",
    b"jwt_secret=",
    b"<title>phpinfo()</title>",
    b"<title>index of /",
    b"php version",
    b"phpinfo()",
    b"parent directory",
    b"index of /",
    b"<?php",
    b"<%@ page ",
    b"accesskeyid",
    b"secretaccesskey",
    b"token",
    b"azenvironment",
    b"subscriptionid",
    b"vmid",
    // Secrets.
    b"-----begin ",
    b"akia",
    b"asia",
    b"ghp_",
    b"gho_",
    b"ghu_",
    b"ghs_",
    b"ghr_",
    b"github_pat_",
    b"sk_live_",
    b"rk_live_",
    b"aiza",
    b"://",
    b":\\/\\/",
];

/// The place of `literal` in [`LITERALS`], worked out at compile time.
const fn id(literal: &[u8]) -> usize {
    let mut i = 0;
    while i < LITERALS.len() {
        let mut k = 0;
        while k < literal.len() && k < LITERALS[i].len() && literal[k] == LITERALS[i][k] {
            k += 1;
        }
        if k == literal.len() && k == LITERALS[i].len() {
            return i;
        }
        i += 1;
    }
    panic!("not one of the literals")
}

/// Where the first secret prefix is in [`LITERALS`]; the rest follow it.
const FIRST_SECRET: usize = id(b"akia");

const ABSENT: u32 = u32::MAX;

/// The [`LITERALS`] a window holds.
struct Hits {
    /// Where each first starts ([`ABSENT`]: nowhere).
    first: [u32; LITERALS.len()],
    /// Where every secret prefix starts.
    secrets: Vec<u32>,
}

impl Hits {
    fn of(window: &[u8]) -> Self {
        static MATCHER: LazyLock<MultiLiteral> =
            LazyLock::new(|| MultiLiteral::new(LITERALS, true));
        let mut hits = Self {
            first: [ABSENT; LITERALS.len()],
            secrets: Vec::new(),
        };
        MATCHER.scan_ends(window, |end, out| {
            for literal in MATCHER.output(out) {
                let literal = *literal as usize;
                // Windows are far below 4 GiB (`max_scan_bytes` and a tail).
                let start = (end - LITERALS[literal].len()) as u32;
                let first = &mut hits.first[literal];
                *first = (*first).min(start);
                if literal >= FIRST_SECRET {
                    hits.secrets.push(start);
                }
            }
        });
        hits.secrets.sort_unstable();
        hits
    }

    fn at(&self, literal: usize) -> Option<usize> {
        let first = self.first[literal];
        (first != ABSENT).then_some(first as usize)
    }

    fn has(&self, literal: usize) -> bool {
        self.first[literal] != ABSENT
    }
}

#[inline]
const fn tier_rank(t: Tier) -> u8 {
    match t {
        Tier::Low => 1,
        Tier::Medium => 2,
        Tier::High => 3,
    }
}

/// Bounded streaming response-body scanner with constant `384 B` tail overlap.
pub struct ResponseScanner<'a> {
    cfg: &'a ResponseConfig,
    status: u16,
    is_html: bool,
    trace: Option<RequestTrace<'a>>,
    tail: [u8; TAIL_OVERLAP],
    tail_len: usize,
    total_seen: usize,
    /// Highest emitted tier rank per `ResponseCategory` (0 = none, 1 = Low, 2 = Medium, 3 = High).
    emitted_tier: [u8; 16],
    html_state: StreamingHtmlState,
    html_hist: [HtmlState; HTML_HIST_CAP],
    html_hist_pos: usize,
    html_hist_count: usize,
    /// Cross-chunk evidence accumulator for multi-part L1 signatures (e.g. `win.ini`,
    /// AWS/Azure IMDS, `/proc/self/environ`).
    seen_flags: u32,
    /// Absolute byte offset of the first observed Java stack frame for cross-chunk counting.
    first_java_frame_pos: Option<usize>,
}

const FLAG_WIN_EXT: u32 = 1 << 0;
const FLAG_WIN_FONTS: u32 = 1 << 1;
const FLAG_AWS_ACCESS: u32 = 1 << 2;
const FLAG_AWS_SECRET: u32 = 1 << 3;
const FLAG_AWS_TOKEN: u32 = 1 << 4;
const FLAG_ENV_DB_PASS: u32 = 1 << 5;
const FLAG_ENV_APP_KEY: u32 = 1 << 6;
const FLAG_PYTHON_TB: u32 = 1 << 7;
const FLAG_GO_PANIC: u32 = 1 << 8;
const FLAG_PHPINFO_TITLE: u32 = 1 << 9;
const FLAG_INDEX_OF: u32 = 1 << 10;
const FLAG_IMDS_AMI: u32 = 1 << 11;
const FLAG_AZURE_ENV: u32 = 1 << 12;
const FLAG_AZURE_SUB: u32 = 1 << 13;
const FLAG_AZURE_VMID: u32 = 1 << 14;
const FLAG_PROC_NUL: u32 = 1 << 15;
const FLAG_PROC_PATH: u32 = 1 << 16;
const FLAG_PROC_HOME_USER: u32 = 1 << 17;

impl<'a> ResponseScanner<'a> {
    /// Construct a scanner after running the L0 Content-Type gate.
    /// Returns `None` immediately (zero allocation) for binary/media/SSE responses.
    pub fn new(
        cfg: &'a ResponseConfig,
        status: u16,
        content_type: &[u8],
        trace: Option<RequestTrace<'a>>,
    ) -> Option<Self> {
        if cfg.max_scan_bytes == 0 || !is_inspectable_content_type(content_type) {
            return None;
        }
        Some(Self {
            cfg,
            status,
            is_html: is_html_content_type(content_type),
            trace,
            tail: [0u8; TAIL_OVERLAP],
            tail_len: 0,
            total_seen: 0,
            emitted_tier: [0u8; 16],
            html_state: StreamingHtmlState::default(),
            html_hist: [HtmlState::Data; HTML_HIST_CAP],
            html_hist_pos: 0,
            html_hist_count: 0,
            seen_flags: 0,
            first_java_frame_pos: None,
        })
    }

    /// Total response body bytes inspected so far (capped at `cfg.max_scan_bytes`).
    pub fn scanned_bytes(&self) -> usize {
        self.total_seen
    }

    /// Feed the next response body chunk; any newly confirmed findings are appended to `out`.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<ResponseFinding>) {
        let base = self.total_seen;
        self.feed_at(chunk, base, out);
    }

    fn feed_at(&mut self, chunk: &[u8], chunk_base: usize, out: &mut Vec<ResponseFinding>) {
        if chunk.is_empty() || self.total_seen >= self.cfg.max_scan_bytes {
            return;
        }
        let budget_left = self.cfg.max_scan_bytes - self.total_seen;
        let slice = &chunk[..chunk.len().min(budget_left)];
        self.total_seen += slice.len();

        // Stitch previous `tail_len` bytes before `slice` so boundary-split tokens match.
        let mut combined_buf;
        let (window, win_base): (&[u8], usize) = if self.tail_len > 0 {
            combined_buf = Vec::with_capacity(self.tail_len + slice.len());
            combined_buf.extend_from_slice(&self.tail[..self.tail_len]);
            combined_buf.extend_from_slice(slice);
            (&combined_buf, chunk_base - self.tail_len)
        } else {
            (slice, chunk_base)
        };

        // Track streaming HTML context from byte 0 only when L2 XSS confirmation is active.
        let track_html = self.cfg.enable_correlation
            && self.is_html
            && self.trace.is_some_and(|t| {
                t.languages.contains(Language::Xss) && t.xss_probe.is_some_and(|p| p.len() >= 5)
            });

        if track_html
            && let Some(probe) = self.trace.and_then(|t| t.xss_probe)
            && !self.already_emitted(ResponseCategory::ConfirmedReflectedXss)
        {
            self.scan_reflected_xss_streaming(window, slice, chunk_base, win_base, probe, out);
        }

        let correlate = self.cfg.enable_correlation && self.trace.is_some();
        if self.cfg.enable_error_leak || self.cfg.enable_dlp_secrets || correlate {
            let hits = Hits::of(window);
            if self.cfg.enable_error_leak {
                self.scan_error_and_file_leaks(window, win_base, &hits, out);
            }
            if self.cfg.enable_dlp_secrets {
                self.scan_secrets_dlp(window, win_base, &hits, out);
            }
            if correlate && let Some(trace) = self.trace {
                self.scan_l2_correlation(window, win_base, &hits, trace, out);
            }
        }
        if self.cfg.enable_dlp_pii {
            self.scan_pii_dlp(window, win_base, out);
        }

        // Update rolling tail overlap buffer in O(1) space.
        if slice.len() >= TAIL_OVERLAP {
            self.tail
                .copy_from_slice(&slice[slice.len() - TAIL_OVERLAP..]);
            self.tail_len = TAIL_OVERLAP;
        } else {
            let keep = self.tail_len.min(TAIL_OVERLAP - slice.len());
            if keep > 0 && keep < self.tail_len {
                self.tail
                    .copy_within(self.tail_len - keep..self.tail_len, 0);
            }
            self.tail[keep..keep + slice.len()].copy_from_slice(slice);
            self.tail_len = keep + slice.len();
        }
    }

    /// Finalize scanning after EOF.
    pub fn finish(self, _out: &mut Vec<ResponseFinding>) {}

    #[inline]
    fn already_emitted(&self, cat: ResponseCategory) -> bool {
        self.emitted_tier[cat as usize] > 0
    }

    #[inline]
    fn already_emitted_at_least(&self, cat: ResponseCategory, tier: Tier) -> bool {
        self.emitted_tier[cat as usize] >= tier_rank(tier)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        category: ResponseCategory,
        tier: Tier,
        construct: &'static str,
        window: &[u8],
        local_span: Range<usize>,
        win_base: usize,
        out: &mut Vec<ResponseFinding>,
    ) {
        let mode = if matches!(
            category,
            ResponseCategory::PrivateKey
                | ResponseCategory::CloudSecret
                | ResponseCategory::CloudMetadata
                | ResponseCategory::PiiCard
                | ResponseCategory::PiiId
        ) || construct == "resp.dotenv_leak"
        {
            RedactMode::KeepPrefix
        } else {
            RedactMode::None
        };
        self.emit_with_redaction(
            category, tier, construct, window, local_span, win_base, mode, out,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_with_redaction(
        &mut self,
        category: ResponseCategory,
        tier: Tier,
        construct: &'static str,
        window: &[u8],
        local_span: Range<usize>,
        win_base: usize,
        redact: RedactMode,
        out: &mut Vec<ResponseFinding>,
    ) {
        if tier < self.cfg.min_tier || self.already_emitted_at_least(category, tier) {
            return;
        }
        self.emitted_tier[category as usize] = tier_rank(tier);
        let snippet = match redact {
            RedactMode::None => make_snippet(window, local_span.clone()),
            RedactMode::Full => "***[redacted]".to_string(),
            RedactMode::KeepPrefix => {
                let raw_snippet = make_snippet(window, local_span.clone());
                let mut prefix_len = raw_snippet.len().min(6);
                while prefix_len > 0 && !raw_snippet.is_char_boundary(prefix_len) {
                    prefix_len -= 1;
                }
                format!("{}***[redacted]", &raw_snippet[..prefix_len])
            }
        };
        out.push(ResponseFinding {
            category,
            tier,
            construct,
            span: (win_base + local_span.start)..(win_base + local_span.end),
            matched_snippet: snippet,
        });
    }

    fn scan_reflected_xss_streaming(
        &mut self,
        window: &[u8],
        new_slice: &[u8],
        chunk_base: usize,
        win_base: usize,
        probe: &[u8],
        out: &mut Vec<ResponseFinding>,
    ) {
        // Require the probe itself to contain active unescaped HTML/JS syntax.
        if !probe_is_active(probe) {
            for &b in new_slice {
                self.html_state.advance_byte(b);
            }
            return;
        }

        // Advance streaming HTML state byte-by-byte across `new_slice` while recording
        // the pre-byte state in a rolling ring buffer aligned to `probe.len()`.
        let overlap = chunk_base - win_base;
        for (idx, &b) in new_slice.iter().enumerate() {
            self.html_hist[self.html_hist_pos] = self.html_state.state;
            self.html_hist_pos = (self.html_hist_pos + 1) % HTML_HIST_CAP;
            self.html_hist_count = (self.html_hist_count + 1).min(HTML_HIST_CAP);
            self.html_state.advance_byte(b);

            let win_end = overlap + idx + 1;
            if win_end >= probe.len() && self.html_hist_count >= probe.len() {
                let win_start = win_end - probe.len();
                if &window[win_start..win_end] == probe {
                    let start_slot =
                        (self.html_hist_pos + HTML_HIST_CAP - probe.len()) % HTML_HIST_CAP;
                    let s_start = self.html_hist[start_slot];
                    // Active if at least one byte of the reflected probe executes outside an HTML comment.
                    let mut in_active_ctx = false;
                    for step in 0..probe.len() {
                        if !self.html_hist[(start_slot + step) % HTML_HIST_CAP].is_comment() {
                            in_active_ctx = true;
                            break;
                        }
                    }
                    // If the probe has no `<` (e.g. attribute or script breakout), require
                    // script or attribute context at the reflection start point.
                    let ctx_ok = probe.contains(&b'<')
                        || matches!(
                            s_start,
                            HtmlState::ScriptData
                                | HtmlState::BeforeAttr
                                | HtmlState::AttrValQuoted(_)
                        );
                    if in_active_ctx && ctx_ok {
                        self.emit(
                            ResponseCategory::ConfirmedReflectedXss,
                            Tier::High,
                            "resp.reflected_xss_confirmed",
                            window,
                            win_start..win_end,
                            win_base,
                            out,
                        );
                        return;
                    }
                }
            }
        }
    }

    fn scan_error_and_file_leaks(
        &mut self,
        window: &[u8],
        win_base: usize,
        hits: &Hits,
        out: &mut Vec<ResponseFinding>,
    ) {
        // 1. Database syntax/driver errors.
        if !self.already_emitted(ResponseCategory::SqlError)
            && let Some(span) = find_sql_error(hits)
        {
            self.emit(
                ResponseCategory::SqlError,
                Tier::High,
                "resp.sql_error",
                window,
                span,
                win_base,
                out,
            );
        }

        // 2. Multi-frame server stack traces.
        if !self.already_emitted(ResponseCategory::StackTrace) {
            if hits.has(const { id(b"traceback (most recent call last):") }) {
                self.seen_flags |= FLAG_PYTHON_TB;
            }
            if hits.has(const { id(b"panic:") }) {
                self.seen_flags |= FLAG_GO_PANIC;
            }
            if let Some(span) = find_stack_trace(
                window,
                win_base,
                hits,
                self.seen_flags,
                &mut self.first_java_frame_pos,
            ) {
                self.emit(
                    ResponseCategory::StackTrace,
                    Tier::High,
                    "resp.stack_trace",
                    window,
                    span,
                    win_base,
                    out,
                );
            }
        }

        // 3. OS sensitive file disclosures (`/etc/passwd`, `/etc/shadow`, `win.ini`, `/proc/self/environ`).
        if !self.already_emitted(ResponseCategory::OsFileLeak) {
            if hits.has(const { id(b"[extensions]") }) {
                self.seen_flags |= FLAG_WIN_EXT;
            }
            if hits.has(const { id(b"[fonts]") })
                || hits.has(const { id(b"[mci extensions]") })
                || hits.has(const { id(b"; for 16-bit app support") })
            {
                self.seen_flags |= FLAG_WIN_FONTS;
            }
            if window.contains(&0) {
                self.seen_flags |= FLAG_PROC_NUL;
            }
            if hits.has(const { id(b"path=/") }) {
                self.seen_flags |= FLAG_PROC_PATH;
            }
            if hits.has(const { id(b"home=/") }) || hits.has(const { id(b"user=") }) {
                self.seen_flags |= FLAG_PROC_HOME_USER;
            }
            if let Some((span, is_shadow)) = find_etc_passwd_or_shadow(window, hits) {
                let redact = if is_shadow {
                    RedactMode::KeepPrefix
                } else {
                    RedactMode::None
                };
                self.emit_with_redaction(
                    ResponseCategory::OsFileLeak,
                    Tier::High,
                    "resp.os_file_leak",
                    window,
                    span,
                    win_base,
                    redact,
                    out,
                );
            } else if (self.seen_flags & (FLAG_WIN_EXT | FLAG_WIN_FONTS))
                == (FLAG_WIN_EXT | FLAG_WIN_FONTS)
            {
                let span = hits
                    .at(const { id(b"[extensions]") })
                    .or_else(|| hits.at(const { id(b"[fonts]") }))
                    .map(|p| p..(p + 12).min(window.len()))
                    .unwrap_or(0..window.len().min(32));
                self.emit(
                    ResponseCategory::OsFileLeak,
                    Tier::High,
                    "resp.os_file_leak",
                    window,
                    span,
                    win_base,
                    out,
                );
            } else if (self.seen_flags & (FLAG_PROC_NUL | FLAG_PROC_PATH | FLAG_PROC_HOME_USER))
                == (FLAG_PROC_NUL | FLAG_PROC_PATH | FLAG_PROC_HOME_USER)
            {
                self.emit_with_redaction(
                    ResponseCategory::OsFileLeak,
                    Tier::High,
                    "resp.os_file_leak",
                    window,
                    0..window.len().min(64),
                    win_base,
                    RedactMode::Full,
                    out,
                );
            }
        }

        // 4. Raw server source / `.env` / `phpinfo()` / directory listing leaks.
        // Evaluate all Tier::High checks before Tier::Medium `resp.directory_listing` so
        // directory listings can neither suppress High leaks nor block upgrades.
        if !self.already_emitted_at_least(ResponseCategory::SourceLeak, Tier::High) {
            if hits.has(const { id(b"db_password=") }) || hits.has(const { id(b"database_url=") }) {
                self.seen_flags |= FLAG_ENV_DB_PASS;
            }
            if hits.has(const { id(b"app_key=") })
                || hits.has(const { id(b"aws_secret_access_key=") })
                || hits.has(const { id(b"redis_password=") })
                || hits.has(const { id(b"jwt_secret=") })
            {
                self.seen_flags |= FLAG_ENV_APP_KEY;
            }
            if hits.has(const { id(b"<title>phpinfo()</title>") }) {
                self.seen_flags |= FLAG_PHPINFO_TITLE;
            }
            if hits.has(const { id(b"<title>index of /") }) {
                self.seen_flags |= FLAG_INDEX_OF;
            }
            if (self.seen_flags & (FLAG_ENV_DB_PASS | FLAG_ENV_APP_KEY))
                == (FLAG_ENV_DB_PASS | FLAG_ENV_APP_KEY)
            {
                let anchor = [
                    const { id(b"db_password=") },
                    const { id(b"database_url=") },
                    const { id(b"app_key=") },
                    const { id(b"aws_secret_access_key=") },
                    const { id(b"redis_password=") },
                    const { id(b"jwt_secret=") },
                ]
                .into_iter()
                .find_map(|literal| hits.at(literal));
                let (pos, redact) = match anchor {
                    Some(p) => (p, RedactMode::KeepPrefix),
                    None => (0, RedactMode::Full),
                };
                self.emit_with_redaction(
                    ResponseCategory::SourceLeak,
                    Tier::High,
                    "resp.dotenv_leak",
                    window,
                    pos..(pos + 32).min(window.len()),
                    win_base,
                    redact,
                    out,
                );
            } else if (self.seen_flags & FLAG_PHPINFO_TITLE) != 0
                && hits.has(const { id(b"php version") })
            {
                let pos = hits.at(const { id(b"phpinfo()") }).unwrap_or(0);
                self.emit(
                    ResponseCategory::SourceLeak,
                    Tier::High,
                    "resp.phpinfo_leak",
                    window,
                    pos..(pos + 32).min(window.len()),
                    win_base,
                    out,
                );
            } else if let Some(span) = find_raw_source_leak(window, hits) {
                self.emit(
                    ResponseCategory::SourceLeak,
                    Tier::High,
                    "resp.source_leak",
                    window,
                    span,
                    win_base,
                    out,
                );
            } else if !self.already_emitted_at_least(ResponseCategory::SourceLeak, Tier::Medium)
                && (self.seen_flags & FLAG_INDEX_OF) != 0
                && hits.has(const { id(b"parent directory") })
            {
                let pos = hits.at(const { id(b"index of /") }).unwrap_or(0);
                self.emit(
                    ResponseCategory::SourceLeak,
                    Tier::Medium,
                    "resp.directory_listing",
                    window,
                    pos..(pos + 32).min(window.len()),
                    win_base,
                    out,
                );
            }
        }

        // 5. Cloud IMDS metadata JSON disclosure (raw JSON and JSON-escaped strings).
        if !self.already_emitted(ResponseCategory::CloudMetadata) {
            for (key, flag) in [
                (const { id(b"accesskeyid") }, FLAG_AWS_ACCESS),
                (const { id(b"secretaccesskey") }, FLAG_AWS_SECRET),
                (const { id(b"token") }, FLAG_AWS_TOKEN),
                (const { id(b"azenvironment") }, FLAG_AZURE_ENV),
                (const { id(b"subscriptionid") }, FLAG_AZURE_SUB),
                (const { id(b"vmid") }, FLAG_AZURE_VMID),
            ] {
                if contains_json_key_ci(window, hits.at(key), LITERALS[key]) {
                    self.seen_flags |= flag;
                }
            }
            let aws_imds = (self.seen_flags & (FLAG_AWS_ACCESS | FLAG_AWS_SECRET | FLAG_AWS_TOKEN))
                == (FLAG_AWS_ACCESS | FLAG_AWS_SECRET | FLAG_AWS_TOKEN);
            let azure_imds = (self.seen_flags
                & (FLAG_AZURE_ENV | FLAG_AZURE_SUB | FLAG_AZURE_VMID))
                == (FLAG_AZURE_ENV | FLAG_AZURE_SUB | FLAG_AZURE_VMID);
            if aws_imds || azure_imds {
                let anchor = [
                    const { id(b"accesskeyid") },
                    const { id(b"secretaccesskey") },
                    const { id(b"token") },
                    const { id(b"azenvironment") },
                    const { id(b"subscriptionid") },
                    const { id(b"vmid") },
                ]
                .into_iter()
                .find_map(|literal| hits.at(literal));
                let (pos, redact) = match anchor {
                    Some(p) => (p, RedactMode::KeepPrefix),
                    None => (0, RedactMode::Full),
                };
                self.emit_with_redaction(
                    ResponseCategory::CloudMetadata,
                    Tier::High,
                    "resp.cloud_metadata",
                    window,
                    pos..(pos + 48).min(window.len()),
                    win_base,
                    redact,
                    out,
                );
            }
        }
    }

    fn scan_secrets_dlp(
        &mut self,
        window: &[u8],
        win_base: usize,
        hits: &Hits,
        out: &mut Vec<ResponseFinding>,
    ) {
        if !self.already_emitted(ResponseCategory::PrivateKey)
            && hits.has(const { id(b"-----begin ") })
            && let Some(span) = find_pem_private_key(window)
        {
            self.emit(
                ResponseCategory::PrivateKey,
                Tier::High,
                "resp.private_key",
                window,
                span,
                win_base,
                out,
            );
        }
        if !self.already_emitted(ResponseCategory::CloudSecret)
            && let Some((construct, span)) = find_cloud_secret(window, &hits.secrets)
        {
            self.emit(
                ResponseCategory::CloudSecret,
                Tier::High,
                construct,
                window,
                span,
                win_base,
                out,
            );
        }
    }

    fn scan_pii_dlp(&mut self, window: &[u8], win_base: usize, out: &mut Vec<ResponseFinding>) {
        if !self.already_emitted(ResponseCategory::PiiCard)
            && let Some(span) = find_context_anchored_card(window)
        {
            self.emit(
                ResponseCategory::PiiCard,
                Tier::Medium,
                "resp.pii_card",
                window,
                span,
                win_base,
                out,
            );
        }
        if !self.already_emitted(ResponseCategory::PiiId)
            && let Some(span) = find_context_anchored_cn_id(window)
        {
            self.emit(
                ResponseCategory::PiiId,
                Tier::Medium,
                "resp.pii_national_id",
                window,
                span,
                win_base,
                out,
            );
        }
    }

    fn scan_l2_correlation(
        &mut self,
        window: &[u8],
        win_base: usize,
        hits: &Hits,
        trace: RequestTrace<'_>,
        out: &mut Vec<ResponseFinding>,
    ) {
        // SQLi confirmation: request had SQL signal + response shows DB error (or 500 + SQL error).
        if trace.languages.contains(Language::Sql)
            && !self.already_emitted(ResponseCategory::ConfirmedSqli)
            && (self.already_emitted(ResponseCategory::SqlError)
                || find_sql_error(hits).is_some()
                || (self.status >= 500
                    && (contains_ci(window, b"sqlstate[") || contains_ci(window, b"jdbc"))))
        {
            let span = find_sql_error(hits).unwrap_or(0..window.len().min(64));
            self.emit(
                ResponseCategory::ConfirmedSqli,
                Tier::High,
                "resp.sqli_error_confirmed",
                window,
                span,
                win_base,
                out,
            );
        }

        // LFI confirmation: request had Path signal + response leaks OS file or server source/`.env`.
        if trace.languages.contains(Language::Path)
            && !self.already_emitted(ResponseCategory::ConfirmedLfi)
            && (self.already_emitted(ResponseCategory::OsFileLeak)
                || self.already_emitted(ResponseCategory::SourceLeak)
                || find_etc_passwd_or_shadow(window, hits).is_some())
        {
            let found = find_etc_passwd_or_shadow(window, hits);
            let (span, redact) = match found {
                Some((s, false)) => (s, RedactMode::None),
                Some((s, true)) => (s, RedactMode::KeepPrefix),
                // Fallback spans may point into `.env` secrets, `/proc/self/environ`,
                // or raw source credentials; never log raw body bytes unredacted.
                None => (0..window.len().min(64), RedactMode::Full),
            };
            self.emit_with_redaction(
                ResponseCategory::ConfirmedLfi,
                Tier::High,
                "resp.lfi_confirmed",
                window,
                span,
                win_base,
                redact,
                out,
            );
        }

        // RCE confirmation: request had Shell/Code/Template/Lookup/Deser signal + command output echo.
        let rce_langs = trace.languages.contains(Language::Shell)
            || trace.languages.contains(Language::Code)
            || trace.languages.contains(Language::Template)
            || trace.languages.contains(Language::Lookup)
            || trace.languages.contains(Language::Deser);
        if rce_langs
            && !self.already_emitted(ResponseCategory::ConfirmedRce)
            && let Some(span) = find_rce_command_echo(window)
        {
            self.emit(
                ResponseCategory::ConfirmedRce,
                Tier::High,
                "resp.rce_confirmed",
                window,
                span,
                win_base,
                out,
            );
        }

        // SSRF confirmation: request had SSRF signal + cloud metadata or internal service banner.
        if trace.languages.contains(Language::Ssrf)
            && !self.already_emitted(ResponseCategory::ConfirmedSsrf)
        {
            if contains_ci(window, b"ami-id") {
                self.seen_flags |= FLAG_IMDS_AMI;
            }
            let imds_listing =
                (self.seen_flags & FLAG_IMDS_AMI) != 0 && contains_ci(window, b"instance-id");
            let internal_banner = find_ci(window, b"redis_version:")
                .or_else(|| find_ci(window, b"ssh-2.0-"))
                .or_else(|| find_ci(window, b"\"cluster_name\""));
            if self.already_emitted(ResponseCategory::CloudMetadata)
                || imds_listing
                || internal_banner.is_some()
            {
                let cloud_meta = self.already_emitted(ResponseCategory::CloudMetadata);
                let pos = internal_banner
                    .or_else(|| find_ci(window, b"instance-id"))
                    .unwrap_or(0);
                let redact = if cloud_meta {
                    RedactMode::Full
                } else {
                    RedactMode::None
                };
                self.emit_with_redaction(
                    ResponseCategory::ConfirmedSsrf,
                    Tier::High,
                    "resp.ssrf_confirmed",
                    window,
                    pos..(pos + 48).min(window.len()),
                    win_base,
                    redact,
                    out,
                );
            }
        }
    }
}

/// Convenience one-shot response-body inspector (e.g. for `@detectResponseLeak`).
/// When `body.len() > cfg.max_scan_bytes`, inspects both a head and a tail window
/// within the `cfg.max_scan_bytes` budget so trailing leaks cannot be pushed past a cutoff.
pub fn inspect_body(
    cfg: &ResponseConfig,
    status: u16,
    content_type: &[u8],
    body: &[u8],
    trace: Option<RequestTrace<'_>>,
) -> Vec<ResponseFinding> {
    let mut out = Vec::new();
    let Some(mut scanner) = ResponseScanner::new(cfg, status, content_type, trace) else {
        return out;
    };
    if body.len() <= cfg.max_scan_bytes {
        scanner.feed(body, &mut out);
    } else {
        let head_len = cfg.max_scan_bytes / 2;
        let tail_len = cfg.max_scan_bytes - head_len;
        let tail_start = body.len() - tail_len;
        if head_len > 0 {
            scanner.feed_at(&body[..head_len], 0, &mut out);
        }
        // Fail closed across the skipped middle gap: reset rolling overlap, HTML
        // parser state (a comment/`<style>` opened in head may close in the skipped
        // middle), and probe history while keeping cross-chunk flags and dedup tiers.
        scanner.tail_len = 0;
        scanner.html_state = StreamingHtmlState::default();
        scanner.html_hist_pos = 0;
        scanner.html_hist_count = 0;
        if tail_len > 0 {
            scanner.feed_at(&body[tail_start..], tail_start, &mut out);
        }
    }
    scanner.finish(&mut out);
    out
}
