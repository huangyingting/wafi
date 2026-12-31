//! HTML / JavaScript (XSS) semantic analyser: an iterative HTML5 tag and
//! attribute tokenizer paired with a bounded JavaScript analyser across HTML
//! text, attribute-breakout, URL-attribute, and script-body contexts.

use crate::profile::{ByteClass, ByteProfile, contains_ci, find_byte, head_tail_slices};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

mod attr_breakout;
mod html;
mod js_breakout;
mod uri_css;
use attr_breakout::scan_attr_breakout;
use html::scan_html;
use js_breakout::scan_js_breakout;
use uri_css::{check_dangerous_uri, trim_leading_quotes};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_TOKENS: usize = 16_384;

/// Fast prefilter: XSS requires `<`, or `=` (attribute breakout), or `:`
/// (URL schemes), or a quote paired with `(` / `` ` `` / `;`, or `.`/`[` + `(`.
pub fn maybe_matches(profile: &ByteProfile) -> bool {
    if profile.len < 4 {
        return false;
    }
    if profile.has(ByteClass::Lt) {
        return true;
    }
    if profile.has(ByteClass::Equals) && profile.has_alpha() {
        return true;
    }
    if profile.has(ByteClass::Colon) && profile.has_alpha() {
        return true;
    }
    if profile.has(ByteClass::Dollar) && profile.has(ByteClass::Brace) {
        return true;
    }
    if profile.has_quote()
        && profile.has_any(
            ByteClass::Paren as u32
                | ByteClass::Backtick as u32
                | ByteClass::Semicolon as u32
                | ByteClass::Brace as u32,
        )
    {
        return true;
    }
    if profile.has(ByteClass::Paren)
        && profile.has_alpha()
        && profile
            .has_any(ByteClass::Dot as u32 | ByteClass::Bracket as u32 | ByteClass::Nul as u32)
    {
        return true;
    }
    false
}

pub struct XssAnalyser;

impl Analyser for XssAnalyser {
    fn language(&self) -> Language {
        Language::Xss
    }

    fn maybe_matches(&self, profile: &ByteProfile) -> bool {
        maybe_matches(profile)
    }

    fn detect(&self, input: &[u8]) -> Option<Finding> {
        detect(input)
    }

    fn detect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> Option<Finding> {
        detect_with_profile(input, profile)
    }

    fn inspect_with_profile(&self, input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
        inspect_with_profile(input, profile)
    }
}

/// Bounded linear JS analyser (delegating to the shared ECMAScript parser in
/// `crate::js`): checks whether `src` contains an executable JS construct.
pub(crate) fn js_is_executable(src: &[u8]) -> bool {
    crate::js::analyze_script(src).is_xss_executable()
}

/// `Finding::context` of an `on*` handler that only calls page code, with
/// no dangerous call or sink.
pub(crate) const HANDLER_PAGE_CALL: &str = "handler_page_call";

/// Update `best` if `candidate` has strictly higher tier.
fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Detect XSS in `input` across HTML text, attribute, URL, and JS breakout contexts.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    detect_with_profile(input, &profile)
}

pub fn detect_with_profile(input: &[u8], profile: &ByteProfile) -> Option<Finding> {
    inspect_with_profile(input, profile).finding
}

fn detect_window(slice: &[u8], profile: &ByteProfile) -> (Option<Finding>, bool) {
    if !maybe_matches(profile) {
        return (None, false);
    }

    let mut best: Option<Finding> = None;
    let mut over_budget = false;

    // 1. Direct or quote-prefixed URL context (`javascript:alert(1)`, `"data:text/html,..."`).
    if profile.has(ByteClass::Colon) {
        let trimmed = trim_leading_quotes(slice);
        if let Some((tier, construct)) = check_dangerous_uri(trimmed) {
            update_best(
                &mut best,
                Finding {
                    tier,
                    construct,
                    context: "url",
                    span: 0..slice.len(),
                },
            );
        }
    }

    // 2. HTML text context (plus tail-window scan on token budget exhaustion
    //    and CDATA-unwrapped mXSS re-scan when `<![CDATA[` is present).
    if profile.has(ByteClass::Lt) {
        let mut html_tokens = 0usize;
        scan_html(
            slice,
            profile,
            "html",
            true,
            &mut html_tokens,
            MAX_TOKENS,
            &mut best,
            &mut over_budget,
        );
        // When `MAX_TOKENS` is exhausted by padding tags (e.g. forged binary
        // header + 16k `<a>` tags + `<script>alert(1)</script>`), also scan a
        // bounded 4 KiB tail window aligned to `<` so trailing XSS hits High.
        if html_tokens >= MAX_TOKENS
            && best.as_ref().is_none_or(|f| f.tier < Tier::High)
            && slice.len() > 4096
        {
            let tail_base = slice.len() - 4096;
            if let Some(lt_rel) = slice[tail_base..].iter().position(|&b| b == b'<') {
                let tail_start = tail_base + lt_rel;
                let tail_slice = &slice[tail_start..];
                let tp = ByteProfile::of(tail_slice);
                let mut tail_tokens = 0usize;
                let mut tail_best = None;
                scan_html(
                    tail_slice,
                    &tp,
                    "html_tail",
                    false,
                    &mut tail_tokens,
                    2048,
                    &mut tail_best,
                    &mut over_budget,
                );
                if let Some(mut tf) = tail_best {
                    tf.span = (tf.span.start + tail_start).min(slice.len())
                        ..(tf.span.end + tail_start).min(slice.len());
                    update_best(&mut best, tf);
                }
            }
        }
        if best.as_ref().is_none_or(|f| f.tier < Tier::High)
            && profile.has(ByteClass::Bang)
            && profile.has(ByteClass::Bracket)
            && contains_ci(slice, b"<![cdata[")
        {
            let mut unwrapped = Vec::with_capacity(slice.len());
            let mut k = 0usize;
            while k < slice.len() {
                if slice[k..].len() >= 9 && slice[k..k + 9].eq_ignore_ascii_case(b"<![cdata[") {
                    k += 9;
                } else if slice[k..].starts_with(b"]]>") {
                    k += 3;
                } else {
                    unwrapped.push(slice[k]);
                    k += 1;
                }
            }
            let up = ByteProfile::of(&unwrapped);
            let mut cdata_tokens = 0usize;
            scan_html(
                &unwrapped,
                &up,
                "html_cdata",
                false,
                &mut cdata_tokens,
                MAX_TOKENS,
                &mut best,
                &mut over_budget,
            );
        }
    }

    // 2b. Embedded `javascript:` URI fallback (e.g. `location=?javascript:alert(1)`),
    // scanning multiple occurrences + tail fallback + over_budget reporting so
    // benign `javascript:void(0)` prefixes cannot mask a subsequent `javascript:alert(1)`.
    if best.as_ref().is_none_or(|f| f.tier < Tier::High) && profile.has(ByteClass::Colon) {
        const MAX_JS_URI_PROBES: usize = 16;
        const TAIL_JS_URI_PROBES: usize = 8;
        let check_js_uri_at = |pos: usize, best: &mut Option<Finding>| -> bool {
            let tail = &slice[pos..];
            let uri_end = if pos >= 2 && &slice[pos - 2..pos] == b"\\\"" {
                tail.windows(2)
                    .position(|w| w == b"\\\"")
                    .unwrap_or(tail.len())
            } else if pos >= 1 && matches!(slice[pos - 1], b'"' | b'\'' | b'`') {
                let q = slice[pos - 1];
                tail.iter().position(|&b| b == q).unwrap_or(tail.len())
            } else if pos >= 1 && slice[pos - 1] == b'=' {
                let mut k = 0usize;
                while k < tail.len() {
                    let b = tail[k];
                    if matches!(b, b'<' | b'>' | b'\r' | b'\n' | b'"' | b'\'') {
                        break;
                    }
                    if b == b'&'
                        && (k == 0 || tail[k - 1] != b'&')
                        && tail.get(k + 1) != Some(&b'&')
                    {
                        break;
                    }
                    k += 1;
                }
                k
            } else {
                tail.iter()
                    .position(|&b| matches!(b, b'<' | b'>' | b'\r' | b'\n'))
                    .unwrap_or(tail.len())
            };
            if let Some((tier, construct)) = check_dangerous_uri(&tail[..uri_end]) {
                update_best(
                    best,
                    Finding {
                        tier,
                        construct,
                        context: "url",
                        span: pos..pos + uri_end,
                    },
                );
                return best.as_ref().is_some_and(|f| f.tier == Tier::High);
            }
            false
        };
        let mut ci = 10usize;
        let mut matches_checked = 0usize;
        let mut hit_js_cap_at = None;
        while let Some(k) = slice.get(ci..).and_then(|rest| find_byte(rest, b':')) {
            ci += k;
            if slice[ci - 10..ci].eq_ignore_ascii_case(b"javascript") {
                let pos = ci - 10;
                if pos == 0 || !slice[pos - 1].is_ascii_alphanumeric() {
                    if matches_checked >= MAX_JS_URI_PROBES {
                        over_budget = true;
                        hit_js_cap_at = Some(pos);
                        break;
                    }
                    matches_checked += 1;
                    if check_js_uri_at(pos, &mut best) {
                        break;
                    }
                }
                ci += 11;
                continue;
            }
            ci += 1;
        }
        if best.as_ref().is_none_or(|f| f.tier < Tier::High)
            && let Some(cap_pos) = hit_js_cap_at
        {
            let mut tail_checked = 0usize;
            let mut k = slice.len();
            while k > cap_pos + 10 && tail_checked < TAIL_JS_URI_PROBES {
                k -= 1;
                if slice[k] == b':' && slice[k - 10..k].eq_ignore_ascii_case(b"javascript") {
                    let pos = k - 10;
                    if pos == 0 || !slice[pos - 1].is_ascii_alphanumeric() {
                        tail_checked += 1;
                        if check_js_uri_at(pos, &mut best) {
                            break;
                        }
                    }
                }
            }
            if best.as_ref().is_none_or(|f| f.tier < Tier::High) {
                update_best(
                    &mut best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: "url",
                        span: cap_pos..slice.len(),
                    },
                );
            }
        }
    }

    // 3. Attribute-breakout context.
    if best.as_ref().is_none_or(|f| f.tier < Tier::High)
        && profile.has(ByteClass::Equals)
        && profile.has_quote()
    {
        scan_attr_breakout(slice, &mut best);
    }

    // 4. JS string / template / bracket / constructor / NUL breakout context.
    if best.as_ref().is_none_or(|f| f.tier < Tier::High)
        && (profile.has_quote()
            || profile.has(ByteClass::Nul)
            || (profile.has(ByteClass::Dollar) && profile.has(ByteClass::Brace))
            || (profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren))
            || (profile.has(ByteClass::Bracket) && profile.has_alpha()))
    {
        scan_js_breakout(slice, profile, &mut best, &mut over_budget);
    }

    (best, over_budget)
}

pub fn inspect_with_profile(input: &[u8], profile: &ByteProfile) -> AnalysisOutcome {
    if !maybe_matches(profile) {
        return AnalysisOutcome::default();
    }
    let (head, tail) = head_tail_slices(input, MAX_SCAN_BYTES);
    let (mut best, mut over_budget) = if tail.is_none() {
        detect_window(head, profile)
    } else {
        let hp = ByteProfile::of(head);
        detect_window(head, &hp)
    };
    let mut incomplete = None;
    if let Some((tail_offset, tail_slice)) = tail {
        if best.as_ref().is_none_or(|b| b.tier < Tier::High) {
            let tp = ByteProfile::of(tail_slice);
            let (tf, tob) = detect_window(tail_slice, &tp);
            over_budget |= tob;
            if let Some(mut tf) = tf {
                tf.span = (tf.span.start + tail_offset).min(input.len())
                    ..(tf.span.end + tail_offset).min(input.len());
                update_best(&mut best, tf);
            }
        }
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Xss),
            reason: "scan_bytes_truncated",
            scanned_bytes: head.len() + tail_slice.len(),
            input_bytes: input.len(),
        });
    }
    if over_budget && incomplete.is_none() {
        incomplete = Some(IncompleteInspection {
            language: Some(Language::Xss),
            reason: "xss_or_js_budget",
            scanned_bytes: input.len().min(MAX_SCAN_BYTES),
            input_bytes: input.len(),
        });
    }
    AnalysisOutcome {
        finding: best,
        incomplete,
    }
}
