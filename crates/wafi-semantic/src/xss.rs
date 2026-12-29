//! HTML / JavaScript (XSS) semantic analyser: an iterative HTML5 tag and
//! attribute tokenizer paired with a bounded JavaScript analyser across HTML
//! text, attribute-breakout, URL-attribute, and script-body contexts.

use crate::profile::{ByteClass, ByteProfile, binary_policy, head_tail_slices, is_verified_binary};
use crate::{Analyser, AnalysisOutcome, Finding, IncompleteInspection, Language, Tier};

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

/// Known HTML/DOM event handler names (all lowercase, starting with `on`).
fn is_known_event_handler(name: &[u8]) -> bool {
    if name.len() < 5 || !name[..2].eq_ignore_ascii_case(b"on") {
        return false;
    }
    const EVENTS: &[&[u8]] = &[
        b"onabort",
        b"onactivate",
        b"onafterprint",
        b"onanimationcancel",
        b"onanimationend",
        b"onanimationiteration",
        b"onanimationstart",
        b"onauxclick",
        b"onbeforecopy",
        b"onbeforecut",
        b"onbeforeinput",
        b"onbeforepaste",
        b"onbeforeprint",
        b"onbeforetoggle",
        b"onbeforeunload",
        b"onbegin",
        b"onblur",
        b"onbounce",
        b"oncanplay",
        b"oncanplaythrough",
        b"onchange",
        b"onclick",
        b"onclose",
        b"oncontentvisibilityautostatechange",
        b"oncontextmenu",
        b"oncopy",
        b"oncuechange",
        b"oncut",
        b"ondblclick",
        b"ondeactivate",
        b"ondrag",
        b"ondragend",
        b"ondragenter",
        b"ondragleave",
        b"ondragover",
        b"ondragstart",
        b"ondrop",
        b"ondurationchange",
        b"onemptied",
        b"onend",
        b"onended",
        b"onerror",
        b"onfinish",
        b"onfocus",
        b"onfocusin",
        b"onfocusout",
        b"onformdata",
        b"onfullscreenchange",
        b"ongotpointercapture",
        b"onhashchange",
        b"oninput",
        b"oninvalid",
        b"onkeydown",
        b"onkeypress",
        b"onkeyup",
        b"onload",
        b"onloadeddata",
        b"onloadedmetadata",
        b"onloadend",
        b"onloadstart",
        b"onlostpointercapture",
        b"onmessage",
        b"onmessageerror",
        b"onmousedown",
        b"onmouseenter",
        b"onmouseleave",
        b"onmousemove",
        b"onmouseout",
        b"onmouseover",
        b"onmouseup",
        b"onmousewheel",
        b"onoffline",
        b"ononline",
        b"onpagehide",
        b"onpageshow",
        b"onpaste",
        b"onpause",
        b"onplay",
        b"onplaying",
        b"onpointercancel",
        b"onpointerdown",
        b"onpointerenter",
        b"onpointerleave",
        b"onpointermove",
        b"onpointerout",
        b"onpointerover",
        b"onpointerrawupdate",
        b"onpointerup",
        b"onpopstate",
        b"onprogress",
        b"onpropertychange",
        b"onratechange",
        b"onreadystatechange",
        b"onrepeat",
        b"onreset",
        b"onresize",
        b"onscroll",
        b"onscrollend",
        b"onsearch",
        b"onsecuritypolicyviolation",
        b"onseeked",
        b"onseeking",
        b"onselect",
        b"onselectionchange",
        b"onshow",
        b"onslotchange",
        b"onstalled",
        b"onstart",
        b"onstorage",
        b"onsubmit",
        b"onsuspend",
        b"ontimeupdate",
        b"ontoggle",
        b"ontouchcancel",
        b"ontouchend",
        b"ontouchmove",
        b"ontouchstart",
        b"ontransitioncancel",
        b"ontransitionend",
        b"ontransitionrun",
        b"ontransitionstart",
        b"onunhandledrejection",
        b"onunload",
        b"onvolumechange",
        b"onwaiting",
        b"onwebkitanimationend",
        b"onwebkitanimationiteration",
        b"onwebkitanimationstart",
        b"onwebkittransitionend",
        b"onwheel",
    ];
    EVENTS.iter().any(|e| name.eq_ignore_ascii_case(e))
}

fn is_url_attr(name: &[u8]) -> bool {
    const ATTRS: &[&[u8]] = &[
        b"href",
        b"src",
        b"action",
        b"formaction",
        b"xlink:href",
        b"data",
        b"poster",
        b"background",
        b"codebase",
        b"dynsrc",
        b"lowsrc",
        b"ping",
    ];
    ATTRS.iter().any(|a| name.eq_ignore_ascii_case(a))
}

fn is_high_risk_tag(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"script")
}

fn is_dangerous_embed_tag(name: &[u8]) -> bool {
    const TAGS: &[&[u8]] = &[
        b"iframe",
        b"object",
        b"embed",
        b"applet",
        b"base",
        b"frameset",
    ];
    TAGS.iter().any(|t| name.eq_ignore_ascii_case(t))
}

/// Return true for harmless no-op `javascript:` placeholder URIs such as
/// `javascript:void(0)`, `javascript:void(0);`, `javascript:void 0`, `javascript:;`.
fn is_benign_js_noop(rest: &[u8]) -> bool {
    let mut cleaned = [0u8; 32];
    let mut len = 0usize;
    for &b in rest {
        if b.is_ascii_whitespace() || b == b';' {
            continue;
        }
        if len >= cleaned.len() {
            return false;
        }
        cleaned[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let s = &cleaned[..len];
    if s.is_empty()
        || s == b"void(0)"
        || s == b"void0"
        || s == b"void(0x0)"
        || s == b"void(null)"
        || s == b"voidnull"
        || s == b"void('')"
        || s == b"void(\"\")"
        || s == b"//"
        || s == b"false"
        || s == b"returnfalse"
        || s == b"null"
        || s == b"undefined"
        || s == b"0"
    {
        return true;
    }
    // Semver SDK tag strings like `javascript:2.8.18` (dotted version >= 2 dots
    // is a JS SyntaxError and cannot execute in any browser).
    let ver = s.strip_prefix(b"v").unwrap_or(s);
    let dots = ver.iter().filter(|&&b| b == b'.').count();
    dots >= 2
        && ver.first().is_some_and(u8::is_ascii_digit)
        && ver
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Check whether an inline `image/svg+xml` data URI payload contains active
/// SVG scripting/execution constructs (as opposed to static `<path>` icons).
fn svg_payload_is_active(payload: &[u8], is_base64: bool) -> bool {
    let decoded_b64;
    let trimmed_payload = payload.trim_ascii_start();
    let body = if is_base64 && !trimmed_payload.starts_with(b"<") {
        let compact: Vec<u8> = trimmed_payload
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if let Some(d) = crate::decode::decode_base64_slice(&compact) {
            decoded_b64 = d;
            decoded_b64.as_slice()
        } else {
            return true;
        }
    } else {
        trimmed_payload
    };
    let decoded_url;
    let body = if body.contains(&b'%') {
        let mut out = Vec::with_capacity(body.len());
        let mut i = 0;
        while i < body.len() {
            if body[i] == b'%'
                && i + 2 < body.len()
                && let (Some(hi), Some(lo)) = (
                    (body[i + 1] as char).to_digit(16),
                    (body[i + 2] as char).to_digit(16),
                )
            {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            } else {
                out.push(body[i]);
                i += 1;
            }
        }
        decoded_url = out;
        decoded_url.as_slice()
    } else {
        body
    };
    if contains_ci(body, b"<script")
        || contains_ci(body, b"javascript:")
        || contains_ci(body, b"vbscript:")
        || contains_ci(body, b"<foreignobject")
        || contains_ci(body, b"<animate")
        || contains_ci(body, b"<set")
        || contains_ci(body, b"<use")
        || contains_ci(body, b"<iframe")
        || contains_ci(body, b"<object")
        || contains_ci(body, b"<embed")
        || contains_ci(body, b"<handler")
        || contains_ci(body, b"xlink:href")
        || contains_ci(body, b"href=")
        || contains_ci(body, b"&#")
    {
        return true;
    }
    // Check for any `on<event>=` attribute inside the SVG markup.
    for w in body.windows(4) {
        if (w[0].is_ascii_whitespace() || matches!(w[0], b'/' | b'<' | b'"' | b'\''))
            && w[1..3].eq_ignore_ascii_case(b"on")
            && w[3].is_ascii_alphabetic()
        {
            return true;
        }
    }
    false
}

/// Strip ASCII whitespace and control chars (WHATWG URL scheme normalization)
/// and check for dangerous executable URI schemes. Decodes HTML character
/// references first when `&` is present (WHATWG HTML5 attribute-value decoding).
fn check_dangerous_uri(val: &[u8]) -> Option<(Tier, &'static str)> {
    let decoded_owned;
    let val = if val.contains(&b'&') {
        if let Some(d) = crate::decode::decode_html_entities(val) {
            decoded_owned = d;
            decoded_owned.as_slice()
        } else {
            val
        }
    } else {
        val
    };
    // Strip leading whitespace/control and ignore embedded tab/CR/LF (raw or `%09`/`%0a`/`%0d`/`%00`) in scheme.
    let mut scheme = [0u8; 24];
    let mut slen = 0usize;
    let mut colon_pos = None;
    let mut idx = 0usize;
    while idx < val.len() {
        let b = val[idx];
        if slen == 0 && (b <= 0x20 || b == 0x7f) {
            idx += 1;
            continue;
        }
        if b == b'\t' || b == b'\r' || b == b'\n' || b == 0 {
            idx += 1;
            continue;
        }
        // Strip inline HTML comments inside scheme (`javas<!-- -->cript:alert(1)`).
        if b == b'<'
            && val[idx..].starts_with(b"<!--")
            && let Some(end_rel) = val[idx + 4..].windows(3).position(|w| w == b"-->")
        {
            idx += 4 + end_rel + 3;
            continue;
        }
        if b == b'%'
            && idx + 2 < val.len()
            && (val[idx..idx + 3].eq_ignore_ascii_case(b"%09")
                || val[idx..idx + 3].eq_ignore_ascii_case(b"%0a")
                || val[idx..idx + 3].eq_ignore_ascii_case(b"%0d")
                || val[idx..idx + 3].eq_ignore_ascii_case(b"%00"))
        {
            idx += 3;
            continue;
        }
        if b == b':' {
            colon_pos = Some(idx);
            break;
        }
        if slen < scheme.len() {
            scheme[slen] = b.to_ascii_lowercase();
            slen += 1;
        } else {
            return None;
        }
        idx += 1;
    }
    let colon = colon_pos?;
    let s = &scheme[..slen];
    let rest = &val[colon + 1..];

    if s == b"javascript" || s == b"vbscript" || s == b"livescript" || s == b"mocha" {
        if s == b"javascript" && is_benign_js_noop(rest) {
            return None;
        }
        if rest.iter().any(|&b| !b.is_ascii_whitespace()) {
            let tier = if js_is_executable(rest) {
                Tier::High
            } else {
                Tier::Medium
            };
            return Some((tier, "xss.javascript_uri"));
        }
        return Some((Tier::Medium, "xss.javascript_uri"));
    }

    if s == b"data" {
        let mut mime = [0u8; 32];
        let mut mlen = 0usize;
        for &b in rest {
            if b == b';' || b == b',' {
                break;
            }
            if b.is_ascii_whitespace() {
                continue;
            }
            if mlen < mime.len() {
                mime[mlen] = b.to_ascii_lowercase();
                mlen += 1;
            }
        }
        let m = &mime[..mlen];
        if m == b"text/html"
            || m == b"application/xhtml+xml"
            || m == b"text/javascript"
            || m == b"application/javascript"
        {
            if rest.contains(&b',') {
                return Some((Tier::High, "xss.data_uri"));
            }
        } else if m == b"image/svg+xml"
            && let Some(comma) = rest.iter().position(|&b| b == b',')
        {
            let meta = &rest[..comma];
            let payload = &rest[comma + 1..];
            let is_b64 = contains_ci(meta, b";base64");
            if svg_payload_is_active(payload, is_b64) {
                return Some((Tier::High, "xss.data_uri"));
            }
        }
    }

    None
}

fn trim_leading_quotes(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Strip CSS `/* ... */` block comments and decode CSS `\H{1,6}` hex escapes
/// (so `expr/*XSS*/ession(` and `\65 xpression(` normalise to `expression(`)
/// and check for active CSS execution constructs.
fn check_css_exec(val: &[u8]) -> bool {
    let mut cleaned = Vec::with_capacity(val.len());
    let mut i = 0usize;
    while i < val.len() {
        if val[i] == b'/' && i + 1 < val.len() && val[i + 1] == b'*' {
            i += 2;
            while i + 1 < val.len() && !(val[i] == b'*' && val[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(val.len());
        } else if val[i] == b'\\' && i + 1 < val.len() {
            let mut j = i + 1;
            let mut cp: u32 = 0;
            let mut digits = 0usize;
            while j < val.len() && digits < 6 {
                let d = match val[j] {
                    b'0'..=b'9' => Some((val[j] - b'0') as u32),
                    b'a'..=b'f' => Some((val[j] - b'a' + 10) as u32),
                    b'A'..=b'F' => Some((val[j] - b'A' + 10) as u32),
                    _ => None,
                };
                if let Some(d) = d {
                    cp = (cp << 4) | d;
                    digits += 1;
                    j += 1;
                } else {
                    break;
                }
            }
            if digits > 0 {
                // CSS Syntax §4.3.7: a single trailing whitespace character after a hex escape is consumed.
                if j < val.len() && matches!(val[j], b' ' | b'\t' | b'\r' | b'\n' | 0x0c) {
                    j += 1;
                }
                if (0x20..=0x7e).contains(&cp) {
                    cleaned.push(cp as u8);
                }
                i = j;
            } else {
                // Escaped non-hex literal character (`\e` -> `e`).
                cleaned.push(val[i + 1]);
                i += 2;
            }
        } else {
            cleaned.push(val[i]);
            i += 1;
        }
    }
    contains_ci(&cleaned, b"expression(")
        || contains_ci(&cleaned, b"-moz-binding")
        || contains_ci(&cleaned, b"javascript:")
        || contains_ci(&cleaned, b"vbscript:")
        || contains_ci(&cleaned, b"data:text/html")
        || contains_ci(&cleaned, b"@import")
        || contains_ci(&cleaned, b"behavior:")
}

/// Bounded linear JS analyser (delegating to the shared ECMAScript parser in
/// `crate::js`): checks whether `src` contains an executable JS construct.
pub(crate) fn js_is_executable(src: &[u8]) -> bool {
    crate::js::analyze_script(src).is_xss_executable()
}

#[inline]
fn is_html_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c)
}

#[inline]
fn is_tag_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

#[inline]
fn is_tag_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b':' || b == b'_'
}

#[inline]
fn is_attr_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b':' || b == b'_'
}

/// Update `best` if `candidate` has strictly higher tier.
fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Scan `input` in HTML text context using a strictly O(N) iterative HTML5
/// tag/attribute tokenizer with monotonic closing-delimiter caches (#157).
fn scan_html(
    input: &[u8],
    profile: &ByteProfile,
    context: &'static str,
    allow_srcdoc: bool,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) {
    let mut i = 0usize;
    let mut tokens = 0usize;
    let mut foreign_depth = 0u32;
    // Monotonic caches so unclosed `<!--`, `<style>`, and `<noscript>` tags
    // never cause O(N^2) rescanning (#157).
    let mut next_comment_close: Option<usize> = None;
    let mut comment_close_eof = false;
    let mut next_rawtext_close: Option<usize> = None;
    let mut rawtext_close_eof = false;
    let mut next_style_close: Option<usize> = None;
    let mut style_close_eof = false;
    let mut checked_css_until: usize = 0;
    let mut next_noscript_close: Option<usize> = None;
    let mut noscript_close_eof = false;

    while i < input.len() {
        if tokens >= MAX_TOKENS {
            *over_budget = true;
            if !is_verified_binary(input, profile) {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context,
                        span: 0..input.len(),
                    },
                );
            }
            return;
        }
        if input[i] != b'<' {
            i += 1;
            continue;
        }
        let tag_start = i;
        i += 1;
        if i >= input.len() {
            break;
        }
        // HTML comment `<!-- ... -->`.
        // Guard against mXSS unclosed comments inside rawtext elements like
        // `<style><!--</style><img src=x onerror=alert(1)//>`: only skip to
        // `-->` if a closing `-->` actually exists before a closing rawtext tag.
        if input[i..].starts_with(b"!--") {
            let body_start = i + 3;
            let body = &input[body_start..];
            // HTML5 §13.2.5.42 abrupt-closing empty comments: `<!-->` and `<!--->`.
            if body.starts_with(b">") {
                i += 4;
                tokens += 1;
                continue;
            }
            if body.starts_with(b"->") {
                i += 5;
                tokens += 1;
                continue;
            }
            let close_pos = if comment_close_eof {
                None
            } else if let Some(pos) = next_comment_close
                && pos >= body_start
            {
                Some(pos)
            } else {
                match body.windows(3).position(|w| w == b"-->") {
                    Some(rel) => {
                        let pos = body_start + rel;
                        next_comment_close = Some(pos);
                        Some(pos)
                    }
                    None => {
                        comment_close_eof = true;
                        None
                    }
                }
            };
            let rawtext_pos = if rawtext_close_eof {
                None
            } else if let Some(pos) = next_rawtext_close
                && pos >= body_start
            {
                Some(pos)
            } else {
                match body.windows(8).position(|w| {
                    w.eq_ignore_ascii_case(b"</style>") || w.eq_ignore_ascii_case(b"</title>")
                }) {
                    Some(rel) => {
                        let pos = body_start + rel;
                        next_rawtext_close = Some(pos);
                        Some(pos)
                    }
                    None => {
                        rawtext_close_eof = true;
                        None
                    }
                }
            };
            if let Some(pos) = close_pos
                && rawtext_pos.is_none_or(|rt| pos < rt)
            {
                i = (pos + 3).min(input.len());
            } else {
                i = body_start;
            }
            tokens += 1;
            continue;
        }
        // Closing tag `</script>` inside a script context is itself a breakout.
        if input[i] == b'/' {
            let name_start = i + 1;
            let mut j = name_start;
            while j < input.len() && is_tag_name_char(input[j]) {
                j += 1;
            }
            let close_name = &input[name_start..j];
            if close_name.eq_ignore_ascii_case(b"svg") || close_name.eq_ignore_ascii_case(b"math") {
                foreign_depth = foreign_depth.saturating_sub(1);
            }
            if close_name.eq_ignore_ascii_case(b"script") && j < input.len() {
                // Closing script tag breakout: followed by another tag/payload, or
                // preceded by a JS/attribute breakout character (`"`, `'`, `;`, `)`).
                if let Some(gt_rel) = input[j..].iter().position(|&b| b == b'>') {
                    let after = &input[j + gt_rel + 1..];
                    let before_trimmed = input[..tag_start].trim_ascii_end();
                    let preceded_by_breakout = before_trimmed
                        .last()
                        .is_some_and(|&b| matches!(b, b'"' | b'\'' | b';' | b')' | b'>'));
                    if after.contains(&b'<') || preceded_by_breakout {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.script_tag",
                                context,
                                span: tag_start..j + gt_rel + 1,
                            },
                        );
                    }
                    i = j + gt_rel + 1;
                    tokens += 1;
                    continue;
                }
            }
            i = j;
            tokens += 1;
            continue;
        }

        if !is_tag_name_start(input[i]) {
            continue;
        }
        let name_start = i;
        while i < input.len() && is_tag_name_char(input[i]) {
            i += 1;
        }
        // Reassemble tag names split by inline HTML comments (`<scr<!--x-->ipt>`).
        let mut split_name_buf = [0u8; 32];
        let mut split_name_len = 0usize;
        if i + 4 < input.len() && input[i..].starts_with(b"<!--") {
            let initial = &input[name_start..i];
            if initial.len() < split_name_buf.len() {
                split_name_buf[..initial.len()].copy_from_slice(initial);
                split_name_len = initial.len();
                let mut k = i;
                while k + 4 < input.len() && input[k..].starts_with(b"<!--") {
                    if let Some(end_rel) = input[k + 4..].windows(3).position(|w| w == b"-->") {
                        k += 4 + end_rel + 3;
                        while k < input.len() && is_tag_name_char(input[k]) {
                            if split_name_len < split_name_buf.len() {
                                split_name_buf[split_name_len] = input[k];
                                split_name_len += 1;
                            }
                            k += 1;
                        }
                    } else {
                        break;
                    }
                }
                if k > i {
                    i = k;
                } else {
                    split_name_len = 0;
                }
            }
        }
        let tag_name = if split_name_len > 0 {
            &split_name_buf[..split_name_len]
        } else {
            &input[name_start..i]
        };
        tokens += 1;

        // Ensure valid delimiter after tag name (whitespace, `/`, `>`, or EOF).
        // Rejects email `<user@example.com>` and C++ `vector<int>` where tag_name ends at `@` or `>`.
        let is_plain_close = i < input.len() && input[i] == b'>';
        let valid_after_name =
            i < input.len() && (is_html_space(input[i]) || input[i] == b'/' || input[i] == b'>');
        if !valid_after_name {
            continue;
        }

        if tag_name.eq_ignore_ascii_case(b"svg") || tag_name.eq_ignore_ascii_case(b"math") {
            foreign_depth = foreign_depth.saturating_add(1);
        }

        let mut has_src = false;
        let mut has_prose_comma = false;
        let mut meta_equiv: Option<&[u8]> = None;
        let mut meta_content: Option<&[u8]> = None;
        let is_anim_tag =
            tag_name.eq_ignore_ascii_case(b"animate") || tag_name.eq_ignore_ascii_case(b"set");
        let mut anim_attr_name: Option<&[u8]> = None;
        let mut anim_val: Option<&[u8]> = None;

        // Parse attributes inside `<tag ...>`.
        while i < input.len() && input[i] != b'>' && tokens < MAX_TOKENS {
            // Skip spaces and HTML5 bogus `/` separators (`<svg/onload=...>`).
            while i < input.len() && (is_html_space(input[i]) || input[i] == b'/') {
                i += 1;
            }
            if i >= input.len() || input[i] == b'>' {
                break;
            }
            // If another `<` appears unquoted, bail out of this malformed tag.
            if input[i] == b'<' {
                break;
            }

            let attr_start = i;
            while i < input.len() && is_attr_name_char(input[i]) {
                i += 1;
            }
            if i == attr_start {
                if input[i] == b',' {
                    has_prose_comma = true;
                }
                i += 1;
                continue;
            }
            let attr_name = &input[attr_start..i];
            tokens += 1;

            // Optional whitespace before `=` (plus quirky punctuation noise after known event names).
            let mut k = i;
            while k < input.len() && is_html_space(input[k]) {
                k += 1;
            }
            if k < input.len() && input[k] != b'=' && is_known_event_handler(attr_name) {
                let mut q = k;
                while q < input.len()
                    && q - k < 48
                    && !is_html_space(input[q])
                    && input[q] != b'>'
                    && input[q] != b'<'
                    && input[q] != b'='
                {
                    q += 1;
                }
                if q < input.len() && input[q] == b'=' {
                    k = q;
                }
            }
            let attr_val: Option<&[u8]> = if k < input.len() && input[k] == b'=' {
                k += 1;
                while k < input.len() && is_html_space(input[k]) {
                    k += 1;
                }
                if k < input.len() && (input[k] == b'"' || input[k] == b'\'' || input[k] == b'`') {
                    let q = input[k];
                    k += 1;
                    let vstart = k;
                    while k < input.len() && input[k] != q {
                        k += 1;
                    }
                    let val = &input[vstart..k];
                    if k < input.len() && input[k] == q {
                        k += 1;
                    }
                    i = k;
                    Some(val)
                } else {
                    let vstart = k;
                    while k < input.len() && !is_html_space(input[k]) && input[k] != b'>' {
                        // In `<img/src=x/onerror=alert(1)>`, `/` separates an unquoted
                        // non-URL attribute value from a following `on<event>=` handler.
                        if input[k] == b'/' && k > vstart && !is_known_event_handler(attr_name) {
                            let after_slash = &input[k + 1..];
                            if after_slash.len() >= 5
                                && after_slash[..2].eq_ignore_ascii_case(b"on")
                            {
                                let mut a = 2;
                                while a < after_slash.len() && after_slash[a].is_ascii_alphabetic()
                                {
                                    a += 1;
                                }
                                if a >= 4
                                    && after_slash.get(a) == Some(&b'=')
                                    && is_known_event_handler(&after_slash[..a])
                                {
                                    break;
                                }
                            }
                        }
                        k += 1;
                    }
                    let val = &input[vstart..k];
                    i = k;
                    Some(val)
                }
            } else {
                // Malformed `<svg alert(document.domain)>`: attribute name immediately
                // followed by `(` containing an executable JS sink call.
                if tag_name.eq_ignore_ascii_case(b"svg")
                    && i < input.len()
                    && input[i] == b'('
                    && let Some(gt_rel) = input[attr_start..].iter().position(|&b| b == b'>')
                {
                    let expr = &input[attr_start..attr_start + gt_rel];
                    if crate::js::analyze_breakout(expr, None).is_breakout_executable() {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.event_handler",
                                context,
                                span: tag_start..attr_start + gt_rel + 1,
                            },
                        );
                    }
                    i = attr_start + gt_rel;
                    break;
                }
                None
            };

            if let Some(val) = attr_val {
                if attr_name.eq_ignore_ascii_case(b"src") && !val.is_empty() {
                    has_src = true;
                }
                // AngularJS execution directives (`ng-focus="..."`, `ng-init="..."`, etc.):
                // require a real DOM/XSS sink so benign `ng-click="submit()"` never FPs.
                if attr_name.len() >= 6
                    && attr_name[..3].eq_ignore_ascii_case(b"ng-")
                    && matches!(
                        attr_name[3..].to_ascii_lowercase().as_slice(),
                        b"focus"
                            | b"click"
                            | b"init"
                            | b"mouseover"
                            | b"mouseenter"
                            | b"keydown"
                            | b"keyup"
                            | b"change"
                            | b"submit"
                            | b"bind-html"
                    )
                {
                    let parsed = crate::js::analyze_script(val);
                    *over_budget |= parsed.over_budget;
                    if parsed.has_sink_assign || parsed.has_high_call {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.event_handler",
                                context,
                                span: tag_start..i.min(input.len()),
                            },
                        );
                    }
                }
                // Frontend framework execution directives: Alpine (`x-init`, `x-on:*`),
                // htmx (`hx-on:*`, `hx-on-*`), Vue (`v-html` carrying HTML/script) (#163).
                if attr_name.eq_ignore_ascii_case(b"x-init")
                    || (attr_name.len() > 5 && attr_name[..5].eq_ignore_ascii_case(b"x-on:"))
                    || (attr_name.len() > 6
                        && (attr_name[..6].eq_ignore_ascii_case(b"hx-on:")
                            || attr_name[..6].eq_ignore_ascii_case(b"hx-on-")))
                {
                    let parsed = crate::js::analyze_script(val);
                    *over_budget |= parsed.over_budget;
                    if parsed.is_xss_executable() {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.event_handler",
                                context,
                                span: tag_start..i.min(input.len()),
                            },
                        );
                    }
                } else if allow_srcdoc
                    && attr_name.eq_ignore_ascii_case(b"v-html")
                    && val.contains(&b'<')
                {
                    let vp = ByteProfile::of(val);
                    scan_html(val, &vp, "vue_vhtml", false, best, over_budget);
                }
                // `<form action=//evil.com>` external scheme-relative hijack paired with `<input` (#163).
                if tag_name.eq_ignore_ascii_case(b"form")
                    && attr_name.eq_ignore_ascii_case(b"action")
                    && val.trim_ascii_start().starts_with(b"//")
                    && contains_ci(&input[i..input.len().min(i + 512)], b"<input")
                {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::Medium,
                            construct: "xss.form_hijack",
                            context,
                            span: tag_start..i.min(input.len()),
                        },
                    );
                }
                // Event handler attribute: `onerror=...`, `onload=...`, etc.
                if is_known_event_handler(attr_name) {
                    let decoded_ev;
                    let ev_val = if val.contains(&b'&') {
                        if let Some(d) = crate::decode::decode_html_entities(val) {
                            decoded_ev = d;
                            decoded_ev.as_slice()
                        } else {
                            val
                        }
                    } else {
                        val
                    };
                    let js_res = crate::js::analyze_script(ev_val);
                    *over_budget |= js_res.over_budget;
                    let tier = if js_res.is_xss_executable() {
                        Tier::High
                    } else if !val.is_empty() {
                        Tier::Medium
                    } else {
                        Tier::Low
                    };
                    if tier >= Tier::Medium {
                        update_best(
                            best,
                            Finding {
                                tier,
                                construct: "xss.event_handler",
                                context,
                                span: tag_start..i.min(input.len()),
                            },
                        );
                    }
                } else if attr_name.len() >= 4
                    && attr_name[..2].eq_ignore_ascii_case(b"on")
                    && attr_name[2..].iter().all(|b| b.is_ascii_alphabetic())
                {
                    let js_res = crate::js::analyze_script(val);
                    *over_budget |= js_res.over_budget;
                    if js_res.is_xss_executable() {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.event_handler",
                                context,
                                span: tag_start..i.min(input.len()),
                            },
                        );
                    }
                }

                // URL attribute: `href="javascript:..."`, `src="data:text/html,..."`,
                // or Netscape JS entity `src=&{...};`.
                if is_url_attr(attr_name) {
                    if let Some((tier, construct)) = check_dangerous_uri(val) {
                        update_best(
                            best,
                            Finding {
                                tier,
                                construct,
                                context,
                                span: tag_start..i.min(input.len()),
                            },
                        );
                    } else if val.starts_with(b"&{") && val.contains(&b'}') {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.javascript_uri",
                                context,
                                span: tag_start..i.min(input.len()),
                            },
                        );
                    }
                }

                // `srcdoc="<script>..."` or entity-encoded `srcdoc="&lt;script&gt;..."`
                if allow_srcdoc && attr_name.eq_ignore_ascii_case(b"srcdoc") {
                    let decoded_srcdoc;
                    let srcdoc_val = if val.contains(&b'&') {
                        if let Some(d) = crate::decode::decode_html_entities(val) {
                            decoded_srcdoc = d;
                            decoded_srcdoc.as_slice()
                        } else {
                            val
                        }
                    } else {
                        val
                    };
                    if srcdoc_val.contains(&b'<') {
                        let sp = ByteProfile::of(srcdoc_val);
                        scan_html(srcdoc_val, &sp, "srcdoc", false, best, over_budget);
                    }
                }

                // `style="width:expression(alert(1))"`
                if attr_name.eq_ignore_ascii_case(b"style") && check_css_exec(val) {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.css_expression",
                            context,
                            span: tag_start..i.min(input.len()),
                        },
                    );
                }

                // `<animate attributeName="href" to="javascript:alert(1)">` / `<set attributeName="onbegin" to="alert(1)">`
                if is_anim_tag {
                    if attr_name.eq_ignore_ascii_case(b"attributename") {
                        anim_attr_name = Some(val);
                    } else if attr_name.eq_ignore_ascii_case(b"to")
                        || attr_name.eq_ignore_ascii_case(b"values")
                        || attr_name.eq_ignore_ascii_case(b"from")
                    {
                        anim_val = Some(val);
                    }
                }

                // `<meta http-equiv="refresh"|"set-cookie"|"link"|"content-type" content="...">`
                if tag_name.eq_ignore_ascii_case(b"meta") {
                    if attr_name.eq_ignore_ascii_case(b"http-equiv") {
                        meta_equiv = Some(val);
                    }
                    if attr_name.eq_ignore_ascii_case(b"content") {
                        meta_content = Some(val);
                    }
                }
            }
        }

        let closed = i < input.len() && input[i] == b'>';
        if closed {
            i += 1;
        }

        if let (Some(aname), Some(aval)) = (anim_attr_name, anim_val) {
            let trimmed_name = aname.trim_ascii();
            let anim_danger = if is_url_attr(trimmed_name) {
                aval.split(|&b| b == b';')
                    .any(|part| check_dangerous_uri(part).is_some())
            } else if is_known_event_handler(trimmed_name) {
                js_is_executable(aval)
            } else {
                false
            };
            if anim_danger {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.svg_animate",
                        context,
                        span: tag_start..i,
                    },
                );
            }
        }

        if let (Some(equiv), Some(content)) = (meta_equiv, meta_content) {
            if equiv.eq_ignore_ascii_case(b"refresh") {
                let has_danger = contains_ci(content, b"javascript:")
                    || contains_ci(content, b"data:text/html")
                    || content
                        .windows(4)
                        .position(|w| w.eq_ignore_ascii_case(b"url="))
                        .is_some_and(|pos| {
                            let url_part = trim_leading_quotes(&content[pos + 4..]);
                            check_dangerous_uri(url_part).is_some()
                        });
                if has_danger {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.meta_refresh",
                            context,
                            span: tag_start..i,
                        },
                    );
                }
            } else if equiv.eq_ignore_ascii_case(b"set-cookie")
                || (equiv.eq_ignore_ascii_case(b"link") && contains_ci(content, b"stylesheet"))
                || (equiv.eq_ignore_ascii_case(b"content-type") && contains_ci(content, b"utf-7"))
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.meta_refresh",
                        context,
                        span: tag_start..i,
                    },
                );
            }
        }

        if is_high_risk_tag(tag_name) {
            if has_src {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.script_tag",
                        context,
                        span: tag_start..i,
                    },
                );
            } else if closed {
                // Scan script body up to `</script>` or EOF.
                let body_start = i;
                let mut body_end = input.len();
                let mut has_close_tag = false;
                let mut scan = i;
                while scan + 8 < input.len() {
                    if input[scan] == b'<'
                        && input[scan + 1] == b'/'
                        && input[scan + 2..scan + 8].eq_ignore_ascii_case(b"script")
                    {
                        body_end = scan;
                        has_close_tag = true;
                        break;
                    }
                    scan += 1;
                }
                let body = &input[body_start..body_end];
                let exec = js_is_executable(body);
                // Guard against English prose like `<script  ability, but it > the capabilities...`:
                // if there's a comma inside the tag header, no `</script>`, and no executable JS, skip.
                if exec || has_close_tag || !has_prose_comma {
                    let tier = if exec { Tier::High } else { Tier::Medium };
                    update_best(
                        best,
                        Finding {
                            tier,
                            construct: "xss.script_tag",
                            context,
                            span: tag_start..body_end,
                        },
                    );
                }
                i = body_end;
            }
        } else if tag_name.eq_ignore_ascii_case(b"style") && closed {
            let body_start = i;
            let body_end = if style_close_eof {
                input.len()
            } else if let Some(pos) = next_style_close
                && pos >= body_start
            {
                pos
            } else {
                match input[body_start..]
                    .windows(8)
                    .position(|w| w.eq_ignore_ascii_case(b"</style>"))
                {
                    Some(rel) => {
                        let pos = body_start + rel;
                        next_style_close = Some(pos);
                        pos
                    }
                    None => {
                        style_close_eof = true;
                        input.len()
                    }
                }
            };
            // Strictly O(N): never run `check_css_exec` twice over the same byte range (#157).
            if body_end > checked_css_until {
                let scan_from = body_start.max(checked_css_until.saturating_sub(32));
                let style_body = &input[scan_from..body_end];
                checked_css_until = body_end;
                if check_css_exec(style_body) {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.css_expression",
                            context,
                            span: tag_start..body_end,
                        },
                    );
                } else if contains_ci(style_body, b"url(//")
                    || contains_ci(style_body, b"url(\"//")
                    || contains_ci(style_body, b"url('//")
                {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::Medium,
                            construct: "xss.css_expression",
                            context,
                            span: tag_start..body_end,
                        },
                    );
                }
            }
            // HTML5 foreign-content mXSS: inside `<svg>`/`<math>`, `<style>` is NOT
            // RAWTEXT — browsers decode HTML entities and CDATA inside it into live DOM tags.
            if allow_srcdoc && foreign_depth > 0 {
                let style_body = &input[body_start..body_end];
                if style_body.contains(&b'&')
                    && let Some(decoded) = crate::decode::decode_html_entities(style_body)
                    && decoded.contains(&b'<')
                {
                    let dp = ByteProfile::of(&decoded);
                    scan_html(&decoded, &dp, "foreign_mxss", false, best, over_budget);
                } else if let Some(cdata) = style_body
                    .windows(9)
                    .position(|w| w.eq_ignore_ascii_case(b"<![cdata["))
                {
                    let inner = &style_body[cdata + 9..];
                    let end = inner
                        .windows(3)
                        .position(|w| w == b"]]>")
                        .unwrap_or(inner.len());
                    if inner[..end].contains(&b'<') {
                        let ip = ByteProfile::of(&inner[..end]);
                        scan_html(&inner[..end], &ip, "foreign_mxss", false, best, over_budget);
                    }
                }
            }
        } else if allow_srcdoc && tag_name.eq_ignore_ascii_case(b"noscript") && closed {
            // HTML5 scripting-enabled mXSS: `<noscript>` is RAWTEXT when JS is enabled,
            // so `</noscript>` inside an attribute (`<noscript><p title="</noscript><img ...>">`)
            // terminates `<noscript>` and exposes the trailing HTML as live DOM (#163).
            let close_pos = if noscript_close_eof {
                None
            } else if let Some(pos) = next_noscript_close
                && pos >= i
            {
                Some(pos)
            } else {
                match input[i..]
                    .windows(11)
                    .position(|w| w.eq_ignore_ascii_case(b"</noscript>"))
                {
                    Some(rel) => {
                        let pos = i + rel;
                        next_noscript_close = Some(pos);
                        Some(pos)
                    }
                    None => {
                        noscript_close_eof = true;
                        None
                    }
                }
            };
            if let Some(pos) = close_pos {
                let after = &input[pos + 11..];
                if after.contains(&b'<') {
                    let ap = ByteProfile::of(after);
                    scan_html(after, &ap, "noscript_mxss", false, best, over_budget);
                }
            }
        } else if is_dangerous_embed_tag(tag_name) && closed && (!is_plain_close || has_src) {
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct: "xss.dangerous_tag",
                    context,
                    span: tag_start..i,
                },
            );
        }
    }
}

/// Attribute-breakout context: e.g. `" onfocus=alert(1) autofocus x="` or
/// `' onmouseover='alert(1)`.
fn scan_attr_breakout(input: &[u8], best: &mut Option<Finding>) {
    for (quote, ctx) in [(b'"', "double_attr"), (b'\'', "single_attr")] {
        let Some(pos) = input.iter().position(|&b| b == quote) else {
            continue;
        };
        let rest = &input[pos + 1..];
        let mut i = 0usize;
        while i < rest.len() {
            while i < rest.len() && (is_html_space(rest[i]) || rest[i] == b'/') {
                i += 1;
            }
            if i >= rest.len() || rest[i] == b'>' || rest[i] == b'<' {
                break;
            }
            let astart = i;
            while i < rest.len() && is_attr_name_char(rest[i]) {
                i += 1;
            }
            if i == astart {
                i += 1;
                continue;
            }
            let attr = &rest[astart..i];
            let mut k = i;
            while k < rest.len() && is_html_space(rest[k]) {
                k += 1;
            }
            if k < rest.len() && rest[k] == b'=' {
                k += 1;
                while k < rest.len() && is_html_space(rest[k]) {
                    k += 1;
                }
                let val = if k < rest.len() && (rest[k] == b'"' || rest[k] == b'\'') {
                    let q = rest[k];
                    k += 1;
                    let vs = k;
                    while k < rest.len() && rest[k] != q {
                        k += 1;
                    }
                    let v = &rest[vs..k];
                    if k < rest.len() {
                        k += 1;
                    }
                    v
                } else {
                    let vs = k;
                    while k < rest.len() && !is_html_space(rest[k]) && rest[k] != b'>' {
                        k += 1;
                    }
                    &rest[vs..k]
                };
                i = k;
                if is_known_event_handler(attr) && !val.is_empty() {
                    let tier = if js_is_executable(val) {
                        Tier::High
                    } else {
                        Tier::Medium
                    };
                    update_best(
                        best,
                        Finding {
                            tier,
                            construct: "xss.attr_breakout",
                            context: ctx,
                            span: pos..input.len(),
                        },
                    );
                } else if attr.eq_ignore_ascii_case(b"style") && check_css_exec(val) {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.css_expression",
                            context: ctx,
                            span: pos..input.len(),
                        },
                    );
                } else if is_url_attr(attr)
                    && let Some((tier, construct)) = check_dangerous_uri(val)
                {
                    update_best(
                        best,
                        Finding {
                            tier,
                            construct,
                            context: ctx,
                            span: pos..input.len(),
                        },
                    );
                }
            }
        }
    }
}

/// Script-body string breakout context: e.g. `';alert(1)//`, `"-alert(1)-"`,
/// `\";alert('XSS');//`, `` `${alert(1)}` ``, and bracket-indexed DOM sinks
/// (`window['alert'](...)`, `parent['eval'](...)`, `window['al'+'ert'](1)`).
/// Uses the real ECMAScript parser in `crate::js` in strict breakout mode so
/// random punctuation noise is rejected by grammar rather than heuristics.
fn scan_js_breakout(
    input: &[u8],
    profile: &ByteProfile,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) {
    let mut found = None;
    scan_js_breakout_text(input, profile, &mut found, over_budget);
    if let Some(f) = binary_policy(found, is_verified_binary(input, profile)) {
        update_best(best, f);
    }
}

fn scan_js_breakout_text(
    input: &[u8],
    profile: &ByteProfile,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) {
    for (quote, cls, ctx) in [
        (b'\'', ByteClass::SingleQuote, "js_single"),
        (b'"', ByteClass::DoubleQuote, "js_double"),
    ] {
        if !profile.has(cls) {
            continue;
        }
        let mut i = 0usize;
        let mut quotes_seen = 0usize;
        while i < input.len() {
            if input[i] == quote {
                quotes_seen += 1;
                let after = &input[i + 1..];
                let trimmed = after
                    .iter()
                    .position(|&b| !b.is_ascii_whitespace())
                    .map(|p| &after[p..])
                    .unwrap_or(&[]);
                // Breakout must start with a JS statement/expression delimiter
                // (`;`, `)`, `}`, `+`, `-`, `*`, `,`, `|`, `&`, `?`, or `in `).
                let delim_stmt: Option<(u8, &[u8])> = if let Some(&first) = trimmed.first() {
                    if matches!(
                        first,
                        b';' | b')' | b'}' | b'+' | b'-' | b'*' | b',' | b'|' | b'&' | b'?'
                    ) {
                        Some((first, &trimmed[1..]))
                    } else if trimmed.len() >= 4
                        && trimmed[..2] == *b"in"
                        && trimmed[2].is_ascii_whitespace()
                    {
                        Some((b'i', &trimmed[3..]))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((first, stmt_full)) = delim_stmt {
                    let stmt_end = stmt_full
                        .iter()
                        .position(|&b| b == b'\n' || b == b'\r')
                        .unwrap_or(stmt_full.len());
                    let stmt = stmt_full[..stmt_end].trim_ascii_start();
                    // Skip JSON object field separator `","key":`.
                    let looks_like_json_field = first == b','
                        && stmt.starts_with(b"\"")
                        && stmt[1..]
                            .iter()
                            .position(|&b| b == b'"')
                            .is_some_and(|qend| {
                                stmt[1 + qend + 1..].trim_ascii_start().starts_with(b":")
                            });
                    if !looks_like_json_field {
                        let parsed = crate::js::analyze_breakout(stmt, Some(quote));
                        *over_budget |= parsed.over_budget;
                        if parsed.is_breakout_executable() {
                            update_best(
                                best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xss.js_breakout",
                                    context: ctx,
                                    span: i..(i + 1 + stmt_end).min(input.len()),
                                },
                            );
                            break;
                        } else if parsed.over_budget && parsed.valid_syntax {
                            update_best(
                                best,
                                Finding {
                                    tier: Tier::Medium,
                                    construct: "xss.over_budget",
                                    context: ctx,
                                    span: i..(i + 1 + stmt_end).min(input.len()),
                                },
                            );
                        }
                    }
                }
                // If the input began with an opening quote (`'te' * alert('*') * 'xt'`),
                // also inspect the matching closing quote once.
                if !(quotes_seen == 1 && i == 0) {
                    break;
                }
            }
            i += 1;
        }
    }

    // Template literal interpolation breakout: `${alert(1)}`
    if profile.has(ByteClass::Dollar)
        && profile.has(ByteClass::Brace)
        && let Some(pos) = input.windows(2).position(|w| w == b"${")
    {
        let after = &input[pos + 2..];
        if let Some(end) = after.iter().position(|&b| b == b'}')
            && crate::js::analyze_breakout(&after[..end], None).is_breakout_executable()
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "xss.js_breakout",
                    context: "js_template",
                    span: pos..pos + 2 + end + 1,
                },
            );
        }
    }

    // Bracket-indexed global/DOM execution sinks in a single pass over `[` bytes:
    // `window['alert'](...)`, `window['al'+'ert'](1)`.
    if profile.has(ByteClass::Bracket) && profile.has_alpha() {
        const GLOBAL_ROOTS: &[&[u8]] = &[
            b"window",
            b"parent",
            b"self",
            b"top",
            b"this",
            b"globalThis",
        ];
        let mut i = 3usize;
        while i < input.len() {
            if input[i] == b'[' {
                let prefix = &input[..i];
                for root in GLOBAL_ROOTS {
                    if prefix.ends_with(root) {
                        let pos = i - root.len();
                        let end = (pos + 256).min(input.len());
                        if crate::js::analyze_breakout(&input[pos..end], None)
                            .is_breakout_executable()
                        {
                            update_best(
                                best,
                                Finding {
                                    tier: Tier::High,
                                    construct: "xss.js_breakout",
                                    context: "js_global",
                                    span: pos..end,
                                },
                            );
                            return;
                        }
                        break;
                    }
                }
            }
            i += 1;
        }
    }

    // Prototype/Function constructor execution gadget (`toString.constructor.prototype...`).
    if profile.has(ByteClass::Dot)
        && profile.has_alpha()
        && contains_ci(input, b".constructor.prototype")
        && js_is_executable(input)
    {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "xss.js_breakout",
                context: "js_constructor",
                span: 0..input.len(),
            },
        );
    }

    // Standalone high-confidence JS XSS payloads:
    // 1. `eval(...)` / `Function(...)` / `new Function(...)` / `new Function`...`` /
    //    `setTimeout('...')` / `setInterval('...')` / `[n].map(alert)` / `Set.constructor`...``
    //    at the start of a compact value.
    let trimmed = input.trim_ascii_start();
    if trimmed.len() >= 6 && trimmed.len() <= 512 {
        let starts_with_exec_sink = (trimmed.len() >= 6
            && trimmed[..4].eq_ignore_ascii_case(b"eval")
            && matches!(trimmed[4], b'(' | b'`'))
            || (trimmed.len() >= 10
                && trimmed.starts_with(b"Function")
                && matches!(trimmed[8], b'(' | b'`'))
            || (trimmed.len() >= 14
                && trimmed.starts_with(b"new ")
                && trimmed[4..].trim_ascii_start().starts_with(b"Function"))
            || (trimmed.len() >= 12
                && (trimmed.starts_with(b"setTimeout(")
                    || trimmed.starts_with(b"setTimeout`")
                    || trimmed.starts_with(b"setInterval(")
                    || trimmed.starts_with(b"setInterval`"))
                && trimmed
                    .iter()
                    .any(|&b| b == b'\'' || b == b'"' || b == b'`'))
            || (trimmed.len() >= 14
                && trimmed.starts_with(b"open(")
                && contains_ci(trimmed, b"script:"))
            || (trimmed.len() >= 8
                && (trimmed.starts_with(b"alert(")
                    || trimmed.starts_with(b"confirm(")
                    || trimmed.starts_with(b"prompt("))
                && trimmed
                    .trim_ascii_end()
                    .last()
                    .is_some_and(|&b| matches!(b, b';' | b'>' | b'"' | b'\'')))
            || (trimmed.starts_with(b"[")
                && profile.has(ByteClass::Dot)
                && profile.has(ByteClass::Paren)
                && (contains_ci(trimmed, b".map(")
                    || contains_ci(trimmed, b".find(")
                    || contains_ci(trimmed, b".filter(")
                    || contains_ci(trimmed, b".findindex(")
                    || contains_ci(trimmed, b".foreach("))
                && (contains_ci(trimmed, b"(alert)")
                    || contains_ci(trimmed, b"(confirm)")
                    || contains_ci(trimmed, b"(prompt)")
                    || contains_ci(trimmed, b"(eval)")))
            || (profile.has(ByteClass::Dot)
                && ((profile.has(ByteClass::Backtick) && contains_ci(trimmed, b".constructor`"))
                    || (profile.has(ByteClass::Paren)
                        && contains_ci(trimmed, b".constructor(")
                        && trimmed.windows(2).any(|w| w == b")("))));
        if starts_with_exec_sink {
            // Strip a trailing HTML attribute/tag breakout tail (`alert(1);">`) before JS parsing.
            let js_slice =
                if let Some(p) = trimmed.windows(2).position(|w| w == b"\">" || w == b"'>") {
                    &trimmed[..p]
                } else {
                    trimmed
                };
            if crate::js::analyze_breakout(js_slice, None).is_breakout_executable()
                || (js_slice.starts_with(b"[") && js_is_executable(js_slice))
                || (profile.has(ByteClass::Backtick)
                    && (contains_ci(js_slice, b".constructor`")
                        || js_slice.starts_with(b"setTimeout`")
                        || js_slice.starts_with(b"setInterval`")))
                || (js_slice.starts_with(b"open(")
                    && crate::js::analyze_breakout(js_slice, None).valid_syntax)
                || (contains_ci(js_slice, b".constructor(")
                    && js_slice.windows(2).any(|w| w == b")("))
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.js_breakout",
                        context: "js_standalone",
                        span: 0..input.len(),
                    },
                );
            }
        }

        // 1b. Standalone DOM location assignment (`document.location='java\tscript:alert(1)'`).
        if profile.has(ByteClass::Equals)
            && profile.has(ByteClass::Colon)
            && (trimmed.starts_with(b"document.location")
                || trimmed.starts_with(b"window.location")
                || trimmed.starts_with(b"location.href"))
            && let Some(eq) = trimmed.iter().position(|&b| b == b'=')
        {
            let rhs = trimmed[eq + 1..].trim_ascii_start();
            let decoded_rhs = if matches!(rhs.first(), Some(b'\'' | b'"' | b'`')) {
                crate::js::decode_js_string(rhs)
            } else {
                rhs.to_vec()
            };
            if check_dangerous_uri(&decoded_rhs).is_some() {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.javascript_uri",
                        context: "js_location",
                        span: 0..input.len(),
                    },
                );
            }
        }

        // 2. Standalone DOM script-element injection (`script=document.createElement('script');...`):
        // require a compact payload with `document.createElement` near the start so legitimate
        // multi-KB analytics/IIFE JS blobs (`pageContent`, `SurveyEngine.addOnload`) do not FP.
        if profile.has(ByteClass::Paren)
            && profile.has(ByteClass::Dot)
            && contains_ci(&trimmed[..trimmed.len().min(64)], b"document.createelement")
            && contains_ci(trimmed, b"script")
            && crate::js::analyze_script(trimmed).is_xss_executable()
        {
            update_best(
                best,
                Finding {
                    tier: Tier::High,
                    construct: "xss.js_breakout",
                    context: "js_dom_script",
                    span: 0..input.len(),
                },
            );
        }
    }

    // 3. Null-byte smuggled JS sink (`/%00alert(1)`, `/%00document.location=1`).
    // Every run of NULs is a candidate, not only the first: a NUL anywhere in
    // front (a file header) must not hide a later one (#158). The candidates
    // stop at the next NUL, so they are disjoint and the pass stays linear.
    if profile.has(ByteClass::Nul) {
        let mut k = 0usize;
        while let Some(off) = input[k..].iter().position(|&b| b == 0) {
            let nul_pos = k + off;
            let mut start = nul_pos;
            while start < input.len() && input[start] == 0 {
                start += 1;
            }
            let after = &input[start..];
            let end = after
                .iter()
                .position(|&b| matches!(b, b'/' | b'\r' | b'\n' | 0))
                .unwrap_or(after.len())
                .min(256);
            let cand = &after[..end];
            if !cand.is_empty() && crate::js::analyze_breakout(cand, None).is_breakout_executable()
            {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.js_breakout",
                        context: "js_nul",
                        span: start - 1..start + end,
                    },
                );
                return;
            }
            k = start + end;
            if k >= input.len() {
                break;
            }
        }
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

    // 2. HTML text context (plus CDATA-unwrapped mXSS re-scan when `<![CDATA[` is present).
    if profile.has(ByteClass::Lt) {
        scan_html(slice, profile, "html", true, &mut best, &mut over_budget);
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
            scan_html(
                &unwrapped,
                &up,
                "html_cdata",
                false,
                &mut best,
                &mut over_budget,
            );
        }
    }

    // 2b. Embedded `javascript:` URI fallback (e.g. `location=?javascript:alert(1)`),
    // bounded to the URI token so JSON-embedded `\"javascript: void(0);\"` stops at `\"`.
    if best.as_ref().is_none_or(|f| f.tier < Tier::High)
        && profile.has(ByteClass::Colon)
        && let Some(pos) = {
            let mut found = None;
            let mut ci = 10usize;
            while ci < slice.len() {
                if slice[ci] == b':' && slice[ci - 10..ci].eq_ignore_ascii_case(b"javascript") {
                    found = Some(ci - 10);
                    break;
                }
                ci += 1;
            }
            found
        }
        && (pos == 0 || !slice[pos - 1].is_ascii_alphanumeric())
    {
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
                if b == b'&' && (k == 0 || tail[k - 1] != b'&') && tail.get(k + 1) != Some(&b'&') {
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
                &mut best,
                Finding {
                    tier,
                    construct,
                    context: "url",
                    span: pos..pos + uri_end,
                },
            );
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
