//! HTML / JavaScript (XSS) semantic analyser: an iterative HTML5 tag and
//! attribute tokenizer paired with a bounded JavaScript analyser across HTML
//! text, attribute-breakout, URL-attribute, and script-body contexts.

use crate::profile::{
    ByteClass, ByteProfile, binary_policy, contains_ci, find, find_ci, head_tail_slices,
    is_verified_binary,
};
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
    let mut comment_eof = false;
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
        if !comment_eof && b == b'<' && val[idx..].starts_with(b"<!--") {
            if let Some(end_rel) = val[idx + 4..].windows(3).position(|w| w == b"-->") {
                idx += 4 + end_rel + 3;
                continue;
            }
            comment_eof = true;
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

/// `Finding::context` of an `on*` handler that only calls page code, with
/// no dangerous call or sink.
pub(crate) const HANDLER_PAGE_CALL: &str = "handler_page_call";

/// HTML5 attribute names may hold any byte but space, `/`, `>`, `=` and
/// quotes; this keeps the ones real markup uses, including the `@` and `.`
/// of framework directives (`@click.prevent`).
#[inline]
fn is_attr_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'@' | b'.')
}

/// Attributes whose value a frontend framework runs as a JavaScript
/// statement or expression, like an `on*` handler (#163): Alpine `x-init`,
/// `x-effect`, `x-on:*` and its `@*` shorthand, htmx `hx-on:*`/`hx-on-*`,
/// Vue `v-on:*` and the same `@*` shorthand.
fn is_framework_script_attr(name: &[u8]) -> bool {
    let has_prefix = |p: &[u8]| name.len() > p.len() && name[..p.len()].eq_ignore_ascii_case(p);
    name.eq_ignore_ascii_case(b"x-init")
        || name.eq_ignore_ascii_case(b"x-effect")
        || has_prefix(b"x-on:")
        || has_prefix(b"hx-on:")
        || has_prefix(b"hx-on-")
        || has_prefix(b"v-on:")
        || (name.len() > 1 && name[0] == b'@' && name[1].is_ascii_alphabetic())
}

/// Update `best` if `candidate` has strictly higher tier.
fn update_best(best: &mut Option<Finding>, candidate: Finding) {
    if best.as_ref().is_none_or(|b| candidate.tier > b.tier) {
        *best = Some(candidate);
    }
}

/// Find the next HTML5 comment close (`-->` or `--!>`) in `slice`, returning
/// `(offset, close_len)`.
fn find_html_comment_close(slice: &[u8]) -> Option<(usize, usize)> {
    let mut k = 0usize;
    while k + 2 < slice.len() {
        if slice[k] == b'-' && slice[k + 1] == b'-' {
            if slice[k + 2] == b'>' {
                return Some((k, 3));
            }
            if slice[k + 2] == b'!' && k + 3 < slice.len() && slice[k + 3] == b'>' {
                return Some((k, 4));
            }
        }
        k += 1;
    }
    None
}

/// Find the next closing tag `</<tag>` followed by `>`, `/`, or HTML whitespace.
fn find_named_rawtext_close(slice: &[u8], tag: &[u8]) -> Option<usize> {
    let mut k = 0usize;
    while k + 2 + tag.len() < slice.len() {
        if slice[k] == b'<' && slice[k + 1] == b'/' {
            let rest = &slice[k + 2..];
            if rest[..tag.len()].eq_ignore_ascii_case(tag)
                && (rest[tag.len()] == b'>'
                    || rest[tag.len()] == b'/'
                    || is_html_space(rest[tag.len()]))
            {
                return Some(k);
            }
        }
        k += 1;
    }
    None
}

/// Find the next HTML5 RAWTEXT/RCDATA closing tag (`</style`, `</title`,
/// `</textarea`, `</xmp`, `</iframe`, `</noembed`, `</noframes`, `</noscript`,
/// `</script`) followed by `>`, `/`, or HTML whitespace.
fn find_rawtext_close(slice: &[u8]) -> Option<usize> {
    const TAGS: &[&[u8]] = &[
        b"style",
        b"title",
        b"textarea",
        b"xmp",
        b"iframe",
        b"noembed",
        b"noframes",
        b"noscript",
        b"script",
    ];
    let mut k = 0usize;
    while k + 5 < slice.len() {
        if slice[k] == b'<' && slice[k + 1] == b'/' {
            let rest = &slice[k + 2..];
            for &tag in TAGS {
                if rest.len() > tag.len()
                    && rest[..tag.len()].eq_ignore_ascii_case(tag)
                    && (rest[tag.len()] == b'>'
                        || rest[tag.len()] == b'/'
                        || is_html_space(rest[tag.len()]))
                {
                    return Some(k);
                }
            }
        }
        k += 1;
    }
    None
}

/// Scan `input` in HTML text context using a strictly O(N) iterative HTML5
/// tag/attribute tokenizer with shared token budget and monotonic closing-delimiter caches (#157).
#[allow(clippy::too_many_arguments)]
fn scan_html(
    input: &[u8],
    profile: &ByteProfile,
    context: &'static str,
    allow_srcdoc: bool,
    tokens: &mut usize,
    token_limit: usize,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) {
    let mut i = 0usize;
    let mut valid_tags = 0usize;
    let mut foreign_depth = 0u32;
    // Monotonic caches so unclosed `<!--`, `<style>`, `<script>`, `>`, and
    // `<noscript>` tags never cause O(N^2) rescanning (#157).
    let mut next_comment_close: Option<(usize, usize)> = None;
    let mut comment_close_eof = false;
    let mut next_rawtext_close: Option<usize> = None;
    let mut rawtext_close_eof = false;
    let mut next_style_close: Option<usize> = None;
    let mut style_close_eof = false;
    let mut checked_css_until: usize = 0;
    let mut checked_foreign_style_until: usize = 0;
    // Per-tag monotonic close caches for HTML5 RAWTEXT/RCDATA elements:
    // 0=textarea, 1=title, 2=xmp, 3=noembed, 4=noframes, 5=noscript.
    let mut next_raw_tag_close: [Option<usize>; 6] = [None; 6];
    let mut raw_tag_eof_mask: u8 = 0;
    let mut next_script_close: Option<usize> = None;
    let mut script_close_eof = false;
    let mut next_gt: Option<usize> = None;
    let mut gt_eof = false;

    while i < input.len() {
        if *tokens >= token_limit {
            *over_budget = true;
            // Real binary files (PDF/ZIP/PNG) never produce `MAX_TOKENS` (16k)
            // valid HTML markup tokens; unconditionally emit `xss.over_budget`
            // so forged binary headers + attr/`</a>`/`<!-->` floods cannot fail open.
            let _ = (profile, valid_tags);
            update_best(
                best,
                Finding {
                    tier: Tier::Medium,
                    construct: "xss.over_budget",
                    context,
                    span: 0..input.len(),
                },
            );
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
        // HTML comment `<!-- ... -->` or `<!-- ... --!>` (HTML5 §13.2.5.49).
        // Guard against mXSS unclosed comments inside rawtext elements like
        // `<style><!--</style><img src=x onerror=alert(1)//>` or `<textarea><!--</textarea>...`:
        // only skip to comment close if it actually appears before a closing rawtext tag.
        if input[i..].starts_with(b"!--") {
            let body_start = i + 3;
            let body = &input[body_start..];
            // HTML5 §13.2.5.42 abrupt-closing empty comments: `<!-->` and `<!--->`.
            if body.starts_with(b">") {
                i += 4;
                *tokens += 1;
                continue;
            }
            if body.starts_with(b"->") {
                i += 5;
                *tokens += 1;
                continue;
            }
            let close_pos = if comment_close_eof {
                None
            } else if let Some((pos, clen)) = next_comment_close
                && pos >= body_start
            {
                Some((pos, clen))
            } else {
                match find_html_comment_close(body) {
                    Some((rel, clen)) => {
                        let pos = body_start + rel;
                        next_comment_close = Some((pos, clen));
                        Some((pos, clen))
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
                match find_rawtext_close(body) {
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
            if let Some((pos, clen)) = close_pos
                && rawtext_pos.is_none_or(|rt| pos < rt)
            {
                i = (pos + clen).min(input.len());
            } else {
                i = body_start;
            }
            *tokens += 1;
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
                let gt_pos = if gt_eof {
                    None
                } else if let Some(pos) = next_gt
                    && pos >= j
                {
                    Some(pos)
                } else {
                    match input[j..].iter().position(|&b| b == b'>') {
                        Some(rel) => {
                            let pos = j + rel;
                            next_gt = Some(pos);
                            Some(pos)
                        }
                        None => {
                            gt_eof = true;
                            None
                        }
                    }
                };
                if let Some(gt) = gt_pos {
                    let after = &input[gt + 1..];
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
                                span: tag_start..gt + 1,
                            },
                        );
                    }
                    i = gt + 1;
                    *tokens += 1;
                    continue;
                }
            }
            i = j;
            *tokens += 1;
            continue;
        }

        if !is_tag_name_start(input[i]) {
            continue;
        }
        let name_start = i;
        while i < input.len() && is_tag_name_char(input[i]) {
            i += 1;
        }
        // Reassemble tag names split by inline HTML comments (`<scr<!--x-->ipt>`),
        // reusing the monotonic comment-close cache to stay strictly O(N).
        let mut split_name_buf = [0u8; 32];
        let mut split_name_len = 0usize;
        if !comment_close_eof && i + 4 < input.len() && input[i..].starts_with(b"<!--") {
            let initial = &input[name_start..i];
            if initial.len() < split_name_buf.len() {
                split_name_buf[..initial.len()].copy_from_slice(initial);
                split_name_len = initial.len();
                let mut k = i;
                while !comment_close_eof && k + 4 < input.len() && input[k..].starts_with(b"<!--") {
                    let body_start = k + 4;
                    let close_pos = if let Some((pos, clen)) = next_comment_close
                        && pos >= body_start
                    {
                        Some((pos, clen))
                    } else {
                        match find_html_comment_close(&input[body_start..]) {
                            Some((rel, clen)) => {
                                let pos = body_start + rel;
                                next_comment_close = Some((pos, clen));
                                Some((pos, clen))
                            }
                            None => {
                                comment_close_eof = true;
                                None
                            }
                        }
                    };
                    if let Some((pos, clen)) = close_pos {
                        k = pos + clen;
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
        *tokens += 1;

        // Ensure valid delimiter after tag name (whitespace, `/`, `>`, or EOF).
        // Rejects email `<user@example.com>` and C++ `vector<int>` where tag_name ends at `@` or `>`.
        let is_plain_close = i < input.len() && input[i] == b'>';
        let valid_after_name =
            i < input.len() && (is_html_space(input[i]) || input[i] == b'/' || input[i] == b'>');
        if !valid_after_name {
            continue;
        }
        valid_tags += 1;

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
        let mut anim_vals: [Option<&[u8]>; 3] = [None; 3];

        // Parse attributes inside `<tag ...>`.
        while i < input.len() && input[i] != b'>' && *tokens < token_limit {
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
            *tokens += 1;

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
                // HTML5 §13.2.5.35 quotes only `"` and `'`; legacy IE also quoted
                // with `` ` `` (`<img src=`xx:xx`onerror=alert(1)>`). Treat a
                // leading `` ` `` as backtick-quoted ONLY when a matching `` ` ``
                // closes before whitespace/`>`/`<`; otherwise parse as an HTML5
                // unquoted value so `<img title=`x onerror=alert(1)>` never swallows
                // the following `onerror=` attribute.
                let is_backtick_quoted = k < input.len()
                    && input[k] == b'`'
                    && input[k + 1..]
                        .iter()
                        .take_while(|&&b| !is_html_space(b) && b != b'>' && b != b'<')
                        .any(|&b| b == b'`');
                if k < input.len() && (input[k] == b'"' || input[k] == b'\'' || is_backtick_quoted)
                {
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
                let gt_pos =
                    if tag_name.eq_ignore_ascii_case(b"svg") && i < input.len() && input[i] == b'('
                    {
                        if gt_eof {
                            None
                        } else if let Some(pos) = next_gt
                            && pos >= attr_start
                        {
                            Some(pos)
                        } else {
                            match input[attr_start..].iter().position(|&b| b == b'>') {
                                Some(rel) => {
                                    let pos = attr_start + rel;
                                    next_gt = Some(pos);
                                    Some(pos)
                                }
                                None => {
                                    gt_eof = true;
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    };
                if let Some(gt) = gt_pos {
                    let expr = &input[attr_start..gt];
                    if crate::js::analyze_breakout(expr, None).is_breakout_executable() {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.event_handler",
                                context,
                                span: tag_start..gt + 1,
                            },
                        );
                    }
                    i = gt;
                    break;
                }
                None
            };

            if let Some(val) = attr_val {
                if !val.is_empty()
                    && (attr_name.eq_ignore_ascii_case(b"src")
                        || (is_high_risk_tag(tag_name)
                            && (attr_name.eq_ignore_ascii_case(b"href")
                                || attr_name.eq_ignore_ascii_case(b"xlink:href"))))
                {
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
                // Frontend framework execution directives (`is_framework_script_attr`),
                // and Vue `v-html` carrying HTML/script (#163).
                if is_framework_script_attr(attr_name) {
                    let parsed = crate::js::analyze_script(val);
                    *over_budget |= parsed.over_budget;
                    // `@name` is also what random symbol soup looks like
                    // (`<GMNa/@wwA=Eqal(W@6`), so it needs a well-formed
                    // script with a dangerous call or sink.
                    let executes = if attr_name[0] == b'@' {
                        parsed.is_breakout_executable()
                    } else {
                        parsed.is_xss_executable()
                    };
                    if executes {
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
                    scan_html(
                        val,
                        &vp,
                        "vue_vhtml",
                        false,
                        tokens,
                        token_limit,
                        best,
                        over_budget,
                    );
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
                                // A handler calling page code with no
                                // dangerous call or sink (`track('x')`):
                                // rich-text policy tells it apart (#166).
                                context: if js_res.is_breakout_executable() {
                                    context
                                } else {
                                    HANDLER_PAGE_CALL
                                },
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
                        scan_html(
                            srcdoc_val,
                            &sp,
                            "srcdoc",
                            false,
                            tokens,
                            token_limit,
                            best,
                            over_budget,
                        );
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
                // HTML5 §13.2.5.33: first duplicate attribute wins.
                if is_anim_tag {
                    if attr_name.eq_ignore_ascii_case(b"attributename") {
                        anim_attr_name.get_or_insert(val);
                    } else if attr_name.eq_ignore_ascii_case(b"to") {
                        anim_vals[0].get_or_insert(val);
                    } else if attr_name.eq_ignore_ascii_case(b"values") {
                        anim_vals[1].get_or_insert(val);
                    } else if attr_name.eq_ignore_ascii_case(b"from") {
                        anim_vals[2].get_or_insert(val);
                    }
                }

                // `<meta http-equiv="refresh"|"set-cookie"|"link"|"content-type" content="...">`
                // HTML5 §13.2.5.33: first duplicate attribute wins.
                if tag_name.eq_ignore_ascii_case(b"meta") {
                    if attr_name.eq_ignore_ascii_case(b"http-equiv") {
                        meta_equiv.get_or_insert(val);
                    }
                    if attr_name.eq_ignore_ascii_case(b"content") {
                        meta_content.get_or_insert(val);
                    }
                }
            }
        }

        let closed = i < input.len() && input[i] == b'>';
        if closed {
            i += 1;
        }

        if let Some(aname) = anim_attr_name {
            let trimmed_name = aname.trim_ascii();
            let anim_danger = anim_vals.iter().flatten().any(|&aval| {
                if is_url_attr(trimmed_name) {
                    // Check full unsplit URI first (`data:text/html;charset=utf-8,...`,
                    // `java&#x09;script:void(0);alert(1)`), then SMIL `;`-separated `values`.
                    check_dangerous_uri(aval).is_some()
                        || aval
                            .split(|&b| b == b';')
                            .any(|part| check_dangerous_uri(part).is_some())
                } else if is_known_event_handler(trimmed_name) {
                    js_is_executable(aval)
                } else {
                    false
                }
            });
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
                    || find_ci(content, b"url=").is_some_and(|pos| {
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
                // Scan script body up to `</script>` or EOF using monotonic cache.
                let body_start = i;
                let (body_end, has_close_tag) = if script_close_eof {
                    (input.len(), false)
                } else if let Some(pos) = next_script_close
                    && pos >= body_start
                {
                    (pos, true)
                } else {
                    let mut found = None;
                    let mut scan = body_start;
                    while scan + 8 < input.len() {
                        if input[scan] == b'<'
                            && input[scan + 1] == b'/'
                            && input[scan + 2..scan + 8].eq_ignore_ascii_case(b"script")
                            && (input[scan + 8] == b'>'
                                || input[scan + 8] == b'/'
                                || is_html_space(input[scan + 8]))
                        {
                            found = Some(scan);
                            break;
                        }
                        scan += 1;
                    }
                    match found {
                        Some(pos) => {
                            next_script_close = Some(pos);
                            (pos, true)
                        }
                        None => {
                            script_close_eof = true;
                            (input.len(), false)
                        }
                    }
                };
                let body = &input[body_start..body_end];
                let parsed = crate::js::analyze_script(body);
                *over_budget |= parsed.over_budget;
                let exec = parsed.is_xss_executable();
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
                match find_named_rawtext_close(&input[body_start..], b"style") {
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
            // Strictly O(N): advance `checked_foreign_style_until` monotonically.
            if allow_srcdoc && foreign_depth > 0 && body_end > checked_foreign_style_until {
                let scan_from = body_start.max(checked_foreign_style_until);
                let style_body = &input[scan_from..body_end];
                checked_foreign_style_until = body_end;
                if style_body.contains(&b'&')
                    && let Some(decoded) = crate::decode::decode_html_entities(style_body)
                    && decoded.contains(&b'<')
                {
                    let dp = ByteProfile::of(&decoded);
                    scan_html(
                        &decoded,
                        &dp,
                        "foreign_mxss",
                        false,
                        tokens,
                        token_limit,
                        best,
                        over_budget,
                    );
                } else if let Some(cdata) = find_ci(style_body, b"<![cdata[") {
                    let inner = &style_body[cdata + 9..];
                    let end = inner
                        .windows(3)
                        .position(|w| w == b"]]>")
                        .unwrap_or(inner.len());
                    if inner[..end].contains(&b'<') {
                        let ip = ByteProfile::of(&inner[..end]);
                        scan_html(
                            &inner[..end],
                            &ip,
                            "foreign_mxss",
                            false,
                            tokens,
                            token_limit,
                            best,
                            over_budget,
                        );
                    }
                }
            }
            // In HTML namespace (`foreign_depth == 0`), `<style>` is RAWTEXT, so
            // `</style>` / `</style >` / `</style/x>` inside a fake attribute quote
            // terminates `<style>` and exposes trailing markup as live DOM.
            if foreign_depth == 0 && body_end < input.len() {
                let after_tag = body_end + 7; // `</style`
                if let Some(gt_rel) = input
                    .get(after_tag..)
                    .and_then(|s| s.iter().position(|&b| b == b'>'))
                {
                    i = after_tag + gt_rel + 1;
                }
            }
        } else if closed
            && foreign_depth == 0
            && let Some((raw_idx, raw_name)) = if tag_name.eq_ignore_ascii_case(b"textarea") {
                Some((0usize, &b"textarea"[..]))
            } else if tag_name.eq_ignore_ascii_case(b"title") {
                Some((1, &b"title"[..]))
            } else if tag_name.eq_ignore_ascii_case(b"xmp") {
                Some((2, &b"xmp"[..]))
            } else if tag_name.eq_ignore_ascii_case(b"noembed") {
                Some((3, &b"noembed"[..]))
            } else if tag_name.eq_ignore_ascii_case(b"noframes") {
                Some((4, &b"noframes"[..]))
            } else if tag_name.eq_ignore_ascii_case(b"noscript") {
                Some((5, &b"noscript"[..]))
            } else {
                None
            }
        {
            // HTML5 RAWTEXT/RCDATA elements: closing `</tag>`, `</tag >`, or `</tag/x>`
            // terminates the element even inside an attribute-like quote (`<textarea><p title="</textarea><img ...>`).
            let bit = 1u8 << raw_idx;
            let close_pos = if (raw_tag_eof_mask & bit) != 0 {
                None
            } else if let Some(pos) = next_raw_tag_close[raw_idx]
                && pos >= i
            {
                Some(pos)
            } else {
                match find_named_rawtext_close(&input[i..], raw_name) {
                    Some(rel) => {
                        let pos = i + rel;
                        next_raw_tag_close[raw_idx] = Some(pos);
                        Some(pos)
                    }
                    None => {
                        raw_tag_eof_mask |= bit;
                        None
                    }
                }
            };
            if let Some(pos) = close_pos {
                let after_tag = pos + 2 + raw_name.len();
                if let Some(gt_rel) = input
                    .get(after_tag..)
                    .and_then(|s| s.iter().position(|&b| b == b'>'))
                {
                    // For `<noscript>`, also scan its disjoint inner body so no-JS
                    // fallback XSS (`<noscript><img onerror=alert(1)></noscript>`)
                    // stays detected while advancing `i` past `</noscript...>` in O(N).
                    if raw_idx == 5 && allow_srcdoc && pos > i {
                        let inner = &input[i..pos];
                        if inner.contains(&b'<') {
                            let ip = ByteProfile::of(inner);
                            scan_html(
                                inner,
                                &ip,
                                context,
                                false,
                                tokens,
                                token_limit,
                                best,
                                over_budget,
                            );
                        }
                    }
                    i = after_tag + gt_rel + 1;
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
                if is_framework_script_attr(attr)
                    && crate::js::analyze_script(val).is_breakout_executable()
                {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.attr_breakout",
                            context: ctx,
                            span: pos..input.len(),
                        },
                    );
                } else if is_known_event_handler(attr) && !val.is_empty() {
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
    // Preserve `xss.over_budget` through `binary_policy` so forged binary headers
    // cannot suppress JS breakout budget exhaustion; real binary uploads never
    // contain 32+ valid JS breakout candidates or `${...}` interpolations.
    let keep = match found {
        Some(f) if f.construct == "xss.over_budget" => Some(f),
        other => binary_policy(other, is_verified_binary(input, profile)),
    };
    if let Some(f) = keep {
        update_best(best, f);
    }
}

/// Monotonic comment-delimiter cache for `strip_js_breakout_delimiter` so
/// pathological `"//`×32k or `"/*`×32k floods remain strictly O(N) (#157).
#[derive(Default)]
struct BreakoutCommentCache {
    lt_scan_from: usize,
    next_lt: usize,
    lt_valid: bool,
    lt_eof: bool,
    lt_eof_from: usize,
    block_scan_from: usize,
    next_block_end: usize,
    next_block_last_lt: Option<usize>,
    block_valid: bool,
    block_eof: bool,
    block_eof_from: usize,
    comment_steps: usize,
    comment_bytes_scanned: usize,
    paren_skips: usize,
    budget_hit: bool,
}

/// Strip a JS binary/statement/member delimiter right after a closing host quote
/// (`;`, `)`, `}`, `]`, `[`, `.`, `?.`, `+`, `-`, `*`, `/`, `%`, `^`, `,`, `|`, `&`, `?`,
/// `=`, `!`, `<`, `>`, `:`, `in`, `of`, `instanceof`, or ECMAScript LineTerminator
/// ASI). Skips ECMAScript whitespace (including `\x0b`, NBSP, BOM, U+2028/U+2029)
/// and leading `//` / `/*...*/` comments in strictly O(N) amortized time via `cache`.
fn strip_js_breakout_delimiter<'a>(
    input: &'a [u8],
    start: usize,
    cache: &mut BreakoutCommentCache,
) -> Option<(u8, &'a [u8])> {
    const MAX_COMMENT_STEPS: usize = 16_384;
    let max_comment_bytes = input.len().saturating_mul(4).max(65_536);
    let after = &input[start..];
    let mut pos = 0usize;
    let mut had_newline = false;
    while pos < after.len() {
        let lt = crate::js::js_line_terminator_len(after, pos);
        if lt > 0 {
            had_newline = true;
            pos += lt;
            continue;
        }
        let ws = crate::js::js_ws_len(after, pos);
        if ws > 0 {
            pos += ws;
            continue;
        }
        if after[pos..].starts_with(b"//") {
            let abs = start + pos + 2;
            if cache.lt_eof && abs >= cache.lt_eof_from {
                return None;
            }
            if cache.lt_valid && abs >= cache.lt_scan_from && abs <= cache.next_lt {
                pos = cache.next_lt - start;
                continue;
            }
            if cache.comment_steps >= MAX_COMMENT_STEPS
                || cache.comment_bytes_scanned >= max_comment_bytes
            {
                cache.budget_hit = true;
                return None;
            }
            let mut k = abs;
            let mut found = None;
            while k < input.len() {
                if cache.lt_eof && k >= cache.lt_eof_from {
                    break;
                }
                if cache.comment_bytes_scanned >= max_comment_bytes {
                    cache.budget_hit = true;
                    return None;
                }
                cache.comment_bytes_scanned += 1;
                if crate::js::js_line_terminator_len(input, k) > 0 {
                    found = Some(k);
                    break;
                }
                k += 1;
            }
            cache.comment_steps += 1;
            if let Some(lt_pos) = found {
                cache.lt_scan_from = abs;
                cache.next_lt = lt_pos;
                cache.lt_valid = true;
                pos = lt_pos - start;
                continue;
            } else {
                cache.lt_eof = true;
                cache.lt_eof_from = abs;
                return None;
            }
        }
        if after[pos..].starts_with(b"/*") {
            let abs = start + pos + 2;
            if cache.block_eof && abs >= cache.block_eof_from {
                return None;
            }
            if cache.block_valid && abs >= cache.block_scan_from && abs <= cache.next_block_end {
                had_newline |= cache.next_block_last_lt.is_some_and(|p| p >= abs);
                pos = cache.next_block_end + 2 - start;
                continue;
            }
            if cache.comment_steps >= MAX_COMMENT_STEPS
                || cache.comment_bytes_scanned >= max_comment_bytes
            {
                cache.budget_hit = true;
                return None;
            }
            let mut k = abs;
            let mut closed = false;
            let mut last_lt = None;
            while k + 1 < input.len() {
                if cache.block_eof && k >= cache.block_eof_from {
                    break;
                }
                if cache.comment_bytes_scanned >= max_comment_bytes {
                    cache.budget_hit = true;
                    return None;
                }
                if input[k] == b'*' && input[k + 1] == b'/' {
                    closed = true;
                    break;
                }
                let clt = crate::js::js_line_terminator_len(input, k);
                if clt > 0 {
                    last_lt = Some(k);
                    cache.comment_bytes_scanned += clt;
                    k += clt;
                } else {
                    cache.comment_bytes_scanned += 1;
                    k += 1;
                }
            }
            cache.comment_steps += 1;
            if !closed {
                cache.block_eof = true;
                cache.block_eof_from = abs;
                return None;
            }
            cache.block_scan_from = abs;
            cache.next_block_end = k;
            cache.next_block_last_lt = last_lt;
            cache.block_valid = true;
            had_newline |= last_lt.is_some();
            pos = k + 2 - start;
            continue;
        }
        break;
    }
    let trimmed = &after[pos..];
    let &first = trimmed.first()?;
    // Multi-char operators first so `' || alert(1)//` strips the whole `||`.
    for op in [
        &b"==="[..],
        b"!==",
        b">>>",
        b"||",
        b"&&",
        b"??",
        b"==",
        b"!=",
        b"<=",
        b">=",
        b"**",
        b"<<",
        b">>",
    ] {
        if trimmed.starts_with(op) {
            return Some((first, &trimmed[op.len()..]));
        }
    }
    let is_member_rhs = |s: &[u8], off: usize| -> bool {
        s.get(off).is_some_and(|&b| {
            b.is_ascii_alphabetic()
                || matches!(b, b'_' | b'$')
                || crate::js::js_ws_len(s, off) > 0
                || crate::js::js_line_terminator_len(s, off) > 0
                || s[off..].starts_with(b"/*")
                || s[off..].starts_with(b"//")
        })
    };
    // Optional chaining (`'?.[alert(1)]//`, `'?.(alert(1))//`, `'?.match(alert(1))//`)
    // before single-char `?` so the leading `.` is not left behind.
    if trimmed.starts_with(b"?.") {
        if let Some(&next) = trimmed.get(2)
            && matches!(next, b'[' | b'(')
        {
            return Some((next, &trimmed[2..]));
        }
        if is_member_rhs(trimmed, 2) {
            return Some((b'.', &trimmed[2..]));
        }
    }
    // Computed member access `'[alert(1)]//` and direct call `'(alert(1))//`
    // (ECMAScript EvaluateCall evaluates argument expressions before checking
    // IsCallable): keep `[`/`(` so `analyze_breakout` parses the full expression.
    if matches!(first, b'[' | b'(') {
        return Some((first, trimmed));
    }
    // Property/method access `'.match(alert(1))//` or `'./**/match(alert(1))//`:
    // require an identifier start, JS whitespace/LineTerminator, or comment after `.`.
    if first == b'.' && is_member_rhs(trimmed, 1) {
        return Some((b'.', &trimmed[1..]));
    }
    if matches!(
        first,
        b';' | b')'
            | b'}'
            | b']'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'^'
            | b','
            | b'|'
            | b'&'
            | b'?'
            | b'='
            | b'!'
            | b'<'
            | b'>'
            | b':'
    ) {
        return Some((first, &trimmed[1..]));
    }
    let is_kw_delim = |s: &[u8], off: usize| -> bool {
        s.get(off).is_some_and(|&b| {
            (!b.is_ascii_alphanumeric() && b != b'_' && b != b'$' && b < 0x80)
                || crate::js::js_ws_len(s, off) > 0
                || crate::js::js_line_terminator_len(s, off) > 0
        })
    };
    if trimmed.len() > 10 && &trimmed[..10] == b"instanceof" && is_kw_delim(trimmed, 10) {
        return Some((b'i', &trimmed[10..]));
    }
    if trimmed.len() > 2
        && (trimmed[..2] == *b"in" || trimmed[..2] == *b"of")
        && is_kw_delim(trimmed, 2)
    {
        return Some((b'i', &trimmed[2..]));
    }
    if had_newline {
        // Automatic Semicolon Insertion after closing quote + LineTerminator (`'\nalert(1)//`, `'\u{2028}alert(1)//`).
        return Some((b'\n', trimmed));
    }
    None
}

#[inline]
fn is_odd_backslash_escaped(input: &[u8], idx: usize) -> bool {
    let mut bs = 0usize;
    let mut k = idx;
    while k > 0 && input[k - 1] == b'\\' {
        bs += 1;
        k -= 1;
    }
    bs % 2 == 1
}

/// Returns true ONLY when every byte of `stmt` up to the next `"` (or EOF)
/// consists exclusively of pure JSON scalars (`true`, `false`, `null`, strict
/// JSON numbers) and JSON structural punctuation (`,`, `{`, `}`, `[`, `]`,
/// ASCII whitespace), with at least one scalar present. Because
/// `analyze_breakout` with `stop_at_quote = Some(b'"')` stops before the next
/// `"`, such slots contain no identifiers, operators, or calls and can never
/// execute JS (`",1,alert(1))//` and `",1];alert(1)//` return `false`).
fn is_pure_json_scalar_slot(stmt: &[u8]) -> bool {
    const MAX_SCALAR_SCAN: usize = 256;
    let mut pos = 0usize;
    let mut saw_scalar = false;
    while pos < stmt.len() {
        if pos >= MAX_SCALAR_SCAN {
            return false;
        }
        while pos < stmt.len() && stmt[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= stmt.len() || stmt[pos] == b'"' {
            return saw_scalar;
        }
        if matches!(stmt[pos], b',' | b'{' | b'}' | b'[' | b']') {
            if !saw_scalar {
                return false;
            }
            pos += 1;
            continue;
        }
        let rem = &stmt[pos..];
        let next = if rem.starts_with(b"true") {
            pos + 4
        } else if rem.starts_with(b"false") {
            pos + 5
        } else if rem.starts_with(b"null") {
            pos + 4
        } else {
            let mut k = pos;
            if stmt[k] == b'-' {
                k += 1;
            }
            let dstart = k;
            while k < stmt.len() && stmt[k].is_ascii_digit() {
                k += 1;
            }
            if k == dstart {
                return false;
            }
            if k < stmt.len() && stmt[k] == b'.' {
                k += 1;
                let fstart = k;
                while k < stmt.len() && stmt[k].is_ascii_digit() {
                    k += 1;
                }
                if k == fstart {
                    return false;
                }
            }
            if k < stmt.len() && matches!(stmt[k], b'e' | b'E') {
                k += 1;
                if k < stmt.len() && matches!(stmt[k], b'+' | b'-') {
                    k += 1;
                }
                let estart = k;
                while k < stmt.len() && stmt[k].is_ascii_digit() {
                    k += 1;
                }
                if k == estart {
                    return false;
                }
            }
            k
        };
        // Require a JSON delimiter, `"`, whitespace, or EOF right after the scalar.
        if next < stmt.len()
            && !stmt[next].is_ascii_whitespace()
            && !matches!(stmt[next], b',' | b'{' | b'}' | b'[' | b']' | b'"')
        {
            return false;
        }
        saw_scalar = true;
        pos = next;
    }
    saw_scalar
}

/// Whether the code a breakout just before `start` begins with, up to the
/// next `quote` byte, has what an executable breakout is made of (`js.rs`:
/// a call or tagged template, an assignment, a computed member, `new`): a
/// `(` or `` ` ``, an `=` that is not part of an operator, `name[`, or the
/// word `new`. Used past the probe caps only, where a statement without
/// them is not inspected (the inspection is reported incomplete) instead of
/// counting as a finding. Each byte is read by one probe: the segments of
/// successive quotes do not overlap.
fn may_execute(input: &[u8], start: usize, quote: u8) -> bool {
    let rest = &input[start.min(input.len())..];
    let seg = &rest[..rest.iter().position(|&b| b == quote).unwrap_or(rest.len())];
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80;
    seg.iter().enumerate().any(|(k, &b)| {
        let prev = k.checked_sub(1).map(|p| seg[p]);
        match b {
            b'(' | b'`' => true,
            b'=' => {
                !matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    && !matches!(seg.get(k + 1), Some(b'=' | b'>'))
            }
            b'[' => prev.is_some_and(word),
            b'n' => {
                seg[k..].starts_with(b"new")
                    && !prev.is_some_and(word)
                    && !seg.get(k + 3).is_some_and(|&c| word(c))
            }
            _ => false,
        }
    })
}

fn try_js_quote_breakout(
    input: &[u8],
    i: usize,
    quote: u8,
    ctx: &'static str,
    cache: &mut BreakoutCommentCache,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) -> Option<bool> {
    let (first, stmt_full) = strip_js_breakout_delimiter(input, i + 1, cache)?;
    let stmt = stmt_full.trim_ascii_start();
    // Skip empty statements, statements starting immediately with `quote`
    // (`stop_at_quote` yields 0 tokens so no finding is possible — e.g. JSON
    // `"k":"v"` / `["a","b"]`), and pure JSON scalar fields `"k":123,`.
    if stmt.is_empty()
        || stmt.first() == Some(&quote)
        || (quote == b'"'
            && matches!(first, b':' | b',' | b'}' | b']')
            && is_pure_json_scalar_slot(stmt))
    {
        return None;
    }
    let span_end = (i + 1 + stmt_full.len().min(1024)).min(input.len());
    let parsed = crate::js::analyze_breakout(stmt, Some(quote));
    *over_budget |= parsed.over_budget;
    if parsed.is_breakout_executable() {
        update_best(
            best,
            Finding {
                tier: Tier::High,
                construct: "xss.js_breakout",
                context: ctx,
                span: i..span_end,
            },
        );
        return Some(true);
    } else if parsed.over_budget && parsed.valid_syntax {
        update_best(
            best,
            Finding {
                tier: Tier::Medium,
                construct: "xss.over_budget",
                context: ctx,
                span: i..span_end,
            },
        );
    } else if first == b'(' && !parsed.valid_syntax && !parsed.over_budget {
        // Parenthetical prose after a quoted term (`"term" (multi word note)`)
        // fails strict JS syntax immediately and must not burn breakout probe budget,
        // up to a fixed cap so `"(//` floods remain strictly O(N).
        const MAX_PAREN_PROSE_SKIPS: usize = 64;
        if cache.paren_skips < MAX_PAREN_PROSE_SKIPS {
            cache.paren_skips += 1;
            return None;
        }
    }
    Some(false)
}

fn scan_js_breakout_text(
    input: &[u8],
    profile: &ByteProfile,
    best: &mut Option<Finding>,
    over_budget: &mut bool,
) {
    const MAX_QUOTE_PROBES: usize = 32;
    const MAX_ESC_QUOTE_PROBES: usize = 8;
    const MAX_TPL_PROBES: usize = 32;
    const TAIL_PROBES: usize = 8;
    // Past the caps above, only statements with what an executable breakout
    // needs ([`may_execute`]) are probed, up to this many more.
    const MAX_EVIDENCE_PROBES: usize = 32;

    for (quote, cls, ctx) in [
        (b'\'', ByteClass::SingleQuote, "js_single"),
        (b'"', ByteClass::DoubleQuote, "js_double"),
        (b'`', ByteClass::Backtick, "js_backtick"),
    ] {
        if !profile.has(cls) {
            continue;
        }
        let mut cache = BreakoutCommentCache::default();
        let mut i = 0usize;
        let mut inspected = 0usize;
        let mut esc_inspected = 0usize;
        let mut matched_high = false;
        let mut hit_cap_at = None;
        let mut esc_hit_cap_at = None;
        let mut evidence_inspected = 0usize;
        let mut esc_evidence_inspected = 0usize;
        while i < input.len() {
            if input[i] == quote {
                if is_odd_backslash_escaped(input, i) {
                    // Check a bounded number of backslash-escaped quotes (for
                    // sanitizer-escape breakouts like `\\\";alert(1)//`) without
                    // letting `\";` floods consume the unescaped quote budget.
                    if esc_inspected >= MAX_ESC_QUOTE_PROBES {
                        if esc_hit_cap_at.is_none()
                            && strip_js_breakout_delimiter(input, i + 1, &mut cache).is_some()
                        {
                            // Past the cap, a statement that cannot execute is
                            // not inspected: the inspection is incomplete, and
                            // nothing more (JSON-in-JSON is full of `\":`).
                            *over_budget = true;
                            if may_execute(input, i + 1, quote) {
                                if esc_evidence_inspected >= MAX_EVIDENCE_PROBES {
                                    esc_hit_cap_at = Some(i);
                                } else if let Some(is_high) = try_js_quote_breakout(
                                    input,
                                    i,
                                    quote,
                                    ctx,
                                    &mut cache,
                                    best,
                                    over_budget,
                                ) {
                                    esc_evidence_inspected += 1;
                                    if is_high {
                                        matched_high = true;
                                        break;
                                    }
                                }
                            }
                        }
                    } else if let Some(is_high) =
                        try_js_quote_breakout(input, i, quote, ctx, &mut cache, best, over_budget)
                    {
                        esc_inspected += 1;
                        if is_high {
                            matched_high = true;
                            break;
                        }
                    }
                } else if inspected >= MAX_QUOTE_PROBES {
                    if let Some((first, stmt_full)) =
                        strip_js_breakout_delimiter(input, i + 1, &mut cache)
                    {
                        let stmt = stmt_full.trim_ascii_start();
                        let skip_trivial = stmt.is_empty()
                            || stmt.first() == Some(&quote)
                            || (quote == b'"'
                                && matches!(first, b':' | b',' | b'}' | b']')
                                && is_pure_json_scalar_slot(stmt));
                        if !skip_trivial {
                            *over_budget = true;
                            if may_execute(input, i + 1, quote) {
                                if evidence_inspected >= MAX_EVIDENCE_PROBES {
                                    hit_cap_at = Some(i);
                                    break;
                                }
                                if let Some(is_high) = try_js_quote_breakout(
                                    input,
                                    i,
                                    quote,
                                    ctx,
                                    &mut cache,
                                    best,
                                    over_budget,
                                ) {
                                    evidence_inspected += 1;
                                    if is_high {
                                        matched_high = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(is_high) =
                    try_js_quote_breakout(input, i, quote, ctx, &mut cache, best, over_budget)
                {
                    inspected += 1;
                    if is_high {
                        matched_high = true;
                        break;
                    }
                }
            }
            i += 1;
        }
        if cache.budget_hit {
            *over_budget = true;
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: ctx,
                        span: 0..input.len(),
                    },
                );
            }
        }
        if !matched_high && let Some(cap_pos) = hit_cap_at {
            // Probe up to `TAIL_PROBES` trailing unescaped quote candidates in
            // strictly O(N) time by tracking nearest `LineTerminator` and `*/`
            // to the right of `j` as `j` walks backward.
            let mut tail_inspected = 0usize;
            let mut tail_cache = BreakoutCommentCache::default();
            let mut nearest_lt: Option<usize> = None;
            let mut nearest_block_end: Option<usize> = None;
            let mut last_lt_before_block: Option<usize> = None;
            let mut j = input.len();
            while j > cap_pos && tail_inspected < TAIL_PROBES {
                j -= 1;
                if j + 1 < input.len() && input[j] == b'*' && input[j + 1] == b'/' {
                    nearest_block_end = Some(j);
                    last_lt_before_block = None;
                } else if crate::js::js_line_terminator_len(input, j) > 0 {
                    nearest_lt = Some(j);
                    if nearest_block_end.is_some() && last_lt_before_block.is_none() {
                        last_lt_before_block = Some(j);
                    }
                }
                if input[j] == quote && !is_odd_backslash_escaped(input, j) {
                    let seed = j + 1;
                    match nearest_lt {
                        Some(p) if p >= seed => {
                            tail_cache.lt_valid = true;
                            tail_cache.lt_scan_from = seed;
                            tail_cache.next_lt = p;
                            tail_cache.lt_eof = false;
                        }
                        _ => {
                            tail_cache.lt_valid = false;
                            tail_cache.lt_eof = true;
                            tail_cache.lt_eof_from = seed;
                        }
                    }
                    match nearest_block_end {
                        Some(p) if p >= seed => {
                            tail_cache.block_valid = true;
                            tail_cache.block_scan_from = seed;
                            tail_cache.next_block_end = p;
                            tail_cache.next_block_last_lt =
                                last_lt_before_block.filter(|&l| l >= seed);
                            tail_cache.block_eof = false;
                        }
                        _ => {
                            tail_cache.block_valid = false;
                            tail_cache.block_eof = true;
                            tail_cache.block_eof_from = seed;
                        }
                    }
                    if let Some(is_high) = try_js_quote_breakout(
                        input,
                        j,
                        quote,
                        ctx,
                        &mut tail_cache,
                        best,
                        over_budget,
                    ) {
                        tail_inspected += 1;
                        if is_high {
                            matched_high = true;
                            break;
                        }
                    }
                    if tail_cache.budget_hit {
                        *over_budget = true;
                        break;
                    }
                }
            }
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: ctx,
                        span: cap_pos..input.len(),
                    },
                );
            }
        }
        if !matched_high && let Some(cap_pos) = esc_hit_cap_at {
            // Probe up to `TAIL_PROBES` trailing escaped-quote candidates in
            // strictly O(N) time so `\";a`×8 prefix floods cannot hide
            // `\\\";alert(1)//` or cause quadratic comment rescans.
            let mut tail_inspected = 0usize;
            let mut tail_cache = BreakoutCommentCache::default();
            let mut nearest_lt: Option<usize> = None;
            let mut nearest_block_end: Option<usize> = None;
            let mut last_lt_before_block: Option<usize> = None;
            let mut j = input.len();
            while j > cap_pos && tail_inspected < TAIL_PROBES {
                j -= 1;
                if j + 1 < input.len() && input[j] == b'*' && input[j + 1] == b'/' {
                    nearest_block_end = Some(j);
                    last_lt_before_block = None;
                } else if crate::js::js_line_terminator_len(input, j) > 0 {
                    nearest_lt = Some(j);
                    if nearest_block_end.is_some() && last_lt_before_block.is_none() {
                        last_lt_before_block = Some(j);
                    }
                }
                if input[j] == quote && is_odd_backslash_escaped(input, j) {
                    let seed = j + 1;
                    match nearest_lt {
                        Some(p) if p >= seed => {
                            tail_cache.lt_valid = true;
                            tail_cache.lt_scan_from = seed;
                            tail_cache.next_lt = p;
                            tail_cache.lt_eof = false;
                        }
                        _ => {
                            tail_cache.lt_valid = false;
                            tail_cache.lt_eof = true;
                            tail_cache.lt_eof_from = seed;
                        }
                    }
                    match nearest_block_end {
                        Some(p) if p >= seed => {
                            tail_cache.block_valid = true;
                            tail_cache.block_scan_from = seed;
                            tail_cache.next_block_end = p;
                            tail_cache.next_block_last_lt =
                                last_lt_before_block.filter(|&l| l >= seed);
                            tail_cache.block_eof = false;
                        }
                        _ => {
                            tail_cache.block_valid = false;
                            tail_cache.block_eof = true;
                            tail_cache.block_eof_from = seed;
                        }
                    }
                    if let Some(is_high) = try_js_quote_breakout(
                        input,
                        j,
                        quote,
                        ctx,
                        &mut tail_cache,
                        best,
                        over_budget,
                    ) {
                        tail_inspected += 1;
                        if is_high {
                            matched_high = true;
                            break;
                        }
                    }
                    if tail_cache.budget_hit {
                        *over_budget = true;
                        break;
                    }
                }
            }
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: ctx,
                        span: cap_pos..input.len(),
                    },
                );
            }
        }
    }

    // Template literal interpolation breakout: `${alert(1)}`, `${({a:1},alert(1))}`, `${1}${alert(1)}`
    if profile.has(ByteClass::Dollar) && profile.has(ByteClass::Brace) {
        let mut search_from = 0usize;
        let mut tpl_hits = 0usize;
        let mut matched_high = false;
        let mut hit_cap_at = None;
        while search_from + 2 < input.len() {
            let Some(rel) = find(&input[search_from..], b"${") else {
                break;
            };
            let pos = search_from + rel;
            if tpl_hits >= MAX_TPL_PROBES {
                *over_budget = true;
                hit_cap_at = Some(pos);
                break;
            }
            let after = &input[pos + 2..];
            tpl_hits += 1;
            let (close_pos, close_ob) = crate::js::find_balanced_template_close(after);
            *over_budget |= close_ob;
            if let Some(end) = close_pos {
                let parsed = crate::js::analyze_breakout(&after[..end], None);
                *over_budget |= parsed.over_budget;
                if parsed.is_breakout_executable() {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.js_breakout",
                            context: "js_template",
                            span: pos..pos + 2 + end + 1,
                        },
                    );
                    matched_high = true;
                    break;
                }
                // An unparsed rest is a finding only while what was parsed is
                // JavaScript, as for a quote breakout: random text full of
                // `${` and `{` (bot-sensor blobs) is not (#158).
                if (close_ob || parsed.over_budget) && parsed.valid_syntax {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::Medium,
                            construct: "xss.over_budget",
                            context: "js_template",
                            span: pos..(pos + 2 + end + 1).min(input.len()),
                        },
                    );
                }
                search_from = pos + 2 + end + 1;
            } else {
                if close_ob && crate::js::analyze_breakout(after, None).valid_syntax {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::Medium,
                            construct: "xss.over_budget",
                            context: "js_template",
                            span: pos..input.len(),
                        },
                    );
                }
                search_from = pos + 2;
            }
        }
        if !matched_high && let Some(cap_pos) = hit_cap_at {
            // Probe up to `TAIL_PROBES` trailing `${...}` occurrences from the end.
            let mut tail_positions = [0usize; TAIL_PROBES];
            let mut tail_count = 0usize;
            let mut k = input.len().saturating_sub(2);
            while k >= cap_pos && tail_count < TAIL_PROBES {
                if &input[k..k + 2] == b"${" {
                    tail_positions[tail_count] = k;
                    tail_count += 1;
                }
                if k == 0 {
                    break;
                }
                k -= 1;
            }
            for &pos in &tail_positions[..tail_count] {
                let after = &input[pos + 2..];
                let (close_pos, close_ob) = crate::js::find_balanced_template_close(after);
                *over_budget |= close_ob;
                if let Some(end) = close_pos {
                    let parsed = crate::js::analyze_breakout(&after[..end], None);
                    *over_budget |= parsed.over_budget;
                    if parsed.is_breakout_executable() {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.js_breakout",
                                context: "js_template",
                                span: pos..pos + 2 + end + 1,
                            },
                        );
                        matched_high = true;
                        break;
                    }
                }
            }
            if !matched_high {
                update_best(
                    best,
                    Finding {
                        tier: Tier::Medium,
                        construct: "xss.over_budget",
                        context: "js_template",
                        span: cap_pos..input.len(),
                    },
                );
            }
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
        while ci < slice.len() {
            if slice[ci] == b':' && slice[ci - 10..ci].eq_ignore_ascii_case(b"javascript") {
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
