//! HTML / JavaScript (XSS) semantic analyser: an iterative HTML5 tag and
//! attribute tokenizer paired with a bounded JavaScript analyser across HTML
//! text, attribute-breakout, URL-attribute, and script-body contexts.

use crate::profile::{ByteClass, ByteProfile};
use crate::{Analyser, Finding, Language, Tier};

const MAX_SCAN_BYTES: usize = 128 * 1024;
const MAX_TOKENS: usize = 4096;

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
        && profile.has_any(ByteClass::Dot as u32 | ByteClass::Bracket as u32)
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
    let mut cleaned = [0u8; 24];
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
    s.is_empty()
        || s == b"void(0)"
        || s == b"void0"
        || s == b"void(0x0)"
        || s == b"//"
        || s == b"false"
        || s == b"returnfalse"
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
    // Strip leading whitespace/control and ignore embedded tab/CR/LF in scheme.
    let mut scheme = [0u8; 24];
    let mut slen = 0usize;
    let mut colon_pos = None;
    for (idx, &b) in val.iter().enumerate() {
        if slen == 0 && (b <= 0x20 || b == 0x7f) {
            continue;
        }
        if b == b'\t' || b == b'\r' || b == b'\n' || b == 0 {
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
            || m == b"image/svg+xml"
            || m == b"application/xhtml+xml"
            || m == b"text/javascript"
            || m == b"application/javascript"
        {
            return Some((Tier::High, "xss.data_uri"));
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

/// Strip CSS `/* ... */` block comments (so `expr/*XSS*/ession(` normalises to
/// `expression(`) and check for active CSS execution constructs.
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
        } else {
            cleaned.push(val[i]);
            i += 1;
        }
    }
    contains_ci(&cleaned, b"expression(")
        || contains_ci(&cleaned, b"-moz-binding")
        || contains_ci(&cleaned, b"javascript:")
        || contains_ci(&cleaned, b"vbscript:")
        || contains_ci(&cleaned, b"@import")
        || contains_ci(&cleaned, b"behavior:")
}

/// Bounded linear JS analyser: checks whether `src` contains an executable JS
/// construct (call expression, tagged template call, sink assignment,
/// `eval`/`Function`/`import`, or `throw onerror=...`).
pub(crate) fn js_is_executable(src: &[u8]) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Prev {
        None,
        Ident,
        SinkIdent,
        CloseParen,
        CloseBracket,
        KeywordNew,
        KeywordThrow,
        Dot,
    }

    let mut i = 0usize;
    let mut tokens = 0usize;
    let mut prev = Prev::None;

    while i < src.len() && tokens < 1024 {
        let b = src[i];
        // Skip whitespace.
        if b.is_ascii_whitespace() || b == 0 {
            i += 1;
            continue;
        }
        // Skip line comments `//...`
        if b == b'/' && i + 1 < src.len() && src[i + 1] == b'/' {
            i += 2;
            while i < src.len() && src[i] != b'\n' && src[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Skip block comments `/*...*/`
        if b == b'/' && i + 1 < src.len() && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < src.len() && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(src.len());
            continue;
        }
        // Skip string literals `'...'` or `"..."`
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            while i < src.len() {
                if src[i] == b'\\' && i + 1 < src.len() {
                    i += 2;
                } else if src[i] == q {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            tokens += 1;
            prev = Prev::None;
            continue;
        }
        // Template literal: tagged template call ``ident`...` `` or `${...}` inside.
        if b == b'`' {
            if matches!(
                prev,
                Prev::Ident | Prev::SinkIdent | Prev::CloseParen | Prev::CloseBracket
            ) {
                return true;
            }
            i += 1;
            while i < src.len() {
                if src[i] == b'\\' && i + 1 < src.len() {
                    i += 2;
                } else if src[i] == b'`' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            tokens += 1;
            prev = Prev::None;
            continue;
        }
        // Identifier.
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < src.len()
                && (src[i].is_ascii_alphanumeric() || src[i] == b'_' || src[i] == b'$')
            {
                i += 1;
            }
            let ident = &src[start..i];
            tokens += 1;

            if ident == b"new" {
                prev = Prev::KeywordNew;
            } else if ident == b"throw" {
                prev = Prev::KeywordThrow;
            } else if prev == Prev::KeywordThrow && ident.eq_ignore_ascii_case(b"onerror") {
                return true;
            } else if matches!(
                ident,
                b"if"
                    | b"for"
                    | b"while"
                    | b"switch"
                    | b"catch"
                    | b"with"
                    | b"return"
                    | b"typeof"
                    | b"void"
                    | b"delete"
                    | b"in"
                    | b"of"
                    | b"else"
                    | b"case"
                    | b"var"
                    | b"let"
                    | b"const"
                    | b"function"
                    | b"class"
            ) {
                prev = Prev::None;
            } else if is_js_sink_ident(ident) {
                prev = Prev::SinkIdent;
            } else {
                prev = Prev::Ident;
            }
            continue;
        }

        // Call expression: `ident(`, `)(`, `](`
        if b == b'(' {
            if matches!(
                prev,
                Prev::Ident | Prev::SinkIdent | Prev::CloseParen | Prev::CloseBracket
            ) {
                return true;
            }
            tokens += 1;
            prev = Prev::None;
            i += 1;
            continue;
        }

        // Assignment to a DOM sink: `location = ...`, `innerHTML = ...`, `onerror = ...`
        if b == b'=' && src.get(i + 1) != Some(&b'=') && src.get(i + 1) != Some(&b'>') {
            if prev == Prev::SinkIdent {
                return true;
            }
            tokens += 1;
            prev = Prev::None;
            i += 1;
            continue;
        }

        tokens += 1;
        prev = match b {
            b')' => Prev::CloseParen,
            b']' => Prev::CloseBracket,
            b'.' => Prev::Dot,
            _ => Prev::None,
        };
        i += 1;
    }

    false
}

fn is_js_sink_ident(ident: &[u8]) -> bool {
    const SINKS: &[&[u8]] = &[
        b"location",
        b"href",
        b"cookie",
        b"domain",
        b"innerHTML",
        b"outerHTML",
        b"srcdoc",
        b"onerror",
        b"onload",
        b"eval",
        b"Function",
        b"setTimeout",
        b"setInterval",
        b"import",
        b"alert",
        b"confirm",
        b"prompt",
        b"fetch",
    ];
    SINKS.contains(&ident)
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

/// Scan `input` in HTML text context using an iterative HTML5 tag/attribute tokenizer.
fn scan_html(input: &[u8], context: &'static str, allow_srcdoc: bool, best: &mut Option<Finding>) {
    let mut i = 0usize;
    let mut tokens = 0usize;

    while i < input.len() {
        if tokens >= MAX_TOKENS {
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
        // HTML comment `<!-- ... -->`
        if input[i..].starts_with(b"!--") {
            i += 3;
            while i + 2 < input.len() && &input[i..i + 3] != b"-->" {
                i += 1;
            }
            i = (i + 3).min(input.len());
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
            if close_name.eq_ignore_ascii_case(b"script") && j < input.len() {
                // Closing script tag followed by another tag or breakout.
                if let Some(gt_rel) = input[j..].iter().position(|&b| b == b'>') {
                    let after = &input[j + gt_rel + 1..];
                    if after.contains(&b'<') {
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
        let tag_name = &input[name_start..i];
        tokens += 1;

        // Ensure valid delimiter after tag name (whitespace, `/`, `>`, or EOF).
        // Rejects email `<user@example.com>` and C++ `vector<int>` where tag_name ends at `@` or `>`.
        let is_plain_close = i < input.len() && input[i] == b'>';
        let valid_after_name =
            i < input.len() && (is_html_space(input[i]) || input[i] == b'/' || input[i] == b'>');
        if !valid_after_name {
            continue;
        }

        let mut has_src = false;
        let mut has_prose_comma = false;
        let mut meta_equiv: Option<&[u8]> = None;
        let mut meta_content: Option<&[u8]> = None;
        let mut link_is_stylesheet = false;
        let mut link_href: Option<&[u8]> = None;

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
                        k += 1;
                    }
                    let val = &input[vstart..k];
                    i = k;
                    Some(val)
                }
            } else {
                None
            };

            if let Some(val) = attr_val {
                if attr_name.eq_ignore_ascii_case(b"src") && !val.is_empty() {
                    has_src = true;
                }
                // Event handler attribute: `onerror=...`, `onload=...`, etc.
                if is_known_event_handler(attr_name) {
                    let tier = if js_is_executable(val) {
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
                    && js_is_executable(val)
                {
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

                // `srcdoc="<script>..."`
                if allow_srcdoc && attr_name.eq_ignore_ascii_case(b"srcdoc") && val.contains(&b'<')
                {
                    scan_html(val, "srcdoc", false, best);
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

                // `<meta http-equiv="refresh"|"set-cookie"|"link"|"content-type" content="...">`
                if tag_name.eq_ignore_ascii_case(b"meta") {
                    if attr_name.eq_ignore_ascii_case(b"http-equiv") {
                        meta_equiv = Some(val);
                    }
                    if attr_name.eq_ignore_ascii_case(b"content") {
                        meta_content = Some(val);
                    }
                }

                // `<link rel="stylesheet" href="http://...">`
                if tag_name.eq_ignore_ascii_case(b"link") {
                    if attr_name.eq_ignore_ascii_case(b"rel")
                        && val.eq_ignore_ascii_case(b"stylesheet")
                    {
                        link_is_stylesheet = true;
                    }
                    if attr_name.eq_ignore_ascii_case(b"href") {
                        link_href = Some(val);
                    }
                }
            }
        }

        let closed = i < input.len() && input[i] == b'>';
        if closed {
            i += 1;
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

        if link_is_stylesheet
            && let Some(href) = link_href
            && (contains_ci(href, b"http://")
                || contains_ci(href, b"https://")
                || href.starts_with(b"//"))
        {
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
            let body_end = input[i..]
                .windows(8)
                .position(|w| w.eq_ignore_ascii_case(b"</style>"))
                .map(|rel| i + rel)
                .unwrap_or(input.len());
            if check_css_exec(&input[body_start..body_end]) {
                update_best(
                    best,
                    Finding {
                        tier: Tier::High,
                        construct: "xss.css_expression",
                        context,
                        span: tag_start..body_end,
                    },
                );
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
                }
            }
        }
    }
}

/// Script-body string breakout context: e.g. `';alert(1)//`, `"-alert(1)-"`,
/// `\";alert('XSS');//`, `` `${alert(1)}` ``, and bracket-indexed DOM sinks
/// (`window['alert'](...)`, `parent['eval'](...)`, `.constructor.prototype`).
fn scan_js_breakout(input: &[u8], best: &mut Option<Finding>) {
    for (quote, ctx) in [(b'\'', "js_single"), (b'"', "js_double")] {
        let mut i = 0usize;
        while i < input.len() {
            if input[i] == quote {
                let after = &input[i + 1..];
                let trimmed = after
                    .iter()
                    .position(|&b| !b.is_ascii_whitespace())
                    .map(|p| &after[p..])
                    .unwrap_or(&[]);
                // Breakout must start with a JS statement/expression delimiter (`;`, `)`, `}`, `+`, `-`, `,`, `|`, `&`, `?`).
                if let Some(&first) = trimmed.first()
                    && matches!(
                        first,
                        b';' | b')' | b'}' | b'+' | b'-' | b',' | b'|' | b'&' | b'?'
                    )
                {
                    let stmt_full = &trimmed[1..];
                    // Bound breakout body to the immediate statement (up to newline or 256 bytes)
                    // so unrelated JSON/telemetry text kilobytes later does not false-positive.
                    let stmt_end = stmt_full
                        .iter()
                        .position(|&b| b == b'\n' || b == b'\r')
                        .unwrap_or(stmt_full.len())
                        .min(256);
                    let stmt = stmt_full[..stmt_end].trim_ascii_start();
                    // Skip JSON object field separator `","key":` and non-ASCII/binary garbage.
                    let looks_like_json_field = first == b','
                        && stmt.starts_with(b"\"")
                        && stmt[1..]
                            .iter()
                            .position(|&b| b == b'"')
                            .is_some_and(|qend| {
                                stmt[1 + qend + 1..].trim_ascii_start().starts_with(b":")
                            });
                    let has_binary_ctl = stmt
                        .iter()
                        .take(32)
                        .any(|&b| (b < 0x20 && !b.is_ascii_whitespace()) || b == 0x7f || b >= 0x80);
                    if !looks_like_json_field && !has_binary_ctl && js_is_executable(stmt) {
                        update_best(
                            best,
                            Finding {
                                tier: Tier::High,
                                construct: "xss.js_breakout",
                                context: ctx,
                                span: i..(i + 1 + stmt_end).min(input.len()),
                            },
                        );
                    }
                }
                break;
            }
            i += 1;
        }
    }

    // Template literal interpolation breakout: `${alert(1)}`
    if let Some(pos) = input.windows(2).position(|w| w == b"${") {
        let after = &input[pos + 2..];
        if let Some(end) = after.iter().position(|&b| b == b'}')
            && js_is_executable(&after[..end])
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

    // Bracket-indexed global/DOM execution sinks: `window['alert'](...)`, `parent['eval'](...)`.
    // Require `[<index>]` to be immediately followed by a call `(` or tagged template `` ` ``,
    // so benign array indexing like `this[i]` does not match.
    const GLOBAL_ROOTS: &[&[u8]] = &[
        b"window[",
        b"parent[",
        b"self[",
        b"top[",
        b"this[",
        b"globalThis[",
    ];
    for root in GLOBAL_ROOTS {
        let mut off = 0usize;
        while let Some(rel) = input[off..].windows(root.len()).position(|w| w == *root) {
            let pos = off + rel;
            let idx_start = pos + root.len();
            if let Some(close_rel) = input[idx_start..].iter().take(64).position(|&b| b == b']') {
                let after_close = input[idx_start + close_rel + 1..].trim_ascii_start();
                if matches!(after_close.first(), Some(b'(' | b'`')) {
                    update_best(
                        best,
                        Finding {
                            tier: Tier::High,
                            construct: "xss.js_breakout",
                            context: "js_bracket",
                            span: pos..(idx_start + close_rel + 2).min(input.len()),
                        },
                    );
                    break;
                }
            }
            off = idx_start;
        }
    }

    // Prototype/Function constructor execution gadget (`toString.constructor.prototype...`).
    if contains_ci(input, b".constructor.prototype") && js_is_executable(input) {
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
}

/// Detect XSS in `input` across HTML text, attribute, URL, and JS breakout contexts.
pub fn detect(input: &[u8]) -> Option<Finding> {
    let profile = ByteProfile::of(input);
    if !maybe_matches(&profile) {
        return None;
    }
    let slice = &input[..input.len().min(MAX_SCAN_BYTES)];

    let mut best: Option<Finding> = None;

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

    // 2. HTML text context.
    if profile.has(ByteClass::Lt) {
        scan_html(slice, "html", true, &mut best);
    }

    // 2b. Embedded `javascript:` URI fallback (e.g. `location=?javascript:alert(1)`),
    // bounded to the URI token so JSON-embedded `\"javascript: void(0);\"` stops at `\"`.
    if best.as_ref().is_none_or(|f| f.tier < Tier::High)
        && profile.has(ByteClass::Colon)
        && let Some(pos) = slice
            .windows(11)
            .position(|w| w.eq_ignore_ascii_case(b"javascript:"))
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
    if profile.has(ByteClass::Equals) && profile.has_quote() {
        scan_attr_breakout(slice, &mut best);
    }

    // 4. JS string / template / bracket / constructor breakout context.
    if profile.has_quote()
        || (profile.has(ByteClass::Dollar) && profile.has(ByteClass::Brace))
        || (profile.has(ByteClass::Dot) && profile.has(ByteClass::Paren))
    {
        scan_js_breakout(slice, &mut best);
    }

    best
}
