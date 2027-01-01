//! Event handler and tag tables, dangerous URL values and CSS that runs.

use super::js_is_executable;
use crate::Tier;
use crate::profile::contains_ci;

/// Known HTML/DOM event handler names (all lowercase, starting with `on`).
pub(super) fn is_known_event_handler(name: &[u8]) -> bool {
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

pub(super) fn is_url_attr(name: &[u8]) -> bool {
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

pub(super) fn is_high_risk_tag(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"script")
}

pub(super) fn is_dangerous_embed_tag(name: &[u8]) -> bool {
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
pub(super) fn check_dangerous_uri(val: &[u8]) -> Option<(Tier, &'static str)> {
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

pub(super) fn trim_leading_quotes(mut bytes: &[u8]) -> &[u8] {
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
pub(super) fn check_css_exec(val: &[u8]) -> bool {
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
