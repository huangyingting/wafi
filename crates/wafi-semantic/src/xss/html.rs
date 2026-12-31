//! The HTML5 tag and attribute tokenizer: XSS in markup.

use super::uri_css::{
    check_css_exec, check_dangerous_uri, is_dangerous_embed_tag, is_high_risk_tag,
    is_known_event_handler, is_url_attr, trim_leading_quotes,
};
use super::{HANDLER_PAGE_CALL, js_is_executable, update_best};
use crate::profile::{ByteProfile, contains_ci, find_byte, find_ci};
use crate::{Finding, Tier};

#[inline]
pub(super) fn is_html_space(b: u8) -> bool {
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

/// HTML5 attribute names may hold any byte but space, `/`, `>`, `=` and
/// quotes; this keeps the ones real markup uses, including the `@` and `.`
/// of framework directives (`@click.prevent`).
#[inline]
pub(super) fn is_attr_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'@' | b'.')
}

/// Attributes whose value a frontend framework runs as a JavaScript
/// statement or expression, like an `on*` handler (#163): Alpine `x-init`,
/// `x-effect`, `x-on:*` and its `@*` shorthand, htmx `hx-on:*`/`hx-on-*`,
/// Vue `v-on:*` and the same `@*` shorthand.
pub(super) fn is_framework_script_attr(name: &[u8]) -> bool {
    let has_prefix = |p: &[u8]| name.len() > p.len() && name[..p.len()].eq_ignore_ascii_case(p);
    name.eq_ignore_ascii_case(b"x-init")
        || name.eq_ignore_ascii_case(b"x-effect")
        || has_prefix(b"x-on:")
        || has_prefix(b"hx-on:")
        || has_prefix(b"hx-on-")
        || has_prefix(b"v-on:")
        || (name.len() > 1 && name[0] == b'@' && name[1].is_ascii_alphabetic())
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
pub(super) fn scan_html(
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
        let Some(k) = find_byte(&input[i..], b'<') else {
            break;
        };
        i += k;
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
