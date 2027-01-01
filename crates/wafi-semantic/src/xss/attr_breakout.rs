//! Breaking out of an attribute value into a new handler.

use super::html::{is_attr_name_char, is_framework_script_attr, is_html_space};
use super::uri_css::{check_css_exec, check_dangerous_uri, is_known_event_handler, is_url_attr};
use super::{js_is_executable, update_best};
use crate::{Finding, Tier};

/// Attribute-breakout context: e.g. `" onfocus=alert(1) autofocus x="` or
/// `' onmouseover='alert(1)`.
pub(super) fn scan_attr_breakout(input: &[u8], best: &mut Option<Finding>) {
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
