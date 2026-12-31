//! Bounded, iterative ECMAScript (JavaScript) lexer and expression/statement
//! parser shared by the XSS and NoSQL (`$where` / Lua-like) semantic analysers.
//!
//! Parses real JS token structure (identifiers with `\uXXXX` escapes, quoted
//! strings with escape decoding and constant `+` concatenation folding,
//! template literals, regex literals, member/computed-member chains, call
//! expressions, assignments, `return`/`throw`/`new` statements) within strict
//! byte, token, and nesting budgets.

use crate::profile::{find, rfind};

mod lexer;
mod parser;
pub(crate) use lexer::{
    decode_js_string, find_balanced_template_close, js_line_terminator_len, js_ws_len,
};
use lexer::{lex, lex_breakout};
use parser::JsParser;

const MAX_JS_BYTES: usize = 16 * 1024;
const MAX_JS_TOKENS: usize = 1024;
const MAX_DEPTH: usize = 32;

/// Summary of parsed JavaScript constructs in a slice.
#[derive(Debug, Default, Clone)]
pub(crate) struct JsAnalysis {
    /// True if all parsed tokens formed valid JS syntax (no `Invalid` tokens
    /// and no unclosed quotes/delimiters in the active statement prefix).
    pub valid_syntax: bool,
    /// Any syntactically valid call expression (`fn(...)`, `fn\`...\``, `new Fn(...)`, `import(...)`).
    pub has_call: bool,
    /// Call to a known JS/DOM execution sink, computed member call (`w['al'+'ert'](1)`),
    /// or IIFE (`(function(){})()` / `(()=>...)()`).
    pub has_high_call: bool,
    /// Assignment to a DOM/location/event-handler sink (`location=...`, `document.cookie=...`, `onerror=...`).
    pub has_sink_assign: bool,
    /// `throw` paired with a handler assignment (`throw onerror=alert,1`).
    pub has_throw_handler: bool,
    /// `return <truthy-or-expr>` statement (MongoDB `$where` breakout).
    pub has_return_truthy: bool,
    /// `this.<prop>` or `this['<prop>']` member access (MongoDB `$where`).
    pub has_this_access: bool,
    /// `db.<collection>.<method>(...)` MongoDB shell/JS call.
    pub has_mongo_db_call: bool,
    /// Logical operator (`&&`/`||`) followed by a constant/self comparison (`1==1`, `'a'=='a'`, `true`).
    pub has_logical_tautology: bool,
    /// Bare `sleep(...)` call (MongoDB `$where` timing injection; excludes method calls like `dbms_session.sleep`).
    pub has_mongo_sleep: bool,
    /// `redis.call(...)` / `redis.pcall(...)` Lua/JS-syntax invocation.
    pub has_redis_call: bool,
    /// True if byte, token, statement, or nesting budget was exhausted (#158).
    pub over_budget: bool,
}

impl JsAnalysis {
    /// Whether the parsed JS contains an executable XSS construct.
    pub fn is_xss_executable(&self) -> bool {
        self.has_call || self.has_sink_assign || self.has_throw_handler
    }

    /// Whether the parsed JS contains a high-confidence XSS construct suitable
    /// for a breakout context (stricter than inside `<script>` / `on*=`).
    pub fn is_breakout_executable(&self) -> bool {
        self.valid_syntax && (self.has_high_call || self.has_sink_assign || self.has_throw_handler)
    }
}

/// Extract a clean statement tail slice when JS lexing/parsing ran out of budget:
/// prefers the slice after the last `*/` in the trailing 4 KiB (handles `/*17K*/alert(1)`),
/// otherwise walks backwards from EOF across up to 16 `;`/`\n` statements (max 1 KiB,
/// handles `1;1;...520x...alert(1)`).
fn js_tail_window(src: &[u8]) -> &[u8] {
    let tail4k = &src[src.len().saturating_sub(4096)..];
    if let Some(end_cmt) = rfind(tail4k, b"*/") {
        let after = &tail4k[end_cmt + 2..];
        if !after.trim_ascii().is_empty() {
            return after;
        }
    }
    let min_start = src.len().saturating_sub(1024);
    let mut seps = 0usize;
    let mut pos = src.len();
    while pos > min_start {
        pos -= 1;
        if matches!(src[pos], b';' | b'\n' | b',') {
            seps += 1;
            if seps >= 16 {
                return &src[pos + 1..];
            }
        }
    }
    &src[min_start..]
}

/// Extract a middle slice past `MAX_JS_BYTES` when a script is sandwiched
/// between long comments (`/*17K*/alert(1)/*17K*/`), starting after the first
/// `*/` past `MAX_JS_BYTES` (bounded to 4 KiB).
fn js_middle_comment_window(src: &[u8]) -> Option<&[u8]> {
    if src.len() <= MAX_JS_BYTES + 4096 {
        return None;
    }
    let search_start = MAX_JS_BYTES.saturating_sub(1);
    let mid = &src[search_start..src.len() - 4096];
    let rel = find(mid, b"*/")?;
    let start = search_start + rel + 2;
    let end = (start + 4096).min(src.len());
    let slice = &src[start..end];
    (!slice.trim_ascii().is_empty()).then_some(slice)
}

/// Analyse a JavaScript body (`<script>`, `on*=` handler, or `javascript:` URI).
/// When the head hits byte/token/statement budgets, also inspects the tail (and
/// comment-sandwiched middle) window so comment/statement padding never hides
/// an executable sink, while keeping `over_budget = true` (#158).
pub(crate) fn analyze_script(src: &[u8]) -> JsAnalysis {
    let (tokens, lex_over) = lex(src, None);
    let mut out = JsParser::new(src, &tokens, false).run();
    out.over_budget |= lex_over;
    if out.over_budget && !out.is_xss_executable() {
        for win in [Some(js_tail_window(src)), js_middle_comment_window(src)]
            .into_iter()
            .flatten()
        {
            let (tt, _) = lex(win, None);
            let tout = JsParser::new(win, &tt, false).run();
            out.has_call |= tout.has_call;
            out.has_high_call |= tout.has_high_call;
            out.has_sink_assign |= tout.has_sink_assign;
            out.has_throw_handler |= tout.has_throw_handler;
            out.has_mongo_db_call |= tout.has_mongo_db_call;
            out.has_redis_call |= tout.has_redis_call;
            if out.is_xss_executable() {
                break;
            }
        }
    }
    out
}

/// Analyse a candidate JavaScript string/template breakout tail (strict syntax).
pub(crate) fn analyze_breakout(src: &[u8], host_quote: Option<u8>) -> JsAnalysis {
    let (tokens, lex_over) = lex_breakout(src, host_quote);
    let mut out = JsParser::new(src, &tokens, true).run();
    out.over_budget |= lex_over;
    if out.over_budget && !out.is_breakout_executable() {
        for win in [Some(js_tail_window(src)), js_middle_comment_window(src)]
            .into_iter()
            .flatten()
        {
            // A tail slice cut out of an over-budget parenthesized/bracketed
            // expression (e.g. `({},1,...,alert(1))`) may end with unmatched
            // closing delimiters from the head; parse in script mode when a
            // strict-breakout pass fails only on trailing closers, or trim
            // unmatched trailing `)`/`]`/`}` before strict breakout parsing.
            let win_trimmed = win.trim_ascii_end();
            let mut trimmed_end = win_trimmed.len();
            while trimmed_end > 0 && matches!(win_trimmed[trimmed_end - 1], b')' | b']' | b'}') {
                let sub = &win_trimmed[..trimmed_end];
                let (open_ch, close_ch) = match win_trimmed[trimmed_end - 1] {
                    b')' => (b'(', b')'),
                    b']' => (b'[', b']'),
                    _ => (b'{', b'}'),
                };
                let opens = sub.iter().filter(|&&b| b == open_ch).count();
                let closes = sub.iter().filter(|&&b| b == close_ch).count();
                if closes > opens {
                    trimmed_end -= 1;
                } else {
                    break;
                }
            }
            let win_eff = &win_trimmed[..trimmed_end];
            let (tt, _) = lex_breakout(win_eff, host_quote);
            let tout = JsParser::new(win_eff, &tt, true).run();
            if tout.is_breakout_executable() {
                out.valid_syntax = true;
                out.has_call |= tout.has_call;
                out.has_high_call |= tout.has_high_call;
                out.has_sink_assign |= tout.has_sink_assign;
                out.has_throw_handler |= tout.has_throw_handler;
            }
            out.has_return_truthy |= tout.has_return_truthy;
            out.has_this_access |= tout.has_this_access;
            out.has_mongo_db_call |= tout.has_mongo_db_call;
            out.has_mongo_sleep |= tout.has_mongo_sleep;
            out.has_logical_tautology |= tout.has_logical_tautology;
            out.has_redis_call |= tout.has_redis_call;
            if out.is_breakout_executable() {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A strict breakout probe stops at the first token the parse rejects,
    /// so a probe into random bytes reads up to its first syntax error, not
    /// the whole 16 KiB / 1,024-token budget (#171).
    #[test]
    fn strict_breakout_lexing_stops_at_the_first_rejected_token() {
        let mut src = b";a@".to_vec();
        src.extend(b"b;".repeat(12 * 1024));
        let (tokens, over) = lex_breakout(&src, Some(b'\''));
        assert_eq!(tokens.len(), 3, "{tokens:?}");
        assert!(!over);
        // Not lexed past the stop: the plain lexer reaches its budgets.
        let (tokens, over) = lex(&src, Some(b'\''));
        assert_eq!(tokens.len(), MAX_JS_TOKENS);
        assert!(over);
        // An unterminated string followed by another token is rejected there.
        let mut src = b";'a\n".to_vec();
        src.extend(b"b;".repeat(12 * 1024));
        assert_eq!(lex_breakout(&src, Some(b'"')).0.len(), 3);
        assert!(!analyze_breakout(&src, Some(b'"')).valid_syntax);
    }

    /// The budgets still count where lexing reaches them, and an executable
    /// breakout is the same as before.
    #[test]
    fn strict_breakout_lexing_keeps_its_budgets_and_verdicts() {
        let src = format!(";{}alert(1)//", "1;".repeat(600));
        let (_, over) = lex_breakout(src.as_bytes(), Some(b'\''));
        assert!(over, "token budget");
        assert!(analyze_breakout(src.as_bytes(), Some(b'\'')).is_breakout_executable());
        let src = format!(";/*{}*/", "x".repeat(MAX_JS_BYTES));
        assert!(lex_breakout(src.as_bytes(), None).1, "byte budget");
        // A clean stop at the host quote is not a budget, however long the
        // rest; a string running into the byte budget is.
        let src = format!(";alert(1);'a\n{}", "x".repeat(MAX_JS_BYTES));
        let (_, over) = lex_breakout(src.as_bytes(), Some(b'\''));
        assert!(!over);
        assert!(analyze_breakout(src.as_bytes(), Some(b'\'')).is_breakout_executable());
        let src = format!(";alert(1);'{}", "x".repeat(MAX_JS_BYTES));
        assert!(lex_breakout(src.as_bytes(), Some(b'\'')).1);
    }
}
