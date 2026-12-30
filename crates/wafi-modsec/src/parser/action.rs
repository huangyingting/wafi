//! Action parsing for SecRule.

use crate::error::{Error, Result};

/// An action in a SecRule.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Disruptive action (deny, block, pass, allow, redirect, drop).
    Disruptive(DisruptiveAction),
    /// Flow control action (chain, skip, skipAfter).
    Flow(FlowAction),
    /// Metadata action (id, phase, severity, msg, tag, etc.).
    Metadata(MetadataAction),
    /// Data action (setvar, capture, etc.).
    Data(DataAction),
    /// Logging action (log, nolog, auditlog, etc.).
    Logging(LoggingAction),
    /// Control action (ctl).
    Control(ControlAction),
    /// Transformation (t:xxx).
    Transformation(String),
}

/// Disruptive actions.
#[derive(Debug, Clone, PartialEq)]
pub enum DisruptiveAction {
    /// Deny the request (return status).
    Deny,
    /// Block the request.
    Block,
    /// Pass (continue processing).
    Pass,
    /// Allow (stop processing, allow request).
    Allow,
    /// Allow current phase.
    AllowPhase,
    /// Allow current request.
    AllowRequest,
    /// Redirect to URL.
    Redirect(String),
    /// Drop connection.
    Drop,
}

/// Flow control actions.
#[derive(Debug, Clone, PartialEq)]
pub enum FlowAction {
    /// Chain to next rule.
    Chain,
    /// Skip N rules.
    Skip(u32),
    /// Skip to marker.
    SkipAfter(String),
    /// Run operator on each value separately.
    MultiMatch,
}

/// Metadata actions.
#[derive(Debug, Clone, PartialEq)]
pub enum MetadataAction {
    /// Rule ID.
    Id(u64),
    /// Processing phase.
    Phase(u8),
    /// Severity level.
    Severity(u8),
    /// Message.
    Msg(String),
    /// Tag.
    Tag(String),
    /// Revision.
    Rev(String),
    /// Version.
    Ver(String),
    /// Maturity level.
    Maturity(u8),
    /// Accuracy level.
    Accuracy(u8),
    /// Log data.
    LogData(String),
    /// HTTP status code.
    Status(u16),
}

/// Data actions.
#[derive(Debug, Clone, PartialEq)]
pub enum DataAction {
    /// Set variable.
    SetVar(SetVarSpec),
    /// Capture regex groups.
    Capture,
    /// Initialize collection.
    InitCol {
        /// Collection to initialise (`ip`, `session`, `user`, ...).
        collection: String,
        /// Key the collection is keyed on for this transaction.
        key: String,
    },
    /// Set UID.
    SetUid(String),
    /// Set SID.
    SetSid(String),
    /// Expire variable.
    ExpireVar {
        /// Variable to expire, as written in the rule (`ip.hits`).
        var: String,
        /// Seconds from now at which it expires, as written (a number or a
        /// macro, expanded when the rule matches).
        seconds: String,
    },
    /// `setrsc`: name the RESOURCE collection's record.
    SetRsc(String),
    /// Deprecate variable.
    DeprecateVar(String),
    /// Execute script.
    Exec(String),
    /// Prepend response body.
    Prepend(String),
    /// Append response body.
    Append(String),
    /// `setenv:name=value`: set `ENV:name` for this transaction (macros in
    /// the text expanded when the rule matches).
    SetEnv(String),
    /// `xmlns:prefix=uri`: bind an XML namespace prefix for XPath rules.
    Xmlns {
        /// Namespace prefix used in the rule's XPath expression.
        prefix: String,
        /// Namespace URI the prefix maps to.
        uri: String,
    },
}

/// SetVar specification.
#[derive(Debug, Clone, PartialEq)]
pub struct SetVarSpec {
    /// Collection name (e.g., "tx").
    pub collection: String,
    /// Variable key.
    pub key: String,
    /// Value to set.
    pub value: SetVarValue,
}

/// SetVar value types.
#[derive(Debug, Clone, PartialEq)]
pub enum SetVarValue {
    /// Set to string value.
    String(String),
    /// Set to integer value.
    Int(i64),
    /// Increment by amount.
    Increment(i64),
    /// Decrement by amount.
    Decrement(i64),
    /// Delete variable.
    Delete,
    /// Raw right-hand side containing `%{...}` macros, resolved at apply time.
    Macro(String),
}

/// Logging actions.
#[derive(Debug, Clone, PartialEq)]
pub enum LoggingAction {
    /// Enable logging.
    Log,
    /// Disable logging.
    NoLog,
    /// Enable audit logging.
    AuditLog,
    /// Disable audit logging.
    NoAuditLog,
    /// Sanitize matched variables.
    SanitiseMatched,
    /// Sanitize matched variables (alias).
    SanitizeMatched,
    /// Sanitize matched bytes (`first/last` bytes kept unmasked).
    SanitiseMatchedBytes(usize, usize),
    /// Sanitize argument.
    SanitiseArg(String),
    /// Sanitize request header.
    SanitiseRequestHeader(String),
    /// Sanitize response header.
    SanitiseResponseHeader(String),
}

/// Control actions.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlAction {
    /// Control directive.
    pub directive: String,
    /// Control value.
    pub value: String,
}

/// Normalize line continuations in an action string.
/// CRS rules often use backslash-newline to split long action lists across multiple lines.
fn normalize_line_continuations(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\' {
            // Check if this is a line continuation
            if chars.peek() == Some(&'\n') {
                // Skip the backslash and newline
                chars.next();
                // Skip any leading whitespace on the next line
                while chars
                    .peek()
                    .map(|c| c.is_whitespace() && *c != '\n')
                    .unwrap_or(false)
                {
                    chars.next();
                }
                continue;
            } else if chars.peek() == Some(&'\r') {
                // Handle Windows-style line endings
                chars.next();
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                // Skip any leading whitespace on the next line
                while chars
                    .peek()
                    .map(|c| c.is_whitespace() && *c != '\n')
                    .unwrap_or(false)
                {
                    chars.next();
                }
                continue;
            }
        }
        result.push(c);
    }

    result
}

/// Whether an action list (as the lexer gives it, unescaped) leaves a
/// quote open, as the list splitter below reads quotes. Rule files may
/// (`ARGS:foo\'bar` unescapes to a lone quote, which v3 loads); inline
/// virtual patches, which come from the API, may not
/// (`validate_inline_secrule`).
pub(crate) fn leaves_quote_open(input: &str) -> bool {
    let mut quote = None;
    for c in normalize_line_continuations(input).chars() {
        match quote {
            None if c == '"' || c == '\'' => quote = Some(c),
            Some(q) if c == q => quote = None,
            _ => {}
        }
    }
    quote.is_some()
}

/// Parse an action list from a string, also returning the total number of
/// accepted top-level action items (including accepted no-op actions such as
/// `proxy`, `pause`, and `xmlns` that produce no [`Action`] value).
pub(crate) fn parse_actions_counting_accepted(input: &str) -> Result<(Vec<Action>, usize)> {
    // First, normalize line continuations (backslash followed by newline and optional whitespace)
    let normalized = normalize_line_continuations(input);

    let mut actions = Vec::new();
    let mut accepted_count = 0usize;
    let chars = normalized.chars().peekable();
    let mut current = String::new();
    let mut current_has_colon = false;
    let mut current_has_non_ws_after_colon = false;
    let mut in_quotes = false;
    let mut quote_char = '"';

    for c in chars {
        match c {
            '"' | '\'' if !in_quotes => {
                // Only enter quoted-value mode when a quote starts an action's
                // value (immediately after `:` and optional spaces), so a lone
                // unescaped quote inside an unquoted value (e.g.
                // `ctl:ruleRemoveTargetById=2;ARGS:foo'bar,deny`) never
                // swallows subsequent comma-separated actions.
                if current_has_colon {
                    if !current_has_non_ws_after_colon {
                        in_quotes = true;
                        quote_char = c;
                    }
                    current_has_non_ws_after_colon = true;
                }
                current.push(c);
            }
            c if in_quotes && c == quote_char => {
                in_quotes = false;
                current.push(c);
            }
            ',' if !in_quotes => {
                if !current.trim().is_empty() {
                    accepted_count += 1;
                    actions.extend(parse_single_action(current.trim())?);
                }
                current.clear();
                current_has_colon = false;
                current_has_non_ws_after_colon = false;
            }
            _ => {
                if !in_quotes {
                    if !current_has_colon && c == ':' {
                        current_has_colon = true;
                    } else if current_has_colon && !c.is_whitespace() {
                        current_has_non_ws_after_colon = true;
                    }
                }
                current.push(c);
            }
        }
    }

    if in_quotes {
        return Err(Error::parse(
            "Unclosed quote in action list".to_string(),
            "1:1",
        ));
    }

    // Don't forget the last action
    if !current.trim().is_empty() {
        accepted_count += 1;
        actions.extend(parse_single_action(current.trim())?);
    }

    // Several `id` actions: v3 loads the rule (the last one counts).
    // Inline virtual patches, which come from the API, are held to one
    // (`validate_inline_secrule`).

    Ok((actions, accepted_count))
}

/// Parse an action list from a string.
pub fn parse_actions(input: &str) -> Result<Vec<Action>> {
    parse_actions_counting_accepted(input).map(|(actions, _)| actions)
}

/// Summary of a raw actions slice returned by [`scan_raw_actions`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawActionsSummary {
    /// Whether any top-level comma-separated item is `chain`.
    pub(crate) has_chain: bool,
    /// Whether any top-level item has a recognized ModSecurity action name
    /// other than `chain`.
    pub(crate) has_known_non_chain: bool,
    /// Whether any top-level item is an `id:` action.
    pub(crate) has_id: bool,
    /// Whether any top-level item is a `phase:` action.
    pub(crate) has_phase: bool,
    /// Whether any top-level item is a disruptive action (`deny`, `block`,
    /// `drop`, `pass`, `allow`, `redirect`, `proxy`).
    pub(crate) has_disruptive: bool,
    /// Number of non-empty top-level comma-separated items observed.
    pub(crate) item_count: usize,
}

/// Whether `name` (ASCII case-insensitive) is a recognized ModSecurity action
/// name (used by `failed_rule_declares_chain` to distinguish action lists from
/// operator operands containing `,` or `:`).
pub(crate) fn is_known_action_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "t" | "deny"
            | "block"
            | "pass"
            | "allow"
            | "drop"
            | "redirect"
            | "chain"
            | "skip"
            | "skipafter"
            | "multimatch"
            | "id"
            | "phase"
            | "severity"
            | "msg"
            | "tag"
            | "rev"
            | "ver"
            | "maturity"
            | "accuracy"
            | "logdata"
            | "status"
            | "setvar"
            | "capture"
            | "log"
            | "nolog"
            | "auditlog"
            | "noauditlog"
            | "sanitisematched"
            | "sanitizematched"
            | "sanitisematchedbytes"
            | "sanitizematchedbytes"
            | "sanitisearg"
            | "sanitizearg"
            | "sanitiserequestheader"
            | "sanitizerequestheader"
            | "sanitiseresponseheader"
            | "sanitizeresponseheader"
            | "ctl"
            | "initcol"
            | "setenv"
            | "setsid"
            | "setuid"
            | "setrsc"
            | "deprecatevar"
            | "expirevar"
            | "exec"
            | "append"
            | "prepend"
            | "proxy"
            | "pause"
            | "xmlns"
    )
}

/// Single-pass raw actions scanner used as a fallback when `parse_actions`
/// rejects a malformed or unknown-action list.
///
/// Matches `Lexer::read_quoted_string` + `parse_actions` semantics: when
/// `outer_quote.is_some()`, BOTH `\"` and `\'` unescape to bare quote
/// characters (never remaining escaped inside the decoded string). Inside a
/// single-quoted value, an interior apostrophe (`don't`, `don\'t`) followed by
/// a non-delimiter character when a later `'` exists stays inside the value
/// rather than prematurely closing it.
pub(crate) fn scan_raw_actions(raw: &str, outer_quote: Option<u8>) -> RawActionsSummary {
    let mut current = String::new();
    let mut current_has_colon = false;
    let mut current_has_non_ws_after_colon = false;
    let mut in_quotes = false;
    let mut quote_char = '"';
    let mut prev_char: Option<char> = None;
    let mut summary = RawActionsSummary::default();
    let last_sq = raw.rfind('\'');

    let peek_decoded_next = |mut rem: &str| -> Option<char> {
        loop {
            if let Some(after) = rem.strip_prefix("\\\n") {
                rem = after.trim_start_matches([' ', '\t']);
                continue;
            }
            if let Some(after) = rem.strip_prefix("\\\r\n") {
                rem = after.trim_start_matches([' ', '\t']);
                continue;
            }
            if let Some(after) = rem.strip_prefix("\\\r") {
                rem = after.trim_start_matches([' ', '\t']);
                continue;
            }
            break;
        }
        let mut it = rem.chars();
        let c = it.next()?;
        if c == '\\' && outer_quote.is_some() {
            return match it.next() {
                Some('\\') => Some('\\'),
                Some(q @ ('"' | '\'')) => Some(q),
                Some('n') => Some('\n'),
                Some('t') => Some('\t'),
                Some('r') => Some('\r'),
                _ => Some('\\'),
            };
        }
        Some(c)
    };

    // Precompute unescaped `'` / `"` positions and whether each one is a plain
    // closing quote (not an `action:'` value opener, not a mid-word apostrophe,
    // not inside a `known_action:` unquoted value, and followed by a clean
    // delimiter), plus positions of `:` belonging to known action names.
    // All in a single O(N) pass so escaped inner quotes before clean delimiters
    // make a strictly local decision without global parity inversion.
    let mut unescaped_sq: Vec<(usize, bool)> = Vec::new();
    let mut unescaped_dq: Vec<(usize, bool)> = Vec::new();
    let mut known_colon_positions: Vec<usize> = Vec::new();
    if outer_quote.is_some() {
        let mut item_name = String::new();
        let mut item_has_colon = false;
        let mut item_known_colon = false;
        let mut after_colon_ws_only = false;
        let mut prev_scan: Option<char> = None;

        let mut pre_feed = |c: char, was_escaped: bool, raw_pos: usize| {
            if c == ',' {
                item_name.clear();
                item_has_colon = false;
                item_known_colon = false;
                after_colon_ws_only = false;
                prev_scan = Some(c);
                return;
            }
            if c == ':' && !item_has_colon {
                item_has_colon = true;
                item_known_colon = is_known_action_name(item_name.trim());
                if item_known_colon {
                    known_colon_positions.push(raw_pos);
                }
                after_colon_ws_only = true;
                prev_scan = Some(c);
                return;
            }
            if !was_escaped && matches!(c, '\'' | '"') {
                let is_opener = item_has_colon && after_colon_ws_only;
                let after_next = peek_decoded_next(&raw[raw_pos + 1..]);
                let is_clean_after = after_next.is_none_or(|n| {
                    super::lexer::is_line_terminator(n)
                        || n.is_whitespace()
                        || matches!(n, ',' | '#')
                });
                let is_mid_word = c == '\''
                    && prev_scan.is_some_and(|p| p.is_ascii_alphanumeric())
                    && after_next.is_some_and(|n| n.is_ascii_alphanumeric());
                let is_plain_closer =
                    !is_opener && !is_mid_word && !item_known_colon && is_clean_after;
                if c == '\'' {
                    unescaped_sq.push((raw_pos, is_plain_closer));
                } else {
                    unescaped_dq.push((raw_pos, is_plain_closer));
                }
            }
            if !item_has_colon {
                item_name.push(c);
            } else if !c.is_whitespace() {
                after_colon_ws_only = false;
            }
            prev_scan = Some(c);
        };

        let mut scan = raw.char_indices().peekable();
        while let Some((idx, c)) = scan.next() {
            if c == '\\' {
                match scan.next() {
                    Some((_, '\n')) => {
                        while matches!(scan.peek(), Some((_, ' ' | '\t'))) {
                            scan.next();
                        }
                    }
                    Some((_, '\r')) => {
                        if matches!(scan.peek(), Some((_, '\n'))) {
                            scan.next();
                        }
                        while matches!(scan.peek(), Some((_, ' ' | '\t'))) {
                            scan.next();
                        }
                    }
                    Some((nidx, '\\')) => pre_feed('\\', true, nidx),
                    Some((nidx, q @ ('"' | '\''))) => pre_feed(q, true, nidx),
                    Some((nidx, 'n')) => pre_feed('\n', true, nidx),
                    Some((nidx, 't')) => pre_feed('\t', true, nidx),
                    Some((nidx, 'r')) => pre_feed('\r', true, nidx),
                    Some((nidx, other)) => {
                        pre_feed('\\', false, idx);
                        pre_feed(other, false, nidx);
                    }
                    None => pre_feed('\\', false, idx),
                }
                continue;
            }
            pre_feed(c, false, idx);
        }
    }
    let mut sq_cursor = 0usize;
    let mut dq_cursor = 0usize;

    let mut record_item = |item: &str| {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return;
        }
        summary.item_count += 1;
        let name = trimmed.split(':').next().unwrap_or("").trim();
        if name.eq_ignore_ascii_case("chain") {
            summary.has_chain = true;
        } else if is_known_action_name(name) {
            summary.has_known_non_chain = true;
            if name.eq_ignore_ascii_case("id") {
                summary.has_id = true;
            } else if name.eq_ignore_ascii_case("phase") {
                summary.has_phase = true;
            } else if name.eq_ignore_ascii_case("deny")
                || name.eq_ignore_ascii_case("block")
                || name.eq_ignore_ascii_case("drop")
                || name.eq_ignore_ascii_case("pass")
                || name.eq_ignore_ascii_case("allow")
                || name.eq_ignore_ascii_case("redirect")
                || name.eq_ignore_ascii_case("proxy")
            {
                summary.has_disruptive = true;
            }
        }
    };

    let mut feed = |c: char, was_escaped: bool, raw_pos: usize, raw_end: usize| {
        if in_quotes {
            if c == quote_char {
                let next_is_local_plain_closer =
                    |table: &[(usize, bool)], cursor: &mut usize| -> bool {
                        while *cursor < table.len() && table[*cursor].0 < raw_end {
                            *cursor += 1;
                        }
                        let Some(&(qpos, is_plain_closer)) = table.get(*cursor) else {
                            return false;
                        };
                        if !is_plain_closer {
                            return false;
                        }
                        let k = known_colon_positions.partition_point(|&p| p < raw_end);
                        known_colon_positions.get(k).is_none_or(|&p| p >= qpos)
                    };
                let mut escaped_inner_continues = || -> bool {
                    if !(was_escaped && outer_quote.is_some_and(|oq| oq != quote_char as u8)) {
                        return false;
                    }
                    if quote_char == '\'' {
                        next_is_local_plain_closer(&unescaped_sq, &mut sq_cursor)
                    } else {
                        next_is_local_plain_closer(&unescaped_dq, &mut dq_cursor)
                    }
                };
                let keep_open = if quote_char == '\'' && last_sq.is_some_and(|p| p > raw_pos) {
                    let after_next = peek_decoded_next(&raw[raw_end..]);
                    let is_clean_delim = after_next.is_none_or(|n| {
                        super::lexer::is_line_terminator(n)
                            || n.is_whitespace()
                            || matches!(n, ',' | '#')
                    });
                    if !is_clean_delim
                        && (was_escaped
                            || prev_char == Some('\\')
                            || (prev_char.is_some_and(|p| p.is_ascii_alphanumeric())
                                && after_next.is_some_and(|n| n.is_ascii_alphanumeric())))
                    {
                        true
                    } else {
                        escaped_inner_continues()
                    }
                } else {
                    escaped_inner_continues()
                };
                if !keep_open {
                    in_quotes = false;
                }
            }
            current.push(c);
            prev_char = Some(c);
            return;
        }
        match c {
            '"' | '\'' => {
                let starts_quoted_value = current_has_colon && !current_has_non_ws_after_colon;
                if starts_quoted_value {
                    in_quotes = true;
                    quote_char = c;
                }
                if current_has_colon {
                    current_has_non_ws_after_colon = true;
                }
                current.push(c);
            }
            ',' => {
                record_item(&current);
                current.clear();
                current_has_colon = false;
                current_has_non_ws_after_colon = false;
            }
            ':' => {
                if !current_has_colon {
                    current_has_colon = true;
                } else {
                    current_has_non_ws_after_colon = true;
                }
                current.push(c);
            }
            _ => {
                if current_has_colon && !c.is_whitespace() {
                    current_has_non_ws_after_colon = true;
                }
                current.push(c);
            }
        }
        prev_char = Some(c);
    };

    let mut chars = raw.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        let end = idx + c.len_utf8();
        if c == '\\' {
            if outer_quote.is_some() {
                match chars.next() {
                    Some((_, '\n')) => {
                        while matches!(chars.peek(), Some((_, ' ' | '\t'))) {
                            chars.next();
                        }
                    }
                    Some((_, '\r')) => {
                        if matches!(chars.peek(), Some((_, '\n'))) {
                            chars.next();
                        }
                        while matches!(chars.peek(), Some((_, ' ' | '\t'))) {
                            chars.next();
                        }
                    }
                    Some((nidx, '\\')) => feed('\\', true, nidx, nidx + 1),
                    Some((nidx, q @ ('"' | '\''))) => {
                        // `Lexer::read_quoted_string` unescapes BOTH `\"` and
                        // `\'` to bare quotes regardless of `outer_quote`.
                        feed(q, true, nidx, nidx + 1);
                    }
                    Some((nidx, 'n')) => feed('\n', true, nidx, nidx + 1),
                    Some((nidx, 't')) => feed('\t', true, nidx, nidx + 1),
                    Some((nidx, 'r')) => feed('\r', true, nidx, nidx + 1),
                    Some((nidx, other)) => {
                        feed('\\', false, idx, end);
                        feed(other, false, nidx, nidx + other.len_utf8());
                    }
                    None => feed('\\', false, idx, end),
                }
            } else {
                // Unquoted actions token: `Lexer::read_word` and `parse_actions`
                // only strip `\<LF>` / `\<CRLF>` continuations and keep every
                // other `\` literal, so `msg:'a\',chain` closes at `'`.
                match chars.peek().copied() {
                    Some((_, '\n')) => {
                        chars.next();
                        while matches!(chars.peek(), Some((_, ' ' | '\t'))) {
                            chars.next();
                        }
                    }
                    Some((_, '\r')) => {
                        let mut ahead = chars.clone();
                        ahead.next();
                        if matches!(ahead.peek(), Some((_, '\n'))) {
                            chars.next();
                            chars.next();
                            while matches!(chars.peek(), Some((_, ' ' | '\t'))) {
                                chars.next();
                            }
                        } else {
                            feed('\\', false, idx, end);
                        }
                    }
                    _ => feed('\\', false, idx, end),
                }
            }
            continue;
        }
        feed(c, false, idx, end);
    }

    if !in_quotes {
        record_item(&current);
    }
    summary
}

/// Parse a single action.
///
/// An action that is accepted but not executed is warned about. `proxy`,
/// `pause` and `xmlns`, which no [`Action`] represents, yield `None`.
fn parse_single_action(input: &str) -> Result<Option<Action>> {
    let input = input.trim();
    let name = input
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let action = match name.as_str() {
        "xmlns" => {
            let (prefix, uri) = check_xmlns(input.split_once(':').map_or("", |(_, v)| v))?;
            Some(Action::Data(DataAction::Xmlns { prefix, uri }))
        }
        "proxy" | "pause" => None,
        _ => Some(parse_action(input)?),
    };
    if let Some(name) = match &action {
        None => Some(name.as_str()),
        Some(Action::Data(DataAction::DeprecateVar(_))) => Some("deprecatevar"),
        Some(Action::Data(DataAction::Exec(_))) => Some("exec"),
        Some(Action::Data(DataAction::Append(_))) => Some("append"),
        Some(Action::Data(DataAction::Prepend(_))) => Some("prepend"),
        Some(_) => None,
    } {
        tracing::warn!(
            action = name,
            "action is not supported and is not executed; the rule was loaded"
        );
    }
    Ok(action)
}

/// An `xmlns:prefix=href` value as v3 checks it at load (`XmlNS::init`): a
/// name, `=`, and an `http://` href, quoted or not.
fn check_xmlns(value: &str) -> Result<(String, String)> {
    let error = |message: &str| Err(Error::parse(message.to_string(), "1:1"));
    let value = single_quoted(value.trim());
    let Some((scope, href)) = value.split_once('=') else {
        return error("XMLS: Bad format, missing equals sign.");
    };
    if scope.is_empty() || href.is_empty() {
        return error("XMLS: XMLNS is invalid. Expecting a name=value format.");
    }
    let href = match href.strip_prefix('\'') {
        Some(inner) if href.len() > 3 => inner
            .char_indices()
            .last()
            .map_or(inner, |(end, _)| &inner[..end]),
        _ => href,
    };
    if !href.starts_with("http://") {
        return Err(Error::parse(
            format!("XMLS: Missing xmlns href for prefix: `{href}'."),
            "1:1",
        ));
    }
    Ok((scope.to_string(), href.to_string()))
}

/// `s` without one pair of single quotes around it.
fn single_quoted(s: &str) -> &str {
    s.strip_prefix('\'')
        .and_then(|inner| inner.strip_suffix('\''))
        .unwrap_or(s)
}

fn parse_action(input: &str) -> Result<Action> {
    let input = input.trim();

    // Check for transformation (t:xxx)
    if let Some(name) = input.strip_prefix("t:") {
        return Ok(Action::Transformation(name.trim().to_string()));
    }

    // Split on : for actions with arguments. Blanks around the name and the
    // value are dropped, as Coraza drops them (`appendRuleAction`): `id: 2`
    // is `id:2` (v3's scanner refuses the blank; loading it costs nothing).
    let (name, argument) = if let Some(pos) = input.find(':') {
        let name = input[..pos].trim();
        let arg = input[pos + 1..].trim();
        (name.to_ascii_lowercase(), Some(arg.to_string()))
    } else {
        (input.to_ascii_lowercase(), None)
    };

    match name.as_str() {
        // Disruptive actions
        "deny" => Ok(Action::Disruptive(DisruptiveAction::Deny)),
        "block" => Ok(Action::Disruptive(DisruptiveAction::Block)),
        "pass" => Ok(Action::Disruptive(DisruptiveAction::Pass)),
        // ModSecurity v3 reads the scope regardless of case and refuses any
        // other (src/actions/disruptive/allow.cc:34-47).
        "allow" => Ok(Action::Disruptive(
            match argument.as_deref().map(str::to_ascii_lowercase).as_deref() {
                None | Some("") => DisruptiveAction::Allow,
                Some("phase") => DisruptiveAction::AllowPhase,
                Some("request") => DisruptiveAction::AllowRequest,
                Some(_) => {
                    return Err(Error::InvalidActionArgument {
                        action: "allow".to_string(),
                        message: format!(
                            "scope must be phase or request, not '{}'",
                            argument.unwrap_or_default()
                        ),
                    })
                }
            },
        )),
        "drop" => Ok(Action::Disruptive(DisruptiveAction::Drop)),
        "redirect" => {
            let url = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: "redirect".to_string(),
                message: "missing URL".to_string(),
            })?;
            // `redirect:'http://...'` is the URL without its quotes, as v3
            // reads it.
            Ok(Action::Disruptive(DisruptiveAction::Redirect(
                single_quoted(&url).to_string(),
            )))
        }

        // Flow actions
        "chain" => Ok(Action::Flow(FlowAction::Chain)),
        "skip" => {
            let count: u32 = argument
                .as_ref()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "skip".to_string(),
                    message: "invalid count".to_string(),
                })?;
            Ok(Action::Flow(FlowAction::Skip(count)))
        }
        "skipafter" => {
            let marker = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: "skipAfter".to_string(),
                message: "missing marker name".to_string(),
            })?;
            Ok(Action::Flow(FlowAction::SkipAfter(marker)))
        }

        // Metadata actions
        "id" => {
            let id: u64 = argument
                .as_ref()
                .and_then(|s| {
                    let numeric = if let Some(inner) = s.strip_prefix('\'') {
                        inner.strip_suffix('\'')?
                    } else if let Some(inner) = s.strip_prefix('"') {
                        inner.strip_suffix('"')?
                    } else {
                        s.as_str()
                    };
                    numeric.parse().ok()
                })
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "id".to_string(),
                    message: "invalid ID".to_string(),
                })?;
            Ok(Action::Metadata(MetadataAction::Id(id)))
        }
        "phase" => {
            // As v3's `Phase::init` (actions/phase.cc): a number as `stoi`
            // reads it, else the names `request`, `response` and `logging`
            // (phases 2, 4 and 5), in any case.
            let phase: u8 = argument
                .as_ref()
                .and_then(|s| {
                    let s = s.trim_matches(|c| c == '\'' || c == '"');
                    match crate::operators::stoi(s) {
                        Some(n) => u8::try_from(n).ok(),
                        None => match s.to_ascii_lowercase().as_str() {
                            "request" => Some(2),
                            "response" => Some(4),
                            "logging" => Some(5),
                            _ => None,
                        },
                    }
                })
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "phase".to_string(),
                    message: "invalid phase".to_string(),
                })?;
            Ok(Action::Metadata(MetadataAction::Phase(phase)))
        }
        "severity" => {
            let sev: u8 = argument
                .as_ref()
                .map(|s| s.trim_matches(|c| c == '\'' || c == '"'))
                .and_then(parse_severity)
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "severity".to_string(),
                    message: "invalid severity".to_string(),
                })?;
            Ok(Action::Metadata(MetadataAction::Severity(sev)))
        }
        "msg" => {
            let msg = argument.unwrap_or_default();
            // Remove surrounding quotes if present
            let msg = msg.trim_matches(|c| c == '\'' || c == '"');
            Ok(Action::Metadata(MetadataAction::Msg(msg.to_string())))
        }
        "tag" => {
            let tag = argument.unwrap_or_default();
            let tag = tag.trim_matches(|c| c == '\'' || c == '"');
            Ok(Action::Metadata(MetadataAction::Tag(tag.to_string())))
        }
        "rev" => {
            let rev = argument.unwrap_or_default();
            let rev = rev.trim_matches(|c| c == '\'' || c == '"');
            Ok(Action::Metadata(MetadataAction::Rev(rev.to_string())))
        }
        "ver" => {
            let ver = argument.unwrap_or_default();
            let ver = ver.trim_matches(|c| c == '\'' || c == '"');
            Ok(Action::Metadata(MetadataAction::Ver(ver.to_string())))
        }
        "maturity" => {
            // v3 takes `maturity:'9'` (CRS 3 wrote it so), as `accuracy`.
            let mat: u8 = argument
                .as_ref()
                .and_then(|s| single_quoted(s).parse().ok())
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "maturity".to_string(),
                    message: "invalid maturity".to_string(),
                })?;
            Ok(Action::Metadata(MetadataAction::Maturity(mat)))
        }
        "accuracy" => {
            let acc: u8 = argument
                .as_ref()
                .and_then(|s| single_quoted(s).parse().ok())
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "accuracy".to_string(),
                    message: "invalid accuracy".to_string(),
                })?;
            Ok(Action::Metadata(MetadataAction::Accuracy(acc)))
        }
        "logdata" => {
            let data = argument.unwrap_or_default();
            let data = data.trim_matches(|c| c == '\'' || c == '"');
            Ok(Action::Metadata(MetadataAction::LogData(data.to_string())))
        }
        "status" => {
            let status: u16 = argument
                .as_ref()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::InvalidActionArgument {
                    action: "status".to_string(),
                    message: "invalid status code".to_string(),
                })?;
            Ok(Action::Metadata(MetadataAction::Status(status)))
        }

        // Data actions
        "setvar" => {
            let spec = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: "setvar".to_string(),
                message: "missing variable specification".to_string(),
            })?;
            let setvar = parse_setvar(&spec)?;
            Ok(Action::Data(DataAction::SetVar(setvar)))
        }
        "capture" => Ok(Action::Data(DataAction::Capture)),

        // Logging actions
        "log" => Ok(Action::Logging(LoggingAction::Log)),
        "nolog" => Ok(Action::Logging(LoggingAction::NoLog)),
        "auditlog" => Ok(Action::Logging(LoggingAction::AuditLog)),
        "noauditlog" => Ok(Action::Logging(LoggingAction::NoAuditLog)),
        "sanitisematched" | "sanitizematched" => {
            Ok(Action::Logging(LoggingAction::SanitiseMatched))
        }
        "sanitisematchedbytes" | "sanitizematchedbytes" => {
            let (first, last) =
                match argument.as_deref() {
                    None | Some("") => (0, 0),
                    Some(spec) => {
                        let spec = single_quoted(spec.trim());
                        let Some((a, b)) = spec.split_once('/') else {
                            return Err(Error::InvalidActionArgument {
                                action: name.to_string(),
                                message: format!("expected first/last byte counts, got '{spec}'"),
                            });
                        };
                        let first = a.trim().parse::<usize>().map_err(|_| {
                            Error::InvalidActionArgument {
                                action: name.to_string(),
                                message: format!("invalid byte count '{a}'"),
                            }
                        })?;
                        let last = b.trim().parse::<usize>().map_err(|_| {
                            Error::InvalidActionArgument {
                                action: name.to_string(),
                                message: format!("invalid byte count '{b}'"),
                            }
                        })?;
                        (first, last)
                    }
                };
            Ok(Action::Logging(LoggingAction::SanitiseMatchedBytes(
                first, last,
            )))
        }
        "sanitisearg" | "sanitizearg" => {
            let arg = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: name.to_string(),
                message: "missing argument name".to_string(),
            })?;
            Ok(Action::Logging(LoggingAction::SanitiseArg(
                single_quoted(arg.trim()).to_string(),
            )))
        }
        "sanitiserequestheader" | "sanitizerequestheader" => {
            let header = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: name.to_string(),
                message: "missing request header name".to_string(),
            })?;
            Ok(Action::Logging(LoggingAction::SanitiseRequestHeader(
                single_quoted(header.trim()).to_string(),
            )))
        }
        "sanitiseresponseheader" | "sanitizeresponseheader" => {
            let header = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: name.to_string(),
                message: "missing response header name".to_string(),
            })?;
            Ok(Action::Logging(LoggingAction::SanitiseResponseHeader(
                single_quoted(header.trim()).to_string(),
            )))
        }

        // Control actions
        "ctl" => {
            let spec = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: "ctl".to_string(),
                message: "missing control specification".to_string(),
            })?;
            let (directive, value) = if let Some(pos) = spec.find('=') {
                (spec[..pos].to_string(), spec[pos + 1..].to_string())
            } else {
                (spec, String::new())
            };
            Ok(Action::Control(ControlAction { directive, value }))
        }

        // initcol:collection=key - initialize a persistent collection
        "initcol" => {
            let spec = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: "initcol".to_string(),
                message: "missing collection specification".to_string(),
            })?;
            let spec = single_quoted(&spec).to_string();
            let (collection, key) = if let Some(pos) = spec.find('=') {
                (spec[..pos].to_string(), spec[pos + 1..].to_string())
            } else {
                (spec, String::new())
            };
            Ok(Action::Data(DataAction::InitCol { collection, key }))
        }

        "setenv" => {
            let text = argument.ok_or_else(|| Error::InvalidActionArgument {
                action: "setenv".to_string(),
                message: "missing name=value".to_string(),
            })?;
            Ok(Action::Data(DataAction::SetEnv(
                single_quoted(&text).to_string(),
            )))
        }

        // setsid/setuid - set session/user ID (acknowledged, not executed)
        "setsid" => Ok(Action::Data(DataAction::SetSid(
            single_quoted(&argument.unwrap_or_default()).to_string(),
        ))),
        "setuid" => Ok(Action::Data(DataAction::SetUid(
            single_quoted(&argument.unwrap_or_default()).to_string(),
        ))),
        "setrsc" => Ok(Action::Data(DataAction::SetRsc(
            single_quoted(&argument.unwrap_or_default()).to_string(),
        ))),

        // deprecatevar - deprecated variable handling (acknowledged)
        "deprecatevar" => Ok(Action::Data(DataAction::DeprecateVar(
            argument.unwrap_or_default(),
        ))),

        // expirevar - set variable expiration
        "expirevar" => {
            let spec = argument.unwrap_or_default();
            let spec = single_quoted(&spec);
            let (var, seconds) = spec.split_once('=').unwrap_or((spec, "0"));
            Ok(Action::Data(DataAction::ExpireVar {
                var: var.to_string(),
                seconds: seconds.to_string(),
            }))
        }

        // multimatch - run operator multiple times for each value
        "multimatch" => Ok(Action::Flow(FlowAction::MultiMatch)),

        // exec - execute an external script (acknowledged but not executed)
        "exec" => Ok(Action::Data(DataAction::Exec(argument.unwrap_or_default()))),

        // append/prepend - append/prepend to response body (acknowledged)
        "append" => Ok(Action::Data(DataAction::Append(
            argument.unwrap_or_default(),
        ))),
        "prepend" => Ok(Action::Data(DataAction::Prepend(
            argument.unwrap_or_default(),
        ))),

        _ => Err(Error::UnknownAction {
            name: name.to_string(),
        }),
    }
}

/// Parse a setvar specification.
fn parse_setvar(input: &str) -> Result<SetVarSpec> {
    let input = input.trim();
    // CRS writes setvar specs in quoted form, e.g. setvar:'tx.score=+5'.
    // Strip a matching pair of surrounding quotes so the value parses correctly.
    let input = if input.len() >= 2
        && ((input.starts_with('\'') && input.ends_with('\''))
            || (input.starts_with('"') && input.ends_with('"')))
    {
        &input[1..input.len() - 1]
    } else {
        input
    };

    // Check for delete (!var)
    if let Some(var) = input.strip_prefix('!') {
        let (collection, key) = parse_var_name(var)?;
        return Ok(SetVarSpec {
            collection,
            key,
            value: SetVarValue::Delete,
        });
    }

    // Split on = for assignment
    let (var, value_str) = if let Some(pos) = input.find('=') {
        (&input[..pos], Some(&input[pos + 1..]))
    } else {
        (input, None)
    };

    let (collection, key) = parse_var_name(var)?;

    let value = if let Some(val) = value_str {
        if val.contains("%{") {
            // Contains a macro (e.g. +%{tx.critical_anomaly_score}); defer the
            // sign/value interpretation until the macro is expanded at apply time.
            SetVarValue::Macro(val.to_string())
        } else if let Some(rest) = val.strip_prefix('+') {
            // Increment
            let amount: i64 = rest.parse().unwrap_or(1);
            SetVarValue::Increment(amount)
        } else if let Some(rest) = val.strip_prefix('-') {
            // Decrement
            let amount: i64 = rest.parse().unwrap_or(1);
            SetVarValue::Decrement(amount)
        } else if let Some(n) = val.parse::<i64>().ok().filter(|n| n.to_string() == val) {
            SetVarValue::Int(n)
        } else {
            SetVarValue::String(val.to_string())
        }
    } else {
        SetVarValue::String("1".to_string())
    };

    Ok(SetVarSpec {
        collection,
        key,
        value,
    })
}

/// Parse a variable name into collection and key.
fn parse_var_name(input: &str) -> Result<(String, String)> {
    if let Some(pos) = input.find('.') {
        Ok((
            input[..pos].to_ascii_lowercase(),
            input[pos + 1..].to_string(),
        ))
    } else {
        // Default to tx collection
        Ok(("tx".to_string(), input.to_string()))
    }
}

/// Parse severity from string or number.
fn parse_severity(s: &str) -> Option<u8> {
    // Try numeric first
    if let Ok(n) = s.parse::<u8>() {
        return Some(n);
    }

    // Try named severities
    match s.to_ascii_lowercase().as_str() {
        "emergency" => Some(0),
        "alert" => Some(1),
        "critical" => Some(2),
        "error" => Some(3),
        "warning" => Some(4),
        "notice" => Some(5),
        "info" => Some(6),
        "debug" => Some(7),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_actions() {
        let actions = parse_actions("id:1,deny,status:403").unwrap();
        assert_eq!(actions.len(), 3);
    }

    #[test]
    fn test_parse_action_with_msg() {
        let actions = parse_actions("id:1,msg:'Hello world',deny").unwrap();
        assert_eq!(actions.len(), 3);
    }

    #[test]
    fn test_parse_setvar() {
        let actions = parse_actions("setvar:tx.score=+5").unwrap();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            Action::Data(DataAction::SetVar(spec)) => {
                assert_eq!(spec.collection, "tx");
                assert_eq!(spec.key, "score");
                assert!(matches!(spec.value, SetVarValue::Increment(5)));
            }
            _ => panic!("expected SetVar"),
        }
    }

    #[test]
    fn test_parse_setvar_quoted_increment() {
        // CRS form: setvar:'tx.anomaly_score=+5' must increment by 5, not 1.
        let actions = parse_actions("setvar:'tx.anomaly_score=+5'").unwrap();
        match &actions[0] {
            Action::Data(DataAction::SetVar(spec)) => {
                assert_eq!(spec.key, "anomaly_score");
                assert!(
                    matches!(spec.value, SetVarValue::Increment(5)),
                    "expected Increment(5), got {:?}",
                    spec.value
                );
            }
            _ => panic!("expected SetVar"),
        }
    }

    #[test]
    fn test_parse_setvar_quoted_set() {
        let actions = parse_actions("setvar:'tx.anomaly_score=7'").unwrap();
        match &actions[0] {
            Action::Data(DataAction::SetVar(spec)) => {
                assert_eq!(spec.key, "anomaly_score");
                assert!(
                    matches!(spec.value, SetVarValue::Int(7)),
                    "expected Int(7), got {:?}",
                    spec.value
                );
            }
            _ => panic!("expected SetVar"),
        }
    }

    #[test]
    fn test_parse_chain() {
        let actions = parse_actions("id:1,phase:2,chain").unwrap();
        assert!(actions
            .iter()
            .any(|a| matches!(a, Action::Flow(FlowAction::Chain))));
    }

    #[test]
    fn test_parse_transformation() {
        let actions = parse_actions("id:1,t:lowercase,t:urlDecode").unwrap();
        let transforms: Vec<_> = actions
            .iter()
            .filter(|a| matches!(a, Action::Transformation(_)))
            .collect();
        assert_eq!(transforms.len(), 2);
    }
}
