//! `wafi_common::yaml::to_json` against `serde_yaml` 0.9.34 (read into a
//! `serde_json::Value`, as the gateway read OpenAPI descriptions): the
//! comparison tests/yaml.rs and the differential fuzz target make.
//!
//! Deliberate differences (README.md): ours refuses what JSON cannot hold
//! or what it does not read (several documents, complex keys, tags other
//! than the standard ones, merge keys `<<`), and documents past its
//! limits (nesting, aliases expanded), and anchors or tags on implicit
//! keys (`&a k: v`), and repeated keys; `serde_yaml` takes those (into
//! a `serde_json::Value`, the last of repeated keys); `.inf` and `.nan`,
//! which JSON cannot hold, are strings in ours, null in `serde_yaml`. Where ours refuses and
//! `serde_yaml` does not, the document must hold one of those. Ours reads
//! YAML 1.2 where `serde_yaml` (libyaml) reads 1.1: U+0085, U+2028 and
//! U+2029 are no line breaks, and a top-level block scalar's indentation
//! indicator counts from column -1, `007` is the integer 7 (the core
//! schema), anchors may hold any character but flow indicators (`&|a`);
//! documents with those are left out. Ours refuses flow collections
//! whose lines go back to the indentation of the key they are the value
//! of (and takes control characters YAML does not allow in a stream, NUL
//! among them), which `serde_yaml` takes, and mappings of one pair inside
//! flow sequences
//! (`[a: 1]`), which it does not read. libyaml refuses some long
//! multi-line scalars as
//! "more than one document", tabs before comments, and `!!null` with no
//! value, which YAML 1.2 (and ours) take; and `[:x]`, which YAML 1.2
//! takes. In flow a `:` before a character a plain scalar may hold starts
//! one (`[&a :x]`, §7.3.3 ns-plain-first); libyaml reads it as the value
//! indicator. A line of spaces ending the input without a line break is an
//! empty line of a block scalar before it (yaml-test-suite JEF9); libyaml
//! drops it. libyaml takes a block scalar whose indicator is on the line
//! after its key or `-`, at their indentation; ours refuses it. A lone
//! `-` in a flow collection (`[-]`) starts no plain scalar in YAML 1.2
//! (yaml-test-suite G5U8): ours refuses it, libyaml reads `-`. A sign
//! before a hexadecimal or octal integer (`-0o7`), and a binary integer
//! (`0b101`), are text in YAML 1.2's core schema and ours, numbers in
//! `serde_yaml`.
//!
//! YAML 1.2 reads three more things libyaml does not: `#` right after a
//! flow indicator (`{a,#x}`) starts no comment, so ours refuses it as a
//! scalar starting with an indicator; `?` before a non-space character
//! in flow (`{?x}`) starts a plain scalar, not an explicit key; and flow
//! mapping keys may run over lines (`{a\n b: c}`, yaml-test-suite NJ66),
//! which libyaml refuses; a double-quoted one too, its value right after
//! the `:` (`{"a\n\nb":c}`, YAML 1.2 §7.4.2, yaml-test-suite 9SA2). A stream of only `...` is
//! empty (null); a byte order mark inside a document, but in quoted
//! scalars, is refused (§5.2). libyaml refuses the first and takes the
//! second. A byte order mark starting a line of the document's prefix
//! (blank and comment lines before its content, the stream's start among
//! them; §9.1.1) is no content in YAML 1.2, but libyaml reads a `---`
//! after one at the start as text (`\u{feff}---` is the string `---` to
//! it, null to ours), its words as the first word's (`\u{feff}078`), and
//! the line after one past the start as indented by one (`\n\u{feff}a: 1\nb: 2`
//! is refused): ours must read such a stream as without the marks, and
//! the rest is compared. Marks may also start the lines after the
//! document (§9.2); libyaml reads them into what came before
//! (`f\n\u{feff}` is `f \u{feff}` to it, `f` to ours): where only such,
//! blank and comment lines follow and ours reads the same without them,
//! the rest is compared without them. Ours refuses empty
//! explicit keys (`{? , a: 1}`) and tags it does not read (`!!binary`,
//! `!!!`) by design.
//! serde_yaml numbers anchors by how many names it has seen, so after an
//! anchor is defined again, the next one defined, new or the same again,
//! takes the same number, and earlier aliases then read the last's node
//! (an alias is the latest node with its anchor before it, YAML 1.2
//! §3.2.2.2; ours reads that):
//! documents where the two values differ and the anchors collide so are
//! left out. Reported 2026-12-25 and left out until fixed: ours takes,
//! without reading them, tags on flow keys that libyaml cannot scan
//! (`{!d": 1}`).
//!
//! Fixed since (reported 2026-12-25; crates/wafi-common/tests/
//! yaml_conformance.rs has a regression test for each): Unicode white
//! space trimmed from plain scalars; a plain scalar continued after a
//! comment; block scalar lines of spaces dropped; keep chomping's extra
//! line break; an escaped line break then an empty line; spaces collapsed
//! in flow scalars; lone CRs; tabs after the indentation; signed hex
//! escapes; tagged empty nodes in flow collections; plain scalars
//! starting with an indicator taken; a line break added to a block scalar
//! ending the document without one; a second property on a node read as
//! text (`a: &x &y`), also over a line break, where a tag and an anchor
//! were refused. Fixed 2026-12-31: a byte order mark after
//! blank lines at the start read as text, and one starting a key inside a
//! document taken.

use serde_json::{Value, json};
use wafi_common::yaml;

use crate::same;

pub fn theirs(text: &str) -> Result<Value, String> {
    serde_yaml::from_str::<Value>(text).map_err(|e| e.to_string())
}

/// Ours, as serde_json holds it (through the text ours writes, which
/// reads back exactly).
pub fn ours(text: &str) -> Result<Value, String> {
    let value = yaml::to_json(text).map_err(|e| e.to_string())?;
    serde_json::from_slice(&value.to_vec()).map_err(|e| e.to_string())
}

/// Whether `text` uses something ours refuses by design (see above).
pub fn refused_by_design(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start_matches(['-', ' ']);
        (l.starts_with('&') || l.starts_with('!'))
            && l.split_once([' ', '\t']).is_some_and(|(_, rest)| {
                rest.contains(": ") || rest.contains(":\t") || rest.trim_end().ends_with(':')
            })
    }) || text.contains("\n---")
        || text.starts_with("---")
        || text.contains("? ")
        || text.contains("<<")
        || text.contains("%YAML")
        || text.contains("!<")
        || text
            .split('!')
            .skip(1)
            .any(|t| !t.starts_with('!') && !t.starts_with(' ') && !t.is_empty())
}

/// Whether `text` holds what YAML 1.1 (libyaml) and 1.2 read
/// differently (above).
pub fn yaml_1_1(text: &str) -> bool {
    let words = text.split(|c: char| c.is_whitespace() || "[]{},:-".contains(c));
    text.contains(['\u{85}', '\u{2028}', '\u{2029}'])
        || text.split(['\n', '\r']).any(|l| {
            let t = l.trim_start();
            (l.starts_with(['|', '>']) || !l.split('#').next().unwrap_or_default().contains(':'))
                && t.starts_with(['|', '>'])
                && t[1..].starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '+')
        })
        // A top-level block scalar (after a `---` or properties too): its
        // lines may start at column 0 in 1.2.
        || text
            .split(['\n', '\r'])
            .map(|l| after_properties(l.strip_prefix("---").unwrap_or(l)))
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .is_some_and(|l| l.starts_with(['|', '>']))
        || words
            .clone()
            .any(|w| {
                let w = w.strip_prefix('+').unwrap_or(w);
                w.len() > 1 && w.starts_with('0') && w.bytes().all(|b| b.is_ascii_digit())
            })
        // (Anchors split at white space and flow indicators only: `&r:2`
        // is one in 1.2, `&r` then `:2` in libyaml.)
        || text.split(|c: char| c.is_whitespace() || "[]{},".contains(c)).any(|w| {
            w.starts_with(['&', '*'])
                && !w[1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// `line` without the anchors and tags it starts with.
fn after_properties(mut line: &str) -> &str {
    loop {
        line = line.trim_start();
        if !line.starts_with(['&', '!']) {
            return line;
        }
        line = &line[line.find(char::is_whitespace).unwrap_or(line.len())..];
    }
}

/// What libyaml refuses that YAML (and ours) take, or ours refuses by
/// YAML's indentation rules (above).
pub fn libyaml_refuses(theirs: &str) -> bool {
    theirs.contains("more than one document")
        || theirs.contains("while scanning an anchor")
        || theirs.contains("while scanning an alias")
        // `!!null` with nothing after it: null, which serde_yaml refuses.
        || theirs.contains("expected null")
        // A tab before a comment, which YAML 1.2 allows.
        || theirs.contains("cannot start any token")
        || theirs.contains("tab character that violates indentation")
        // A tab after a block scalar's indentation: content in 1.2.
        || theirs.contains("found a tab character where an indentation space is expected")
        // `&a - x`: ours reads a plain `- x` (above).
        || theirs.contains("block sequence entries are not allowed")
        // Ours takes characters YAML does not print (C0 controls but tab,
        // LF and CR; DEL; the surrogates' and noncharacters' places)
        // inside scalars; libyaml refuses them.
        || theirs.contains("control characters are not allowed")
        // `{a:}`: in flow, YAML 1.2 reads a `:` before a flow indicator
        // as the value indicator; libyaml refuses it.
        || theirs.contains("found unexpected ':'")
        // An integer past 64 bits: a string in ours (above).
        || theirs.contains("number out of range")
        // A tag ours does not read: ours takes the text (above).
        || theirs.contains("invalid type: enum")
        // `[:x]`: YAML 1.2 starts a plain scalar with `:` before a safe
        // character.
        || theirs.contains("while parsing a flow node")
}

/// What YAML 1.2 (and ours) read differently from libyaml in flow
/// collections (above): `#` right after a flow indicator, `?` before a
/// non-space character, keys running over lines.
pub fn flow_1_2(text: &str) -> bool {
    let b = text.as_bytes();
    let early = (0..b.len()).any(|i| {
        (b[i] == b'#' && i > 0 && b"[{,".contains(&b[i - 1]))
            || (b[i] == b'?'
                && before_properties(&text[..i]).ends_with(['[', '{', ','])
                && b.get(i + 1).is_some_and(|c| !c.is_ascii_whitespace()))
    });
    early || multiline_flow_key(text)
}

/// Whether a flow mapping has a key running over lines (`{a\n b: c}`,
/// `{"a\n b": c}`, `{"a\n b":c}`).
fn multiline_flow_key(text: &str) -> bool {
    // The open collections (true: a mapping), and whether the entry so far
    // ran over a line.
    let mut open = Vec::new();
    let mut lines = false;
    let mut quote = None;
    // A quoted scalar just closed: a `:` right after it is the value
    // indicator, whatever follows (a JSON-like key).
    let mut quoted = false;
    // The last character but white space: a quote starts a scalar only
    // after an indicator.
    let mut last = '\n';
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let before = last;
        if !c.is_whitespace() || c == '\n' {
            last = c;
        }
        if let Some(q) = quote {
            if c == '\n' {
                lines = true;
            } else if c == q {
                quote = None;
                quoted = true;
            }
            continue;
        }
        let after_quote = quoted;
        quoted &= c.is_whitespace();
        match c {
            '"' | '\'' if "[{,:\n".contains(before) => quote = Some(c),
            '{' | '[' => {
                open.push(c == '{');
                lines = false;
            }
            '}' | ']' => {
                open.pop();
                lines = false;
            }
            ',' => lines = false,
            '\n' if !open.is_empty() => lines = true,
            ':' if open.last() == Some(&true)
                && lines
                && (after_quote
                    || chars
                        .peek()
                        .is_none_or(|n| n.is_whitespace() || ",[]{}".contains(*n))) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Whether serde_yaml gives two anchors one number (above): it numbers
/// each anchor by how many names it has seen, so after a name is defined
/// again, the next one defined takes the number of the latest.
/// (Approximate: `&` inside quoted text counts too.)
fn anchors_collide(text: &str) -> bool {
    let mut numbers: Vec<(&str, usize)> = Vec::new();
    let b = text.as_bytes();
    for (i, _) in text.match_indices('&') {
        if i > 0 && !(b[i - 1].is_ascii_whitespace() || b"[{,".contains(&b[i - 1])) {
            continue;
        }
        let rest = &text[i + 1..];
        let name = &rest[..rest
            .find(|c: char| c.is_whitespace() || ",[]{}".contains(c))
            .unwrap_or(rest.len())];
        let number = numbers.len();
        if numbers.iter().any(|&(_, k)| k == number) {
            return true;
        }
        numbers.retain(|(n, _)| *n != name);
        numbers.push((name, number));
    }
    false
}

/// Numbers compared by value: `1.0` and `1` are the same number when
/// written differently, and big integers become floats in one but not
/// the other only past 2^64. Integers past 64 bits, which ours keeps as
/// text and `serde_yaml` reads as `f64`, and the infinities and NaN,
/// which ours keeps as text and `serde_yaml` makes null, are read as
/// `serde_yaml` has them (README.md).
pub fn normal(v: &Value) -> Value {
    match v {
        Value::String(s)
            if s.len() > 19
                && s.trim_start_matches(['-', '+'])
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                && s.len() > 1 =>
        {
            s.parse::<f64>().map_or(v.clone(), |f| json!(f))
        }
        Value::String(s)
            if matches!(
                s.trim_start_matches(['-', '+']),
                ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN"
            ) =>
        {
            Value::Null
        }
        // A sign before a hexadecimal or octal integer (`-0o7`), and a
        // binary one (`0b101`): text in ours, as YAML 1.2's core schema has
        // neither, a number in `serde_yaml` (README.md).
        Value::String(s) if radix_int(s).is_some() => normal(&json!(radix_int(s))),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 9e15 => json!(f as i64),
            Some(f) => json!(f),
            None => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(normal).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), normal(v))).collect()),
        _ => v.clone(),
    }
}

/// `+0x1F`, `-0o7`, `0b101` as `serde_yaml` reads them.
fn radix_int(s: &str) -> Option<f64> {
    let (negative, rest) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let (digits, radix) = match rest.get(..2)? {
        "0x" => (&rest[2..], 16),
        "0o" => (&rest[2..], 8),
        "0b" => (&rest[2..], 2),
        _ => return None,
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let n = u128::from_str_radix(digits, radix).ok()? as f64;
    Some(if negative { -n } else { n })
}

/// Whether a flow collection holds a lone `-` (`[-]`, `{a: -}`): YAML 1.2
/// starts a plain scalar with `-` only before a character a plain scalar
/// may hold (yaml-test-suite G5U8), so ours refuses it; libyaml reads `-`.
fn lone_dash_in_flow(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len()).any(|i| {
        b[i] == b'-'
            && b.get(i + 1).is_none_or(|c| b",[]{}".contains(c))
            && b[..i]
                .iter()
                .rev()
                .find(|&&c| c != b' ')
                .is_some_and(|c| b"[{,:".contains(c))
    })
}

/// Whether the last line is spaces only, with no line break.
fn ends_in_spaces(text: &str) -> bool {
    text.rsplit(['\n', '\r'])
        .next()
        .is_some_and(|l| !l.is_empty() && l.bytes().all(|b| b == b' '))
}

/// Whether a flow collection holds a plain scalar starting with `:`
/// (above). (Approximate: quoted text counts too.)
fn colon_starts_flow_scalar(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len()).any(|i| {
        b[i] == b':'
            && b.get(i + 1)
                .is_some_and(|c| !c.is_ascii_whitespace() && !b",[]{}".contains(c))
            && text[..i].contains(['[', '{'])
            && before_properties(&text[..i]).ends_with(['[', '{', ',', ':'])
    })
}

/// `text` without the anchors and tags it ends with.
fn before_properties(mut text: &str) -> &str {
    loop {
        text = text.trim_end();
        let word = text
            .char_indices()
            .rfind(|&(_, c)| c.is_whitespace() || "[]{},".contains(c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        if !text[word..].starts_with(['&', '!']) {
            return text;
        }
        text = &text[..word];
    }
}

/// `text` cut before marks on the lines after its document (above), where
/// ours reads the same without them: at the earliest of the lines starting
/// with a byte order mark among the blank, comment and mark lines it ends
/// with. (Such a line may be inside a quoted scalar; ours then reads the
/// cut otherwise.)
fn without_trailing_marks(text: &str) -> Option<&str> {
    let mut marks = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive(['\n', '\r']) {
        let t = line
            .trim_start_matches('\u{feff}')
            .trim_start_matches([' ', '\t']);
        if !(t.is_empty() || t.starts_with(['#', '\n', '\r']) || t.starts_with("...")) {
            marks.clear();
        } else if at > 0 && line.starts_with('\u{feff}') {
            marks.push(at);
        }
        at += line.len();
    }
    let value = ours(text).ok()?;
    let cut = marks
        .into_iter()
        .rev()
        .take(32)
        .take_while(|&at| ours(&text[..at]).is_ok_and(|v| v == value))
        .last()?;
    Some(&text[..cut])
}

/// `text` without the byte order marks starting lines of its prefix (the
/// blank and comment lines before its content), if it has any. Lines end
/// at a line feed or a carriage return, as in ours.
fn without_prefix_marks(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = text;
    let mut found = false;
    loop {
        let line = rest.trim_start_matches('\u{feff}');
        found |= line.len() < rest.len();
        let end = line.find(['\n', '\r']).map_or(line.len(), |e| e + 1);
        let t = line[..end].trim_start_matches([' ', '\t']);
        out.push_str(&line[..end]);
        rest = &line[end..];
        if !(t.is_empty() || t.starts_with(['#', '\n', '\r'])) || rest.is_empty() {
            break;
        }
    }
    found.then(|| out + rest)
}

/// One document: the same value, or both refusing, or a difference
/// above.
pub fn compare(doc: &str) -> Result<(), String> {
    compare_as(doc, true)
}

/// Where both read `doc`, they read the same (the differences above
/// aside): what the fuzz target checks. Which documents each refuses is
/// compared on documents near well-formed ones (tests/yaml.rs); on
/// arbitrary bytes those differences have no end.
pub fn compare_values(doc: &str) -> Result<(), String> {
    compare_as(doc, false)
}

fn compare_as(doc: &str, refusals: bool) -> Result<(), String> {
    // Byte order marks in the document's prefix are no content (above):
    // ours reads the stream as it reads it without them, and the rest is
    // compared without them.
    if let Some(rest) = without_prefix_marks(doc) {
        same(
            "value without the prefix's byte order marks",
            ours(doc).ok(),
            ours(&rest).ok(),
        )?;
        return compare_as(&rest, refusals);
    }
    // Likewise the marks on the lines after the document.
    if let Some(rest) = without_trailing_marks(doc) {
        return compare_as(rest, refusals);
    }
    match (ours(doc), theirs(doc)) {
        (a, b) if !refusals && (a.is_err() || b.is_err()) => Ok(()),
        _ if yaml_1_1(doc) || flow_1_2(doc) => Ok(()),
        // Spaces ending the input without a line break (above): libyaml,
        // given the break, reads what ours reads.
        (Ok(a), Ok(b))
            if normal(&a) != normal(&b)
                && ends_in_spaces(doc)
                && theirs(&format!("{doc}\n")).is_ok_and(|t| normal(&t) == normal(&a)) =>
        {
            Ok(())
        }
        // A plain scalar starting with `:` in flow (above).
        (Ok(a), Ok(b)) if normal(&a) != normal(&b) && colon_starts_flow_scalar(doc) => Ok(()),
        (Ok(_), Err(_)) if colon_starts_flow_scalar(doc) => Ok(()),
        // An alias of an anchor defined again (above).
        (Ok(a), Ok(b)) if normal(&a) != normal(&b) && anchors_collide(doc) => Ok(()),
        // Tags on flow keys (above): reported.
        (Ok(_), Err(e)) if e.contains("a tag at") => Ok(()),
        // A stream of `...` (above).
        (Ok(Value::Null), Err(e))
            if e.contains("did not find expected node content")
                && doc.trim_start().starts_with("...") =>
        {
            Ok(())
        }
        // By design, and a byte order mark inside a document (above).
        (Err(e), Ok(_))
            if e.contains("unsupported tag")
                || e.contains("a mapping key that is empty")
                || doc.contains('\u{feff}') =>
        {
            Ok(())
        }
        (Ok(a), Ok(b)) => same("value", normal(&a), normal(&b)),
        (Err(_), Err(_)) => Ok(()),
        (Err(_), Ok(_)) if refused_by_design(doc) => Ok(()),
        (Err(e), Ok(_))
            if e.contains("flow collection")
                || e.contains("not supported")
                || e.contains("duplicate key") =>
        {
            Ok(())
        }
        (Err(e), Ok(_)) if e.contains("tabs cannot indent") && doc.contains('\t') => Ok(()),
        (Err(e), Ok(_))
            if e.contains("cannot start with an indicator") && lone_dash_in_flow(doc) =>
        {
            Ok(())
        }
        // A block scalar's indicator on the line after its key or `-`, no
        // further in: libyaml takes it (above). (A lone CR ends a line
        // too: `k:\r|-`.)
        (Err(e), Ok(_))
            if (e.contains("expected `key: value`") || e.contains("unexpected text"))
                && doc
                    .split(['\n', '\r'])
                    .any(|l| l.trim_start().starts_with(['|', '>'])) =>
        {
            Ok(())
        }
        (Ok(_), Err(e)) if libyaml_refuses(&e) => Ok(()),
        // The reported comment bug (above), at the top level, where a
        // plain scalar may go on at any indentation.
        (Ok(Value::String(_)), Err(_)) if doc.contains(" #") => Ok(()),
        (a, b) => Err(format!("ours {a:?}\ntheirs {b:?}")),
    }
}
