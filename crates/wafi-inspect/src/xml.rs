//! A pull reader of XML request bodies for the XML body processor
//! (`variables/request.rs`), replacing quick-xml with the events the
//! processor reads: the XML declaration's version and encoding, the
//! DOCTYPE's text (for refusing internal subsets), start and end tags
//! (`<a/>` as both; end names checked against the open element), text,
//! CDATA and entity references, which are reported, never expanded: a
//! custom entity is how XXE and billion-laughs work.
//!
//! It reads bytes and does not recurse. Like quick-xml it does not check
//! every well-formedness rule (text after the root element, several
//! roots); it does refuse what changes what the processor would see:
//! unclosed or mismatched tags, unquoted, valueless or repeated
//! attributes, `<` in an attribute value, `&` without `;`, unterminated
//! comments, CDATA sections, processing instructions and DOCTYPEs.

use std::borrow::Cow;
use std::fmt;

/// What the reader found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<'a> {
    /// `<?xml version=... encoding=...?>`: the raw values.
    Decl {
        /// `version`'s value, if given.
        version: Option<&'a [u8]>,
        /// `encoding`'s value, if given.
        encoding: Option<&'a [u8]>,
    },
    /// The text after `<!DOCTYPE` up to its `>`.
    DocType(&'a [u8]),
    /// A comment (its text is not kept).
    Comment,
    /// A processing instruction other than the XML declaration.
    Pi,
    /// A start tag (`<a/>` is a start then an end).
    Start(Tag<'a>),
    /// An end tag's name (also sent after an empty element's start).
    End(&'a [u8]),
    /// Text up to the next markup or entity reference, as written.
    Text(&'a [u8]),
    /// A CDATA section's text.
    CData(&'a [u8]),
    /// `&name;` (`#65` and `#x41` for character references).
    Ref(&'a [u8]),
    /// The end of the input.
    Eof,
}

/// Why a document was refused, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// The byte offset in the document.
    pub at: usize,
    /// What was wrong.
    pub what: &'static str,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.what, self.at)
    }
}

impl std::error::Error for Error {}

/// A start tag: its name and the raw text of its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag<'a> {
    name: &'a [u8],
    attributes: &'a [u8],
    /// Where the attributes start in the document, for errors.
    at: usize,
}

impl<'a> Tag<'a> {
    /// The name as written (with its prefix).
    pub fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The name without its namespace prefix.
    pub fn local_name(&self) -> &'a [u8] {
        match self.name.iter().position(|&b| b == b':') {
            Some(i) => &self.name[i + 1..],
            None => self.name,
        }
    }

    /// Raw attribute slice as written inside the start tag, for lenient
    /// salvage after a strict attribute error.
    pub fn raw_attributes(&self) -> &'a [u8] {
        self.attributes
    }

    /// The attributes, in order; an error ends them.
    pub fn attributes(&self) -> Attributes<'a> {
        Attributes {
            text: self.attributes,
            pos: 0,
            at: self.at,
            seen: [&[]; 8],
            count: 0,
            more: std::collections::HashSet::new(),
            failed: false,
        }
    }
}

/// An attribute as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// The name.
    pub key: &'a [u8],
    /// Between the quotes, unprocessed.
    pub value: &'a [u8],
}

/// Why an attribute value could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    /// A reference to an entity other than the five predefined ones.
    UnknownEntity(String),
    /// A malformed reference, or a character XML does not allow.
    Malformed,
    /// Not UTF-8.
    NotUtf8,
}

impl<'a> Attribute<'a> {
    /// The value as XML 1.0 normalizes it (section 3.3.3): line ends
    /// normalized, then white space characters to spaces; character
    /// references and the predefined entities replaced. Borrowed when
    /// there is nothing to replace.
    pub fn normalized_value(&self) -> Result<Cow<'a, str>, ValueError> {
        let text = std::str::from_utf8(self.value).map_err(|_| ValueError::NotUtf8)?;
        normalize_attr_str(text)
    }
}

/// Normalize an XML 1.0 attribute value string (section 3.3.3): line ends
/// normalized, whitespace converted to spaces, predefined entities and numeric
/// character references expanded.
pub fn normalize_attr_str(text: &str) -> Result<Cow<'_, str>, ValueError> {
    let special = |b: &u8| matches!(b, b'&' | b'\t' | b'\n' | b'\r');
    let Some(first) = text.bytes().position(|b| special(&b)) else {
        return Ok(Cow::Borrowed(text));
    };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..first]);
    let mut rest = &text[first..];
    while let Some(i) = rest.bytes().position(|b| special(&b)) {
        out.push_str(&rest[..i]);
        let c = rest.as_bytes()[i];
        rest = &rest[i + 1..];
        match c {
            b'&' => {
                let end = rest.find(';').ok_or(ValueError::Malformed)?;
                let name = &rest[..end];
                rest = &rest[end + 1..];
                match predefined(name)
                    .map(Cow::Borrowed)
                    .or_else(|| character(name).map(|c| Cow::Owned(c.to_string())))
                {
                    Some(s) => out.push_str(&s),
                    None if name.starts_with('#') => return Err(ValueError::Malformed),
                    None => return Err(ValueError::UnknownEntity(name.to_string())),
                }
            }
            // `\r\n` and a lone `\r` are one line end.
            b'\r' => {
                rest = rest.strip_prefix('\n').unwrap_or(rest);
                out.push(' ');
            }
            _ => out.push(' '),
        }
    }
    out.push_str(rest);
    Ok(Cow::Owned(out))
}

/// The five predefined entities.
pub fn predefined(name: &str) -> Option<&'static str> {
    Some(match name {
        "lt" => "<",
        "gt" => ">",
        "amp" => "&",
        "apos" => "'",
        "quot" => "\"",
        _ => return None,
    })
}

/// A character reference (`#65`, `#x41`) to a character XML 1.0 allows.
pub fn character(name: &str) -> Option<char> {
    let digits = name.strip_prefix('#')?;
    let (digits, radix) = match digits.strip_prefix('x') {
        Some(hex) => (hex, 16),
        None => (digits, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let code = u32::from_str_radix(digits, radix).ok()?;
    char::from_u32(code).filter(|&c| {
        matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}')
            || c >= '\u{10000}'
    })
}

/// [`Tag::attributes`].
pub struct Attributes<'a> {
    text: &'a [u8],
    pos: usize,
    at: usize,
    /// The names so far, to refuse a repeated one: the first eight here
    /// (no allocation for usual tags), all of them in `more` past that (a
    /// hash set: a tag of many attributes costs linear time, not
    /// quadratic).
    seen: [&'a [u8]; 8],
    count: usize,
    more: std::collections::HashSet<&'a [u8]>,
    failed: bool,
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<Attribute<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let text = self.text;
        let fail = |this: &mut Self, at: usize, what| {
            this.failed = true;
            Some(Err(Error {
                at: this.at + at,
                what,
            }))
        };
        let mut i = self.pos;
        while i < text.len() && is_space(text[i]) {
            i += 1;
        }
        if i == text.len() {
            return None;
        }
        if i == self.pos && i > 0 {
            return fail(self, i, "attributes not separated by white space");
        }
        let start = i;
        while i < text.len() && !is_space(text[i]) && text[i] != b'=' {
            if matches!(text[i], b'"' | b'\'' | b'<' | b'>') {
                return fail(self, i, "invalid character in an attribute name");
            }
            i += 1;
        }
        let key = &text[start..i];
        if key.is_empty() {
            return fail(self, start, "an attribute without a name");
        }
        while i < text.len() && is_space(text[i]) {
            i += 1;
        }
        if text.get(i) != Some(&b'=') {
            return fail(self, i, "an attribute without a value");
        }
        i += 1;
        while i < text.len() && is_space(text[i]) {
            i += 1;
        }
        let Some(&quote @ (b'"' | b'\'')) = text.get(i) else {
            return fail(self, i, "an attribute value without quotes");
        };
        let Some(len) = wafi_common::find::byte(quote, &text[i + 1..]) else {
            return fail(self, i, "an attribute value without its closing quote");
        };
        let value = &text[i + 1..i + 1 + len];
        if wafi_common::find::byte(b'<', value).is_some() {
            return fail(self, i, "`<` in an attribute value");
        }
        let repeated = if self.count < 8 {
            self.seen[..self.count].contains(&key)
        } else {
            if self.more.is_empty() {
                self.more.extend(self.seen);
            }
            !self.more.insert(key)
        };
        if repeated {
            return fail(self, start, "a repeated attribute");
        }
        if self.count < 8 {
            self.seen[self.count] = key;
        }
        self.count += 1;
        self.pos = i + 2 + len;
        Some(Ok(Attribute { key, value }))
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether `slice` begins with a W3C XML 1.0 §2.8 DTD markup declaration
/// (`<!ELEMENT`, `<!ATTLIST`, `<!ENTITY`, `<!NOTATION`) followed by XML space.
fn is_xml_dtd_markup_decl(slice: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[b"<!ELEMENT", b"<!ATTLIST", b"<!ENTITY", b"<!NOTATION"];
    PREFIXES.iter().any(|p| {
        slice.len() > p.len()
            && slice[..p.len()].eq_ignore_ascii_case(p)
            && is_space(slice[p.len()])
    })
}

/// Reads a document's events.
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
    /// The open elements' names, to check end tags against.
    open: Vec<&'a [u8]>,
    /// An empty element's end, sent after its start.
    pending_end: Option<&'a [u8]>,
    /// Whether any start element has been seen (used to confine `<!DOCTYPE`
    /// to the XML 1.0 §2.8 prolog).
    seen_element: bool,
    /// Whether a `<!DOCTYPE` declaration has already been seen (XML 1.0 §2.8
    /// permits at most one `doctypedecl` in the prolog).
    seen_doctype: bool,
}

impl<'a> Reader<'a> {
    /// A reader of `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            open: Vec::new(),
            pending_end: None,
            seen_element: false,
            seen_doctype: false,
        }
    }

    /// Current byte offset into the input slice.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// How many elements are open.
    pub fn depth(&self) -> usize {
        self.open.len()
    }

    fn error(&self, at: usize, what: &'static str) -> Error {
        Error { at, what }
    }

    /// Where `needle` next starts at or after `from`.
    fn find(&self, from: usize, needle: &[u8]) -> Option<usize> {
        if needle.len() == 1 {
            return memchr_index(&self.input[from..], needle[0]).map(|i| from + i);
        }
        self.input[from..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| from + i)
    }

    /// The next event; [`Event::Eof`] at the end.
    pub fn next_event(&mut self) -> Result<Event<'a>, Error> {
        if let Some(name) = self.pending_end.take() {
            self.open.pop();
            return Ok(Event::End(name));
        }
        let input = self.input;
        let start = self.pos;
        if start >= input.len() {
            return Ok(Event::Eof);
        }
        match input[start] {
            b'<' => self.markup(start),
            b'&' => {
                let Some(end) = self.find(start + 1, b";") else {
                    return Err(self.error(start, "`&` without `;`"));
                };
                let name = &input[start + 1..end];
                if name.is_empty() || name.iter().any(|&b| is_space(b) || b == b'<' || b == b'&') {
                    return Err(self.error(start, "`&` without `;`"));
                }
                self.pos = end + 1;
                Ok(Event::Ref(name))
            }
            _ => {
                let end = wafi_common::find::byte2(b'<', b'&', &input[start..])
                    .map_or(input.len(), |i| start + i);
                let text = &input[start..end];
                // XML 1.0 §2.4 forbids `]]>` in CharData outside CDATA sections.
                if text.windows(3).any(|w| w == b"]]>") {
                    return Err(self.error(start, "`]]>` in character data"));
                }
                self.pos = end;
                Ok(Event::Text(text))
            }
        }
    }

    fn markup(&mut self, start: usize) -> Result<Event<'a>, Error> {
        let input = self.input;
        let rest = &input[start + 1..];
        if rest.starts_with(b"!--") {
            // HTML5 abrupt-closing empty comments (`<!-->` and `<!--->`) are
            // invalid XML 1.0 §2.5 comments (`--` before `>`). Reject them so
            // `salvage_xml_tail` closes them immediately instead of swallowing
            // smuggled elements up to a later `-->`.
            if rest.starts_with(b"!-->") || rest.starts_with(b"!--->") {
                return Err(self.error(start, "a comment with invalid `--`"));
            }
            let end = self
                .find(start + 4, b"-->")
                .ok_or(self.error(start, "a comment never closed"))?;
            let comment_body = &input[start + 4..end];
            // XML 1.0 §2.5 forbids `--` inside comments and `--->` endings.
            if comment_body.windows(2).any(|w| w == b"--") || comment_body.ends_with(b"-") {
                return Err(self.error(start, "a comment with invalid `--`"));
            }
            self.pos = end + 3;
            return Ok(Event::Comment);
        }
        if rest.starts_with(b"![CDATA[") {
            let body = start + 9;
            let end = self
                .find(body, b"]]>")
                .ok_or(self.error(start, "a CDATA section never closed"))?;
            self.pos = end + 3;
            return Ok(Event::CData(&input[body..end]));
        }
        if rest.starts_with(b"!DOCTYPE") {
            if !self.open.is_empty() || self.seen_element {
                return Err(self.error(start, "a DOCTYPE outside the prolog"));
            }
            if self.seen_doctype {
                return Err(self.error(start, "a duplicate DOCTYPE in the prolog"));
            }
            let body = start + 9;
            // White space, then the root element's name (XML 1.0 §2.8).
            if !input.get(body).is_some_and(|&b| is_space(b)) {
                return Err(self.error(start, "a DOCTYPE without a name"));
            }
            let mut i = body;
            while i < input.len() && is_space(input[i]) {
                i += 1;
            }
            let name_start = i;
            while i < input.len()
                && !is_space(input[i])
                && !matches!(input[i], b'>' | b'[' | b']' | b'"' | b'\'' | b'<')
            {
                i += 1;
            }
            if i == name_start {
                return Err(self.error(start, "a DOCTYPE without a name"));
            }
            // Optional ExternalID (`SYSTEM SystemLiteral` | `PUBLIC PubidLiteral SystemLiteral`)
            // before an optional `[...]` internal subset and `>`. Bare quotes
            // without `SYSTEM`/`PUBLIC` (e.g. `<!DOCTYPE r "><q>...</q>"`) are
            // rejected so lenient salvage inspects any HTML5-smuggled markup.
            let mut allowed_quotes: u8 = 0;
            let mut seen_ext_id = false;
            let mut seen_subset = false;
            while i < input.len() {
                while i < input.len() && is_space(input[i]) {
                    i += 1;
                }
                if i >= input.len() {
                    break;
                }
                let b = input[i];
                if b == b'>' {
                    if allowed_quotes > 0 {
                        return Err(self.error(i, "incomplete external ID in DOCTYPE"));
                    }
                    self.seen_doctype = true;
                    self.pos = i + 1;
                    return Ok(Event::DocType(&input[body..i]));
                }
                if !seen_subset && !seen_ext_id {
                    if input[i..].starts_with(b"SYSTEM")
                        && input.get(i + 6).is_some_and(|&c| is_space(c))
                    {
                        seen_ext_id = true;
                        allowed_quotes = 1;
                        i += 6;
                        continue;
                    }
                    if input[i..].starts_with(b"PUBLIC")
                        && input.get(i + 6).is_some_and(|&c| is_space(c))
                    {
                        seen_ext_id = true;
                        allowed_quotes = 2;
                        i += 6;
                        continue;
                    }
                }
                if !seen_subset && (b == b'"' || b == b'\'') {
                    if allowed_quotes == 0 {
                        return Err(self.error(i, "unexpected quote in DOCTYPE"));
                    }
                    allowed_quotes -= 1;
                    let close = self
                        .find(i + 1, &[b])
                        .ok_or(self.error(start, "a DOCTYPE never closed"))?;
                    i = close + 1;
                    continue;
                }
                if !seen_subset && b == b'[' {
                    if allowed_quotes > 0 {
                        return Err(self.error(i, "incomplete external ID in DOCTYPE"));
                    }
                    seen_subset = true;
                    i += 1;
                    let mut depth = 1usize;
                    let mut in_dtd_decl = false;
                    let mut quote: Option<u8> = None;
                    while i < input.len() && depth > 0 {
                        if !in_dtd_decl && quote.is_none() {
                            if input[i..].starts_with(b"<!--") {
                                if input[i..].starts_with(b"<!-->")
                                    || input[i..].starts_with(b"<!--->")
                                {
                                    return Err(self.error(i, "a comment with invalid `--`"));
                                }
                                let end = self.find(i + 4, b"-->").ok_or(
                                    self.error(start, "a comment in DOCTYPE never closed"),
                                )?;
                                i = end + 3;
                                continue;
                            }
                            if input[i..].starts_with(b"<?") {
                                let end = self.find(i + 2, b"?>").ok_or(self.error(
                                    start,
                                    "a processing instruction in DOCTYPE never closed",
                                ))?;
                                i = end + 2;
                                continue;
                            }
                            if is_xml_dtd_markup_decl(&input[i..]) {
                                in_dtd_decl = true;
                                i += 2;
                                continue;
                            }
                            match input[i] {
                                b'[' => {
                                    depth += 1;
                                    i += 1;
                                    continue;
                                }
                                b']' => {
                                    depth -= 1;
                                    i += 1;
                                    continue;
                                }
                                b if is_space(b) => {
                                    i += 1;
                                    continue;
                                }
                                b'%' => {
                                    // W3C XML 1.0 §2.8 DeclSep ::= PEReference | S
                                    // PEReference ::= '%' Name ';'
                                    let name_start = i + 1;
                                    let mut j = name_start;
                                    if j < input.len()
                                        && (input[j].is_ascii_alphabetic()
                                            || matches!(input[j], b'_' | b':')
                                            || input[j] >= 0x80)
                                    {
                                        j += 1;
                                        while j < input.len()
                                            && (input[j].is_ascii_alphanumeric()
                                                || matches!(input[j], b'_' | b':' | b'-' | b'.')
                                                || input[j] >= 0x80)
                                        {
                                            j += 1;
                                        }
                                        if input.get(j) == Some(&b';') {
                                            i = j + 1;
                                            continue;
                                        }
                                    }
                                    return Err(self.error(
                                        i,
                                        "malformed parameter entity reference in DOCTYPE",
                                    ));
                                }
                                _ => {
                                    return Err(self.error(i, "malformed DOCTYPE internal subset"));
                                }
                            }
                        }
                        let ch = input[i];
                        if let Some(q) = quote {
                            if ch == q {
                                quote = None;
                            }
                        } else if ch == b'"' || ch == b'\'' {
                            quote = Some(ch);
                        } else if ch == b'>' {
                            in_dtd_decl = false;
                        } else if ch == b'<' {
                            return Err(self.error(i, "unclosed declaration in DOCTYPE"));
                        }
                        i += 1;
                    }
                    if depth > 0 || in_dtd_decl || quote.is_some() {
                        return Err(self.error(start, "a DOCTYPE never closed"));
                    }
                    continue;
                }
                return Err(self.error(i, "invalid syntax in DOCTYPE"));
            }
            return Err(self.error(start, "a DOCTYPE never closed"));
        }
        if rest.starts_with(b"!") {
            return Err(self.error(start, "unknown markup after `<!`"));
        }
        if rest.starts_with(b"?") {
            let end = self
                .find(start + 2, b"?>")
                .ok_or(self.error(start, "a processing instruction never closed"))?;
            let body = &input[start + 2..end];
            let target_end = body.iter().position(|&b| is_space(b)).unwrap_or(body.len());
            // W3C XML 1.0 §2.6 `PITarget ::= Name`: validate both the leading
            // NameStartChar and every subsequent NameChar BEFORE advancing
            // `self.pos`, and refuse `>` inside PI data so HTML5 bogus
            // comments (`<?x><q>...</q>?>`, `<?x ><q>...</q>?>`) fail strict
            // parsing and hand the full range to `salvage_xml_tail`.
            let valid_target = target_end > 0
                && (body[0].is_ascii_alphabetic()
                    || matches!(body[0], b'_' | b':')
                    || body[0] >= 0x80)
                && body[1..target_end].iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.') || b >= 0x80
                });
            if !valid_target {
                return Err(self.error(start, "a processing instruction without a valid target"));
            }
            if wafi_common::find::byte(b'>', body).is_some() {
                return Err(self.error(start, "a processing instruction containing `>`"));
            }
            let target = &body[..target_end];
            // XML 1.0 §2.6 reserves every case variation of `xml` as a PI
            // target, and §2.8 permits `<?xml ...?>` only at byte offset 0.
            if target.eq_ignore_ascii_case(b"xml") {
                if target != b"xml" || start != 0 {
                    return Err(self.error(
                        start,
                        "an XML declaration outside the start of the document",
                    ));
                }
                self.pos = end + 2;
                let attrs = Tag {
                    name: b"xml",
                    attributes: &body[target_end..],
                    at: start + 2 + target_end,
                };
                // `version`, then `encoding` and `standalone` if given, in
                // that order (XML 1.0, production 23). A declaration that
                // is not so has no version, and the processor refuses the
                // document (as an unsupported version, which quick-xml's
                // reading also came to).
                const MALFORMED: Event<'static> = Event::Decl {
                    version: None,
                    encoding: None,
                };
                let mut attributes = attrs.attributes();
                let version = match attributes.next() {
                    Some(Ok(attr)) if attr.key == b"version" => attr.value,
                    _ => return Ok(MALFORMED),
                };
                let mut encoding = None;
                let mut next = attributes.next();
                if let Some(Ok(attr)) = &next {
                    if attr.key == b"encoding" {
                        encoding = Some(attr.value);
                        next = attributes.next();
                    }
                }
                if matches!(&next, Some(Ok(attr)) if attr.key == b"standalone") {
                    next = attributes.next();
                }
                if next.is_some() {
                    return Ok(MALFORMED);
                }
                return Ok(Event::Decl {
                    version: Some(version),
                    encoding,
                });
            }
            self.pos = end + 2;
            return Ok(Event::Pi);
        }
        if rest.starts_with(b"/") {
            let end = self
                .find(start + 2, b">")
                .ok_or(self.error(start, "an end tag never closed"))?;
            let name = trim_end_space(&input[start + 2..end]);
            match self.open.pop() {
                Some(open) if open == name => {}
                Some(_) => return Err(self.error(start, "an end tag that does not match")),
                None => return Err(self.error(start, "an end tag without a start")),
            }
            self.pos = end + 1;
            return Ok(Event::End(name));
        }
        // A start tag: to the `>` outside quoted attribute values. Only enter
        // quote mode after `=` + optional whitespace (W3C XML 1.0 §3.1) and
        // refuse bare quotes or `<` in attribute-name position so HTML5
        // bare-quote start tags (`<a ">`, `<a '>`) fail strict parsing with
        // `self.pos` still at `start` and enter `salvage_xml_tail`.
        let mut end = None;
        let mut i = 0;
        let mut expect_attr_val = false;
        while i < rest.len() {
            let b = rest[i];
            if b == b'>' {
                end = Some(start + 1 + i);
                break;
            }
            if b == b'<' {
                return Err(self.error(start + 1 + i, "unexpected `<` in start tag"));
            }
            if b == b'"' || b == b'\'' {
                if !expect_attr_val {
                    return Err(self.error(start + 1 + i, "unexpected quote in start tag"));
                }
                match wafi_common::find::byte(b, &rest[i + 1..]) {
                    Some(k) => {
                        i = i + 1 + k + 1;
                        expect_attr_val = false;
                        continue;
                    }
                    None => break,
                }
            }
            if b == b'=' {
                expect_attr_val = true;
            } else if !is_space(b) {
                expect_attr_val = false;
            }
            i += 1;
        }
        let end = end.ok_or(self.error(start, "a start tag never closed"))?;
        let mut inner = &input[start + 1..end];
        let empty = inner.last() == Some(&b'/');
        if empty {
            inner = &inner[..inner.len() - 1];
        }
        let name_len = inner
            .iter()
            .position(|&b| is_space(b))
            .unwrap_or(inner.len());
        let name = &inner[..name_len];
        if name.is_empty() {
            return Err(self.error(start, "a tag without a name"));
        }
        self.pos = end + 1;
        self.seen_element = true;
        self.open.push(name);
        if empty {
            self.pending_end = Some(name);
        }
        Ok(Event::Start(Tag {
            name,
            attributes: &inner[name_len..],
            at: start + 1 + name_len,
        }))
    }
}

fn trim_end_space(s: &[u8]) -> &[u8] {
    let end = s.iter().rposition(|&b| !is_space(b)).map_or(0, |i| i + 1);
    &s[..end]
}

fn memchr_index(haystack: &[u8], needle: u8) -> Option<usize> {
    wafi_common::find::byte(needle, haystack)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(doc: &str) -> Result<Vec<Event<'_>>, Error> {
        let mut reader = Reader::new(doc.as_bytes());
        let mut out = Vec::new();
        loop {
            match reader.next_event()? {
                Event::Eof => return Ok(out),
                e => out.push(e),
            }
        }
    }

    #[test]
    fn reads_what_the_processor_needs() {
        let doc = r#"<?xml version="1.0" encoding='UTF-8'?><!DOCTYPE a SYSTEM "x[y]"><a x="1 &amp; 2"><b/>t&#32;u<![CDATA[<c>]]><!-- n --><?p q?></a>"#;
        let ev = events(doc).unwrap();
        assert_eq!(
            ev[0],
            Event::Decl {
                version: Some(b"1.0"),
                encoding: Some(b"UTF-8")
            }
        );
        assert_eq!(ev[1], Event::DocType(br#" a SYSTEM "x[y]""#));
        let Event::Start(a) = &ev[2] else { panic!() };
        let attr = a.attributes().next().unwrap().unwrap();
        assert_eq!(attr.normalized_value().unwrap(), "1 & 2");
        assert!(matches!(ev[3], Event::Start(_)));
        assert_eq!(ev[4], Event::End(b"b"));
        assert_eq!(ev[5], Event::Text(b"t"));
        assert_eq!(ev[6], Event::Ref(b"#32"));
        assert_eq!(ev[7], Event::Text(b"u"));
        assert_eq!(ev[8], Event::CData(b"<c>"));
        assert_eq!(ev[9], Event::Comment);
        assert_eq!(ev[10], Event::Pi);
        assert_eq!(ev[11], Event::End(b"a"));
    }

    #[test]
    fn refuses_what_changes_the_reading() {
        for bad in [
            "<a></b>",
            "</a>",
            "<a x=1></a>",
            "<a x></a>",
            "<a x='1' x='2'></a>",
            "<a b0=\"\" b1=\"\" b2=\"\" b3=\"\" b4=\"\" b5=\"\" b6=\"\" b7=\"\" b8=\"\" b2=\"\"></a>",
            "<a x='<'></a>",
            "<a>&amp</a>",
            "<a><!-- </a>",
            "<a><![CDATA[x</a>",
            "<!DOCTYPE a [ <!ENTITY e 'x'>",
            "<a x='1'y='2'></a>",
            "<a ='1'></a>",
            "<?><a/>",
            "<!DOCTYPE><a/>",
            "<a",
            "<>",
        ] {
            let ok = events(bad).and_then(|e| {
                // (Attributes are read when the processor asks.)
                for event in &e {
                    if let Event::Start(tag) = event {
                        for attr in tag.attributes() {
                            attr?;
                        }
                    }
                }
                Ok(e)
            });
            assert!(ok.is_err(), "{bad}");
        }
    }

    #[test]
    fn attribute_values_normalize() {
        let tag = |v: &str| {
            let doc = format!("<a v=\"{v}\"/>");
            let mut r = Reader::new(doc.as_bytes());
            let Ok(Event::Start(t)) = r.next_event() else {
                panic!()
            };
            t.attributes()
                .next()
                .unwrap()
                .unwrap()
                .normalized_value()
                .map(|v| v.into_owned())
        };
        assert_eq!(tag("a\r\nb\tc\nd\re"), Ok("a b c d e".into()));
        assert_eq!(tag("&#x41;&#66;&lt;&quot;"), Ok("AB<\"".into()));
        assert_eq!(tag("&e;"), Err(ValueError::UnknownEntity("e".into())));
        assert_eq!(tag("&#0;"), Err(ValueError::Malformed));
    }
}
