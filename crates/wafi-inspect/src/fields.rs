//! What a content classifier reads of a request: the one definition used
//! when a model is trained, when it is measured and when it judges live
//! requests, so that it never meets a value in a form it was not trained on
//! (`examples/classifier_fields.rs` writes the same fields for the dataset).
//!
//! It selects from the [`Ir`], so names and values are those of the WAF's own
//! parsers. Each byte is given once where the parse kept it: a body that was
//! read into arguments is not repeated as a whole, except where the document
//! says something its values do not (an XML document's DTD and element names,
//! an uploaded file's content) or where the parse cannot be trusted.
//! The rule engine reads what is left out here (transport headers, plain
//! names) as before.

use std::borrow::Cow;

use crate::ir::{Ir, Processor, Source, Value};

/// The most a whole body gives.
pub const MAX_RAW_BODY: usize = 256 * 1024;

/// Where in the request a [`Field`] stood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Slot {
    UriPath,
    Query,
    BodyArg,
    RawBody,
    Cookie,
    Header,
}

impl Slot {
    /// The name in the dataset and in a model's input.
    pub const fn as_str(self) -> &'static str {
        match self {
            Slot::UriPath => "uri_path",
            Slot::Query => "query",
            Slot::BodyArg => "body_arg",
            Slot::RawBody => "raw_body",
            Slot::Cookie => "cookie",
            Slot::Header => "header",
        }
    }
}

/// One value for the classifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field<'a> {
    pub slot: Slot,
    /// The value's name as the WAF names it; `name:<name>` when the value is
    /// itself a name, `filename:<part>` for an upload's file name.
    pub name: Cow<'a, str>,
    /// The bytes the request carried, URL-decoded once where the WAF's
    /// parsers decode.
    pub value: Cow<'a, [u8]>,
}

/// The fields of `ir` a classifier judges, in the WAF's order. Empty values
/// are left out.
pub fn classifier_fields<'a>(ir: &'a Ir<'_>) -> Vec<Field<'a>> {
    let model = ir.model();
    let mut out = Vec::with_capacity(ir.value_count() + 2);
    if model.path != "/" {
        push(&mut out, Slot::UriPath, "path".into(), text(&model.path));
    }
    // The parse ends a target at a raw `#`; an attack behind it still arrived.
    let target = ir.request().target.as_str();
    if target.contains('#') {
        push(
            &mut out,
            Slot::UriPath,
            "target".into(),
            target.as_bytes().into(),
        );
    }

    let mut body_values = false;
    for value in ir.values() {
        let slot = match value.source {
            Source::Query => Slot::Query,
            Source::Cookie => Slot::Cookie,
            Source::Header if is_transport_header(value.name) => continue,
            Source::Header => Slot::Header,
            _ => {
                body_values = true;
                Slot::BodyArg
            }
        };
        push_value(&mut out, slot, &value);
    }
    for (name, node) in model.xml.iter() {
        body_values = true;
        push(&mut out, Slot::BodyArg, name.into(), text(node));
    }
    let mut uploads = false;
    for (part, filename) in model.multipart_filenames.iter() {
        uploads = true;
        let name = format!("filename:{part}").into();
        push(&mut out, Slot::BodyArg, name, text(filename));
    }

    let body = &ir.request().body;
    // `Auto` is left when no processor takes the type: reading such a body
    // as a form cuts it at every `&` and `=`.
    let unknown_type = ir.processor() == Processor::Auto && !model.body_sniffed_json;
    if !body_values
        || uploads
        || unknown_type
        || ir.processor() == Processor::Xml
        || model.body_error.is_some()
    {
        let whole = &body[..body.len().min(MAX_RAW_BODY)];
        push(&mut out, Slot::RawBody, "body".into(), whole.into());
    }
    out
}

fn push_value<'a>(out: &mut Vec<Field<'a>>, slot: Slot, value: &Value<'a>) {
    // A header's name is the server's vocabulary, not the client's content.
    if slot != Slot::Header && !is_plain_name(value.name) {
        let name = format!("name:{}", value.name).into();
        push(out, slot, name, text(value.name));
    }
    push(out, slot, value.name.into(), value.bytes());
}

fn push<'a>(out: &mut Vec<Field<'a>>, slot: Slot, name: Cow<'a, str>, value: Cow<'a, [u8]>) {
    if !value.is_empty() {
        out.push(Field { slot, name, value });
    }
}

fn text(text: &str) -> Cow<'_, [u8]> {
    crate::bytes::request_bytes(text)
}

/// A name of letters, digits and the separators of paths and arrays says
/// nothing; one with an operator (`json.user.$ne`, `id' or 1=1`) does, and so
/// does one that reaches for a JavaScript object's prototype.
///
/// A `$` alone says nothing either: JSON Schema and OpenAPI (`$ref`), Json.NET
/// (`$type`), OData (`$filter`) and ASP.NET (`ctl00$Main$txtName`) use it.
fn is_plain_name(name: &str) -> bool {
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']' | b':' | b'$')
    }) && !has_query_operator(name)
        && !contains_ignore_case(name, "__proto__")
        && !contains_ignore_case(name, "constructor")
}

/// Whether a part of `name` is a MongoDB query operator. Operators that share
/// their name with an ordinary field (`$type`, `$search`, `$comment`, `$set`)
/// are left to the rule engine.
fn has_query_operator(name: &str) -> bool {
    const OPERATORS: &[&str] = &[
        "accumulator",
        "all",
        "and",
        "elemMatch",
        "eq",
        "exists",
        "expr",
        "function",
        "gt",
        "gte",
        "in",
        "jsonSchema",
        "lt",
        "lte",
        "mod",
        "ne",
        "nin",
        "nor",
        "not",
        "options",
        "or",
        "regex",
        "size",
        "where",
    ];
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = name.as_bytes();
    bytes.iter().enumerate().any(|(at, &b)| {
        // `ctl00$where` is one name; an operator begins a part of the path.
        if b != b'$' || at.checked_sub(1).is_some_and(|before| word(bytes[before])) {
            return false;
        }
        let rest = &bytes[at + 1..];
        let end = rest.iter().position(|&b| !word(b)).unwrap_or(rest.len());
        OPERATORS
            .iter()
            .any(|op| rest[..end].eq_ignore_ascii_case(op.as_bytes()))
    })
}

fn contains_ignore_case(text: &str, word: &str) -> bool {
    text.as_bytes()
        .windows(word.len())
        .any(|w| w.eq_ignore_ascii_case(word.as_bytes()))
}

/// Headers whose value HTTP itself defines or a credential fills. Everything
/// else is content an application may use: attacks were seen in `Host`,
/// `Accept`, `Accept-Language` and `Content-Type` too.
fn is_transport_header(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "accept-encoding",
        "authorization",
        "cache-control",
        "connection",
        "content-length",
        "cookie",
        "date",
        "dnt",
        "expect",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-unmodified-since",
        "keep-alive",
        "pragma",
        "priority",
        "proxy-authorization",
        "range",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "upgrade-insecure-requests",
    ];
    NAMES.iter().any(|n| name.eq_ignore_ascii_case(n))
        || name
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("sec-"))
}
