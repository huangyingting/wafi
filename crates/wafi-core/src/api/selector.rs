//! `x-wafi-selector`: one method and path serving many actions, chosen by a
//! parameter (`admin-ajax.php?action=`, a JSON-RPC `method`), each action an
//! operation of its own (#179).
//!
//! The selector is an authorisation boundary: [`Selector::read`] accepts one
//! occurrence, spelled exactly, in the declared place; anything else an
//! application might read as the same parameter is a conflict, and
//! [`Selector::judge`] then holds the request to every operation it could
//! reach.

use std::collections::BTreeMap;
use std::sync::Arc;

use wafi_common::codec::percent::decode_form_part;
use wafi_common::json::Value;
use wafi_inspect::xml::{Event, Reader};

use super::contract::{ContractDeviation, DeviationKind, Operation};

pub(super) const MAX_ACTIONS: usize = 1024;
const MAX_VALUE: usize = 256;
const MAX_BATCH: usize = 100;
/// Past this many distinct values the request is unreadable.
const MAX_SEEN: usize = 8;

/// Where the selecting value is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectorIn {
    Query,
    /// A form field (`application/x-www-form-urlencoded` or multipart).
    Form,
    /// Either, as PHP's `$_REQUEST`.
    QueryOrForm,
    Header,
    /// A JSON pointer into the body; a top-level array is a JSON-RPC batch.
    Json(Vec<String>),
    /// `<methodCall><methodName>`.
    XmlRpc,
    /// The name of the one element in a SOAP `Body`.
    Soap,
}

/// A compiled `x-wafi-selector`.
pub struct Selector {
    pub location: SelectorIn,
    /// The parameter or header name (empty for body structures).
    pub name: String,
    pub operations: BTreeMap<String, Arc<Operation>>,
    /// The operation of an action not listed; without one it is unknown.
    pub default: Option<Arc<Operation>>,
}

/// Why the value cannot be trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Named more than once, elsewhere, or spelled another way.
    Conflict(String),
    /// What an application would read cannot be told.
    Unreadable(String),
}

/// What a request says its action is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// The distinct values seen.
    pub values: Vec<String>,
    pub problem: Option<Problem>,
}

/// The operations a [`Reading`] is held to.
pub(super) struct Judged {
    /// Checked in full; the first is the matched operation.
    pub(super) candidates: Vec<Arc<Operation>>,
    /// Checked for authentication and scopes only.
    pub(super) auth_only: Vec<Arc<Operation>>,
    pub(super) deviations: Vec<ContractDeviation>,
}

impl Reading {
    pub fn unreadable(why: impl Into<String>) -> Self {
        Self {
            values: Vec::new(),
            problem: Some(Problem::Unreadable(why.into())),
        }
    }

    fn see(&mut self, value: &str) {
        if !self.values.iter().any(|v| v == value) {
            if self.values.len() >= MAX_SEEN {
                self.unread("too many different values");
                return;
            }
            self.values.push(value.to_string());
        }
    }

    fn conflict(&mut self, why: impl Into<String>) {
        if self.problem.is_none() {
            self.problem = Some(Problem::Conflict(why.into()));
        }
    }

    fn unread(&mut self, why: impl Into<String>) {
        if !matches!(self.problem, Some(Problem::Unreadable(_))) {
            self.problem = Some(Problem::Unreadable(why.into()));
        }
    }
}

/// A value a selector takes: UTF-8 without control characters, bounded.
fn value_of(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|v| v.len() <= MAX_VALUE && !v.chars().any(char::is_control))
}

/// A parameter name as lenient applications read it: cut at a NUL, without
/// surrounding white space, `.`, space and `[` as `_` (PHP), ASCII case
/// ignored (ASP.NET). `name[...]` is `name` unless `whole`.
fn fold_param(name: &[u8], whole: bool) -> Vec<u8> {
    let name = name.split(|&b| b == 0).next().unwrap_or_default();
    let mut name = name.trim_ascii();
    if !whole
        && let Some(open) = name.iter().position(|&b| b == b'[')
        && name[open..].contains(&b']')
    {
        name = &name[..open];
    }
    name.iter()
        .map(|&b| match b {
            b' ' | b'.' | b'[' => b'_',
            _ => b.to_ascii_lowercase(),
        })
        .collect()
}

/// One place a parameter of the selector's name was found.
struct Named<'a> {
    name: &'a str,
    folded: Vec<u8>,
    whole: bool,
}

impl<'a> Named<'a> {
    fn new(name: &'a str) -> Self {
        let whole = name.contains('[');
        Self {
            name,
            folded: fold_param(name.as_bytes(), whole),
            whole,
        }
    }

    fn matches(&self, key: &[u8]) -> bool {
        // Folding never lengthens a name, so most keys are skipped early.
        key.len() >= self.folded.len() && fold_param(key, self.whole) == self.folded
    }
}

/// The occurrences of one name across a request.
#[derive(Default)]
struct Occurrences {
    count: usize,
}

impl Occurrences {
    /// Count one occurrence; `exact` when it is where and as declared.
    fn add(&mut self, reading: &mut Reading, value: &[u8], exact: bool, place: &str) {
        self.count += 1;
        match value_of(value) {
            Some(v) => reading.see(v),
            None => reading.unread(format!("a value in the {place} is not plain text")),
        }
        if !exact {
            reading.conflict(format!("the selector is also named in the {place}"));
        } else if self.count > 1 {
            reading.conflict("the selector is named twice");
        }
    }
}

/// `name=value` pairs of a query or urlencoded body. Some applications also
/// split at `;`, so a name after one counts too.
fn scan_urlencoded(
    bytes: &[u8],
    named: &Named<'_>,
    allowed: bool,
    place: &str,
    seen: &mut Occurrences,
    reading: &mut Reading,
) {
    for pair in bytes.split(|&b| b == b'&') {
        for (i, part) in pair.split(|&b| b == b';').enumerate() {
            let eq = part.iter().position(|&b| b == b'=').unwrap_or(part.len());
            let key = decode_form_part(&part[..eq]);
            if !named.matches(&key) {
                continue;
            }
            let value = decode_form_part(part.get(eq + 1..).unwrap_or_default());
            let exact = allowed
                && i == 0
                && part.len() == pair.len()
                && key.as_ref() == named.name.as_bytes();
            seen.add(reading, &value, exact, place);
            if matches!(reading.problem, Some(Problem::Unreadable(_))) {
                return;
            }
        }
    }
}

/// Whether applications may read a multipart body otherwise than parsed.
pub(crate) fn multipart_ambiguous(parsed: &wafi_modsec::variables::Multipart) -> bool {
    let f = &parsed.flags;
    parsed.error.is_some()
        || f.fatal
        || f.boundary_whitespace
        || f.missing_semicolon
        || f.data_before
        || f.data_after
        || f.lf_line
        || f.header_folding
        || f.invalid_header_folding
        || f.duplicate_part_header
        || f.invalid_quoting
        || f.invalid_part
        || f.file_limit_exceeded
        || f.nested_multipart
}

/// The media type as the most lenient reader cuts it, and whether its
/// `charset` is one every reader decodes alike.
pub(crate) fn media(content_type: &str) -> (String, bool) {
    let essence = content_type
        .split([';', ',', ' ', '\t'])
        .find(|t| !t.is_empty())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let charset_ok = content_type.split(';').skip(1).all(|p| {
        let Some((k, v)) = p.split_once('=') else {
            return true;
        };
        !k.trim().eq_ignore_ascii_case("charset") || {
            let v = v.trim().trim_matches('"');
            v.eq_ignore_ascii_case("utf-8") || v.eq_ignore_ascii_case("us-ascii")
        }
    });
    (essence, charset_ok)
}

pub(crate) fn is_json(essence: &str) -> bool {
    essence == "application/json" || essence.ends_with("+json")
}

pub(crate) fn strip_bom(body: &[u8]) -> &[u8] {
    body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body)
}

/// A JSON key as case-blind readers compare it (Go's `encoding/json` also
/// folds the long s and the Kelvin sign).
fn fold_key(key: &str) -> String {
    key.to_lowercase().replace('\u{17f}', "s")
}

/// The value at `path` in `doc`: `Ok(None)` when absent.
fn at_pointer<'a>(
    doc: &'a Value,
    path: &[String],
    reading: &mut Reading,
) -> Result<Option<&'a Value>, ()> {
    let mut value = doc;
    for token in path {
        value = match value {
            Value::Object(map) => {
                let want = fold_key(token);
                let mut found = None;
                for (k, v) in map {
                    if fold_key(k) == want {
                        if k != token || found.is_some() {
                            reading.conflict("a body field differs from the selector only by case");
                        }
                        found = Some(v);
                    }
                }
                match found {
                    Some(v) => v,
                    None => return Ok(None),
                }
            }
            Value::Array(items) => match token.parse::<usize>().ok().and_then(|i| items.get(i)) {
                Some(v) => v,
                None => return Ok(None),
            },
            _ => return Err(()),
        };
    }
    Ok(Some(value))
}

impl Selector {
    /// Whether [`Self::read`] looks at the body.
    pub fn needs_body(&self) -> bool {
        self.location != SelectorIn::Header
    }

    /// Read the value from the query, the headers (`(name, value)`) and the
    /// body as sent, content coding removed (empty when none was sent).
    pub fn read(&self, query: &str, headers: &[(String, String)], body: &[u8]) -> Reading {
        let mut reading = Reading::default();
        let mut content_types = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        let content_type = content_types.next().map(|(_, v)| v.as_str());
        if content_types.next().is_some() {
            return Reading::unreadable("more than one Content-Type");
        }
        match &self.location {
            SelectorIn::Query | SelectorIn::Form | SelectorIn::QueryOrForm => {
                self.read_param(query, content_type, body, &mut reading);
            }
            SelectorIn::Header => self.read_header(headers, content_type, &mut reading),
            SelectorIn::Json(path) => {
                read_json(path, query, content_type, body, &mut reading);
            }
            SelectorIn::XmlRpc | SelectorIn::Soap => {
                if body.is_empty() {
                    return reading;
                }
                if content_type.is_some_and(|ct| !media(ct).1) {
                    return Reading::unreadable("a charset other than UTF-8");
                }
                let name = if self.location == SelectorIn::XmlRpc {
                    xml_rpc_method(body)
                } else {
                    soap_operation(body)
                };
                match name {
                    Ok(name) => reading.see(&name),
                    Err(why) => reading.unread(why),
                }
            }
        }
        reading
    }

    fn read_param(
        &self,
        query: &str,
        content_type: Option<&str>,
        body: &[u8],
        reading: &mut Reading,
    ) {
        let named = Named::new(&self.name);
        let mut seen = Occurrences::default();
        let in_query = self.location != SelectorIn::Form;
        let in_form = self.location != SelectorIn::Query;
        scan_urlencoded(
            query.as_bytes(),
            &named,
            in_query,
            "query",
            &mut seen,
            reading,
        );
        if body.is_empty() {
            return;
        }
        let (essence, charset_ok) = content_type.map_or((String::new(), true), media);
        match essence.as_str() {
            "application/x-www-form-urlencoded" | "" => {
                // Without a type some applications read a form and others
                // nothing: a value there is in no declared place.
                let allowed = in_form && !essence.is_empty();
                scan_urlencoded(body, &named, allowed, "body", &mut seen, reading);
            }
            "multipart/form-data" => {
                let parsed = wafi_modsec::variables::parse_multipart(
                    content_type.unwrap_or_default(),
                    body,
                    None,
                );
                if multipart_ambiguous(&parsed) {
                    reading.unread("a multipart body applications may read differently");
                    return;
                }
                for part in &parsed.parts {
                    if named.matches(part.name.as_bytes()) {
                        let exact = in_form && !part.is_file() && part.name == self.name;
                        seen.add(reading, &part.value, exact, "multipart body");
                        if matches!(reading.problem, Some(Problem::Unreadable(_))) {
                            return;
                        }
                    }
                }
            }
            e if is_json(e) => {
                if self.location == SelectorIn::Form {
                    reading.unread("the body is JSON, not a form");
                    return;
                }
                match wafi_common::json::from_slice_unique(strip_bom(body)) {
                    Ok(Value::Object(map)) => {
                        for (key, value) in &map {
                            if named.matches(key.as_bytes()) {
                                let text = value.as_str().unwrap_or_default();
                                seen.add(reading, text.as_bytes(), false, "JSON body");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => reading.unread("the body is not valid JSON"),
                }
                return;
            }
            _ if self.location == SelectorIn::Form => {
                reading.unread("the body is not a form");
                return;
            }
            _ => return,
        }
        if !charset_ok {
            reading.unread("a charset other than UTF-8");
        }
    }

    fn read_header(
        &self,
        headers: &[(String, String)],
        content_type: Option<&str>,
        reading: &mut Reading,
    ) {
        // CGI reads `X_Action` as `X-Action`.
        let folded = |n: &str| n.to_ascii_lowercase().replace('_', "-");
        let want = folded(&self.name);
        let unquoted = |v: &str| {
            let v = v.trim();
            v.strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(v)
                .to_string()
        };
        let mut seen = Occurrences::default();
        let mut sent = None;
        for (name, value) in headers {
            if folded(name) != want {
                continue;
            }
            let value = unquoted(value);
            let exact = name.eq_ignore_ascii_case(&self.name) && !value.contains(',');
            if !value.is_empty() {
                seen.add(reading, value.as_bytes(), exact, "headers");
            }
            sent = Some(value);
        }
        // SOAP 1.2 names the action in the media type instead.
        if want == "soapaction"
            && let Some(ct) = content_type
        {
            for param in ct.split(';').skip(1) {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("action")
                    && sent.as_deref() != Some(unquoted(v).as_str())
                {
                    reading.see(&unquoted(v));
                    reading.conflict("the Content-Type names another action");
                }
            }
        }
    }

    /// The operations `reading` is held to, on the endpoint `base`.
    pub(super) fn judge(&self, base: &Operation, reading: &Reading) -> Judged {
        let mut judged = Judged {
            candidates: Vec::new(),
            auth_only: Vec::new(),
            deviations: Vec::new(),
        };
        let what = |why: &str| format!("{} {}: {why}", base.method, base.template);
        match &reading.problem {
            Some(Problem::Unreadable(why)) => {
                judged.deviations.push(ContractDeviation::new(
                    DeviationKind::ParamValidation,
                    400,
                    what(&format!("the action cannot be read: {why}")),
                ));
                // It could be any of them.
                judged.auth_only = self
                    .operations
                    .values()
                    .chain(self.default.as_ref())
                    .cloned()
                    .collect();
                return judged;
            }
            Some(Problem::Conflict(why)) => judged.deviations.push(ContractDeviation::new(
                DeviationKind::ParamLocationConflict,
                400,
                what(&format!("parameter pollution: {why}")),
            )),
            None => {}
        }
        if reading.values.is_empty() {
            match &self.default {
                Some(op) => judged.candidates.push(op.clone()),
                None => judged.deviations.push(ContractDeviation::new(
                    DeviationKind::UnknownEndpoint,
                    404,
                    what("no action named"),
                )),
            }
            return judged;
        }
        for value in &reading.values {
            let listed = self.operations.get(value);
            // Another spelling of a listed action: an application that folds
            // case or trims runs it, a strict one its default.
            let similar = listed.is_none().then(|| {
                self.operations
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(value.trim()))
                    .map(|(_, op)| op)
            });
            let similar = similar.flatten();
            let mut ops: Vec<&Arc<Operation>> = listed.or(similar).into_iter().collect();
            if listed.is_none() {
                ops.extend(self.default.as_ref());
            }
            if ops.is_empty() {
                judged.deviations.push(ContractDeviation::new(
                    DeviationKind::UnknownEndpoint,
                    404,
                    what(&format!("action {value:?} not in the API description")),
                ));
            }
            for op in ops {
                if !judged.candidates.iter().any(|c| Arc::ptr_eq(c, op)) {
                    judged.candidates.push(op.clone());
                }
            }
        }
        judged
    }
}

fn read_json(
    path: &[String],
    query: &str,
    content_type: Option<&str>,
    body: &[u8],
    reading: &mut Reading,
) {
    // Frameworks that merge query and body would read a query value.
    if let Some(first) = path.first() {
        let named = Named::new(first);
        let mut seen = Occurrences::default();
        scan_urlencoded(query.as_bytes(), &named, false, "query", &mut seen, reading);
    }
    if body.is_empty() {
        return;
    }
    if let Some(ct) = content_type {
        let (essence, charset_ok) = media(ct);
        if !is_json(&essence) || !charset_ok {
            reading.unread("the body's media type is not JSON in UTF-8");
            return;
        }
    }
    let Ok(doc) = wafi_common::json::from_slice_unique(strip_bom(body)) else {
        reading.unread("the body is not valid JSON with unique keys");
        return;
    };
    let (calls, batch) = match &doc {
        Value::Array(items) if !items.is_empty() && items.len() <= MAX_BATCH => {
            (items.as_slice(), true)
        }
        Value::Array(_) => {
            reading.unread(format!("a batch of no calls or of more than {MAX_BATCH}"));
            return;
        }
        _ => (std::slice::from_ref(&doc), false),
    };
    let mut without = 0;
    for call in calls {
        if !call.is_object() {
            reading.unread("a call is not an object");
            return;
        }
        match at_pointer(call, path, reading) {
            Ok(Some(v)) => match v.as_str().and_then(|s| value_of(s.as_bytes())) {
                Some(v) => reading.see(v),
                None => reading.unread("the action is not a string"),
            },
            Ok(None) => without += 1,
            Err(()) => reading.unread("the body does not have the selector's shape"),
        }
    }
    if batch && (reading.values.len() > 1 || (without > 0 && !reading.values.is_empty())) {
        reading.conflict("a batch of different actions");
    }
}

/// The text of a UTF-8 XML body; a document type or another encoding would
/// let a reader see other names.
fn xml_events(
    body: &[u8],
    mut each: impl FnMut(Event<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let body = strip_bom(body);
    if std::str::from_utf8(body).is_err() || body.contains(&0) {
        return Err("the XML is not UTF-8".into());
    }
    let mut reader = Reader::new(body);
    let (mut depth, mut roots) = (0usize, 0usize);
    loop {
        let event = reader.next_event().map_err(|e| format!("bad XML: {e}"))?;
        match &event {
            Event::Eof => break,
            Event::DocType(_) => return Err("the XML has a document type".into()),
            Event::Decl { encoding, .. } => {
                if encoding.is_some_and(|e| {
                    !e.eq_ignore_ascii_case(b"utf-8") && !e.eq_ignore_ascii_case(b"us-ascii")
                }) {
                    return Err("the XML declares another encoding".into());
                }
            }
            Event::Start(_) => {
                if depth == 0 {
                    roots += 1;
                    if roots > 1 {
                        return Err("the XML has more than one root".into());
                    }
                }
                depth += 1;
                if depth > 64 {
                    return Err("the XML is nested too deeply".into());
                }
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::Text(t) if depth == 0 && !t.trim_ascii().is_empty() => {
                return Err("the XML has text outside its root".into());
            }
            Event::CData(_) | Event::Ref(_) if depth == 0 => {
                return Err("the XML has text outside its root".into());
            }
            _ => {}
        }
        each(event)?;
    }
    if depth != 0 || roots == 0 {
        return Err("the XML is incomplete".into());
    }
    Ok(())
}

/// The one `methodCall/methodName` of an XML-RPC request.
fn xml_rpc_method(body: &[u8]) -> Result<String, String> {
    let mut depth = 0usize;
    let mut names = 0usize;
    let mut inside = false;
    let mut method = Vec::new();
    xml_events(body, |event| {
        match event {
            Event::Start(tag) => {
                if inside {
                    return Err("an element inside methodName".into());
                }
                depth += 1;
                if depth == 1 && tag.name() != b"methodCall" {
                    return Err("not an XML-RPC methodCall".into());
                }
                if tag.local_name().eq_ignore_ascii_case(b"methodName") {
                    names += 1;
                    if names > 1 || depth != 2 || tag.name() != b"methodName" {
                        return Err("methodName is repeated or misplaced".into());
                    }
                    inside = true;
                }
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                inside = false;
            }
            Event::Text(t) | Event::CData(t) if inside => method.extend_from_slice(t),
            Event::Ref(name) if inside => {
                let name = std::str::from_utf8(name).map_err(|_| "bad reference")?;
                if let Some(text) = wafi_inspect::xml::predefined(name) {
                    method.extend_from_slice(text.as_bytes());
                } else if let Some(c) = wafi_inspect::xml::character(name) {
                    method.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                } else {
                    return Err("an entity in methodName".into());
                }
            }
            _ => {}
        }
        if method.len() > MAX_VALUE {
            return Err("methodName is too long".into());
        }
        Ok(())
    })?;
    if names != 1 {
        return Err("no methodName".into());
    }
    value_of(&method)
        .map(str::to_string)
        .ok_or_else(|| "methodName is not plain text".into())
}

/// The local name of the one element in a SOAP envelope's `Body`.
fn soap_operation(body: &[u8]) -> Result<String, String> {
    let mut depth = 0usize;
    let (mut bodies, mut in_body) = (0usize, false);
    let mut operation: Option<String> = None;
    xml_events(body, |event| {
        match event {
            Event::Start(tag) => {
                depth += 1;
                let local = tag.local_name();
                if depth == 1 && local != b"Envelope" {
                    return Err("not a SOAP Envelope".into());
                }
                if depth == 2 && local.eq_ignore_ascii_case(b"Body") {
                    bodies += 1;
                    if bodies > 1 || local != b"Body" {
                        return Err("more than one Body".into());
                    }
                    in_body = true;
                }
                if depth == 3 && in_body {
                    if operation.is_some() {
                        return Err("more than one element in the Body".into());
                    }
                    operation = value_of(local).map(str::to_string);
                    if operation.is_none() {
                        return Err("the operation's name is not plain text".into());
                    }
                }
            }
            Event::End(_) => {
                if depth == 2 {
                    in_body = false;
                }
                depth = depth.saturating_sub(1);
            }
            Event::Text(t) if depth == 2 && in_body && !t.trim_ascii().is_empty() => {
                return Err("text in the Body".into());
            }
            Event::CData(_) | Event::Ref(_) if depth == 2 && in_body => {
                return Err("text in the Body".into());
            }
            _ => {}
        }
        Ok(())
    })?;
    operation.ok_or_else(|| "no element in the Body".into())
}

#[cfg(test)]
mod tests {
    use super::super::{ContractRequest, DeviationKind, Spec};
    use std::collections::BTreeMap;

    const SPEC: &str = r##"
openapi: 3.1.0
info: {title: wp, version: "1"}
components:
  securitySchemes:
    cookieAuth: {type: apiKey, in: cookie, name: wp_session}
security: [{cookieAuth: []}]
paths:
  /wp-admin/admin-ajax.php:
    post:
      x-wafi-selector:
        in: query-or-form
        name: action
        operations:
          heartbeat: {security: []}
          rest_route: {security: [{cookieAuth: [admin]}]}
          save: {deprecated: false}
  /index.php:
    get:
      parameters: [{name: page, in: query}]
      x-wafi-selector:
        in: query
        name: task
        operations:
          list: {security: []}
          delete: {}
        default: {}
  /form:
    post:
      x-wafi-selector:
        in: form
        name: op
        operations:
          view: {security: []}
          drop: {}
  /rpc:
    post:
      security: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [method]
              properties: {method: {type: string}, id: {type: integer}, params: {type: array}}
      x-wafi-selector:
        in: json
        name: /method
        operations:
          ping: {}
          admin.reset: {security: [{cookieAuth: []}]}
  /soap:
    post:
      x-wafi-selector:
        in: header
        name: SOAPAction
        operations:
          "urn:GetUser": {security: []}
          "urn:DeleteUser": {}
  /soap-body:
    post:
      x-wafi-selector:
        in: soap
        operations:
          GetUser: {security: []}
          DeleteUser: {}
  /xmlrpc.php:
    post:
      x-wafi-selector:
        in: xml-rpc
        operations:
          demo.sayHello: {security: []}
          wp.deletePost: {}
"##;

    fn spec() -> Spec {
        Spec::compile(&wafi_common::yaml::to_json(SPEC).unwrap()).unwrap()
    }

    /// The deviation kinds an anonymous request gets, and the matched action.
    fn judge(
        spec: &Spec,
        method: &str,
        path: &str,
        query: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (Vec<DeviationKind>, Option<String>) {
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let claims = BTreeMap::new();
        let req = ContractRequest {
            method,
            path,
            query,
            headers: &headers,
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: false,
            verified_client_cert: false,
        };
        let selector = spec.selector(method, path).expect("a dispatcher");
        let reading = selector.read(query, &headers, body.as_bytes());
        let outcome = spec.evaluate_request_read(&req, Some(&reading));
        (
            outcome.deviations.iter().map(|d| d.kind).collect(),
            outcome.matched.and_then(|m| m.operation.action.clone()),
        )
    }

    const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
    const JSON: (&str, &str) = ("content-type", "application/json");
    const XML: (&str, &str) = ("content-type", "text/xml");

    use DeviationKind::{
        AuthViolation as Auth, ParamLocationConflict as Conflict, ParamValidation as Invalid,
        UnknownEndpoint as Unknown,
    };

    #[test]
    fn each_action_is_an_operation() {
        let s = spec();
        let ajax = |query: &str, body: &str| {
            judge(&s, "POST", "/wp-admin/admin-ajax.php", query, &[FORM], body)
        };
        assert_eq!(
            ajax("action=heartbeat", ""),
            (vec![], Some("heartbeat".into()))
        );
        assert_eq!(
            ajax("", "action=heartbeat"),
            (vec![], Some("heartbeat".into()))
        );
        assert_eq!(
            ajax("", "action=save&x=1"),
            (vec![Auth], Some("save".into()))
        );
        assert_eq!(ajax("", "action=rest_route").0, vec![Auth]);
        // Unlisted, and none named, without a default: closed.
        assert_eq!(ajax("", "action=other"), (vec![Unknown], None));
        assert_eq!(ajax("", "x=1").0, vec![Unknown]);
        // With a default: its rules (here, authentication).
        let index = |query: &str| judge(&s, "GET", "/index.php", query, &[], "");
        assert_eq!(index("task=list&page=2"), (vec![], Some("list".into())));
        assert_eq!(index("task=other").0, vec![Auth]);
        assert_eq!(index("").0, vec![Auth]);
        assert_eq!(index("task=delete").0, vec![Auth]);
    }

    /// Any second place or spelling is a conflict, and the request is held
    /// to every action it names.
    #[test]
    fn pollution_is_refused_and_held_to_every_action() {
        let s = spec();
        let ajax = |query: &str, body: &str| {
            judge(&s, "POST", "/wp-admin/admin-ajax.php", query, &[FORM], body).0
        };
        for (query, body) in [
            ("action=heartbeat", "action=save"),
            ("action=save", "action=heartbeat"),
            ("action=heartbeat&action=save", ""),
            ("", "action=heartbeat&Action=save"),
            ("", "action=heartbeat&%20action=save"),
            ("", "action=heartbeat&action%00x=save"),
            ("", "action=heartbeat&action[]=save"),
            ("action=heartbeat;action=save", ""),
            ("action=heartbeat&x=1;action=save", ""),
        ] {
            let got = ajax(query, body);
            assert!(got.contains(&Conflict), "{query} {body}: {got:?}");
            assert!(got.contains(&Auth), "{query} {body}: {got:?}");
        }
        // The same value twice is still a conflict.
        assert_eq!(ajax("action=heartbeat", "action=heartbeat"), vec![Conflict]);
        // An encoded spelling of the name is the name.
        let got = judge(&s, "GET", "/index.php", "task=list&ta%73k=delete", &[], "").0;
        assert!(got.contains(&Conflict) && got.contains(&Auth), "{got:?}");
        // A form selector's name in the query, and the reverse.
        let form = |query: &str, body: &str| judge(&s, "POST", "/form", query, &[FORM], body).0;
        assert_eq!(form("", "op=view"), vec![]);
        // A query the form selector does not declare is drift too.
        let got = form("op=view", "op=view");
        assert_eq!(got, vec![Conflict, DeviationKind::SchemaDrift]);
        assert!(form("op=drop", "op=view").contains(&Auth));
        assert!(
            judge(&s, "GET", "/index.php", "task=list", &[FORM], "task=delete")
                .0
                .contains(&Auth)
        );
        // A case variant may run the listed action: its rules apply too.
        assert_eq!(
            judge(&s, "GET", "/index.php", "task=DELETE", &[], "").0,
            vec![Auth]
        );
        // A body without a type is read by some applications only.
        let got = judge(&s, "POST", "/form", "", &[], "op=view").0;
        assert!(got.contains(&Conflict), "{got:?}");
    }

    #[test]
    fn form_bodies_of_other_types_cannot_hide_the_action() {
        let s = spec();
        let multipart = ("content-type", "multipart/form-data; boundary=XX");
        let part =
            |v: &str| format!("--XX\r\nContent-Disposition: form-data; name=\"op\"\r\n\r\n{v}\r\n");
        let body = part("view") + "--XX--\r\n";
        assert_eq!(
            judge(&s, "POST", "/form", "", &[multipart], &body).0,
            vec![]
        );
        let twice = part("view") + &part("drop") + "--XX--\r\n";
        let got = judge(&s, "POST", "/form", "", &[multipart], &twice).0;
        assert!(got.contains(&Conflict) && got.contains(&Auth), "{got:?}");
        let truncated = part("view");
        let got = judge(&s, "POST", "/form", "", &[multipart], &truncated).0;
        assert!(got.contains(&Invalid) && got.contains(&Auth), "{got:?}");
        for ct in [
            "application/json",
            "text/plain",
            "application/x-www-form-urlencoded; charset=ibm037",
        ] {
            let got = judge(&s, "POST", "/form", "", &[("content-type", ct)], "op=view").0;
            assert!(
                got.contains(&Invalid) && got.contains(&Auth),
                "{ct}: {got:?}"
            );
        }
        // A JSON body beside a query selector must not name it.
        let got = judge(
            &s,
            "POST",
            "/wp-admin/admin-ajax.php",
            "action=heartbeat",
            &[JSON],
            r#"{"action":"save"}"#,
        )
        .0;
        assert!(got.contains(&Conflict) && got.contains(&Auth), "{got:?}");
    }

    #[test]
    fn json_rpc_calls_and_batches() {
        let s = spec();
        let rpc = |body: &str| judge(&s, "POST", "/rpc", "", &[JSON], body);
        assert_eq!(
            rpc(r#"{"method":"ping","id":1}"#),
            (vec![], Some("ping".into()))
        );
        assert_eq!(rpc(r#"{"method":"admin.reset"}"#).0, vec![Auth]);
        assert_eq!(rpc(r#"{"method":"shutdown"}"#).0, vec![Unknown]);
        assert_eq!(
            rpc(r#"[{"method":"ping","id":1},{"method":"ping","id":2}]"#).0,
            vec![]
        );
        for mixed in [
            r#"[{"method":"ping"},{"method":"admin.reset"}]"#,
            r#"[{"method":"ping"},{"id":2}]"#,
        ] {
            assert!(rpc(mixed).0.contains(&Conflict), "{mixed}");
        }
        assert!(
            rpc(r#"[{"method":"ping"},{"method":"admin.reset"}]"#)
                .0
                .contains(&Auth)
        );
        // Keys a case-blind decoder merges, duplicate keys, other shapes.
        let got = rpc(r#"{"method":"ping","Method":"admin.reset"}"#).0;
        assert!(got.contains(&Conflict), "{got:?}");
        for unreadable in [
            r#"{"method":"ping","method":"admin.reset"}"#,
            r#"{"method":["admin.reset"]}"#,
            r#"[]"#,
            r#""ping""#,
            r#"{"method":"ping""#,
        ] {
            let got = rpc(unreadable).0;
            assert!(
                got.contains(&Invalid) && got.contains(&Auth),
                "{unreadable}: {got:?}"
            );
        }
        // Not JSON by its type; a query of the same name.
        let got = judge(&s, "POST", "/rpc", "", &[FORM], r#"{"method":"ping"}"#).0;
        assert!(got.contains(&Invalid), "{got:?}");
        let got = judge(
            &s,
            "POST",
            "/rpc",
            "method=admin.reset",
            &[JSON],
            r#"{"method":"ping"}"#,
        )
        .0;
        assert!(got.contains(&Conflict), "{got:?}");
    }

    /// Each call of a batch is held to the endpoint's body schema.
    #[test]
    fn batch_bodies_are_held_to_the_schema() {
        let s = spec();
        let op = s.selector("POST", "/rpc").unwrap().operations["ping"].clone();
        let check = |body: &str| {
            op.evaluate_body_contract(Some("application/json"), body.as_bytes(), &[], &[])
        };
        assert!(check(r#"[{"method":"ping","id":1},{"method":"ping","id":2}]"#).is_empty());
        assert!(check(r#"{"method":"ping"}"#).is_empty());
        let bad = check(r#"[{"method":"ping"},{"method":"ping","id":"x"}]"#);
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert_eq!(bad[0].kind, Invalid);
    }

    #[test]
    fn soap_and_xml_rpc() {
        let s = spec();
        let soap = |action: &str, extra: &[(&str, &str)]| {
            let mut headers = vec![("soapaction", action)];
            headers.extend_from_slice(extra);
            judge(&s, "POST", "/soap", "", &headers, "<e/>").0
        };
        assert_eq!(soap("\"urn:GetUser\"", &[]), vec![]);
        assert_eq!(soap("urn:DeleteUser", &[]), vec![Auth]);
        for (action, extra) in [
            ("urn:GetUser", [("soapaction", "urn:DeleteUser")]),
            ("urn:GetUser", [("soap_action", "x")]),
            (
                "urn:GetUser",
                [(
                    "content-type",
                    "application/soap+xml; action=\"urn:DeleteUser\"",
                )],
            ),
        ] {
            let got = soap(action, &extra);
            if extra[0].0 != "soap_action" {
                assert!(got.contains(&Conflict) && got.contains(&Auth), "{got:?}");
            }
        }
        let envelope = |inner: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Header/><s:Body>{inner}</s:Body></s:Envelope>"
            )
        };
        let body = |inner: &str| judge(&s, "POST", "/soap-body", "", &[XML], &envelope(inner)).0;
        assert_eq!(
            body("<m:GetUser xmlns:m=\"urn:x\"><id>1</id></m:GetUser>"),
            vec![]
        );
        assert_eq!(body("<DeleteUser/>"), vec![Auth]);
        for bad in ["<GetUser/><DeleteUser/>", "text<GetUser/>", ""] {
            let got = body(bad);
            assert!(
                got.contains(&Invalid) && got.contains(&Auth),
                "{bad}: {got:?}"
            );
        }
        let rpc = |body: &str| judge(&s, "POST", "/xmlrpc.php", "", &[XML], body).0;
        let call = |name: &str| {
            format!(
                "<?xml version=\"1.0\"?>\n<methodCall><methodName>{name}</methodName><params/></methodCall>"
            )
        };
        assert_eq!(rpc(&call("demo.sayHello")), vec![]);
        assert_eq!(rpc(&call("demo.<!-- x -->say&#72;ello")), vec![]);
        assert_eq!(rpc(&call("wp.deletePost")), vec![Auth]);
        assert_eq!(rpc(&call("<![CDATA[wp.deletePost]]>")), vec![Auth]);
        assert_eq!(rpc(&call("system.multicall")), vec![Unknown]);
        for bad in [
            "<methodCall><methodName>demo.sayHello</methodName><methodName>wp.deletePost</methodName></methodCall>".to_string(),
            "<methodCall><params><methodName>wp.deletePost</methodName></params></methodCall>".to_string(),
            "<!DOCTYPE m [<!ENTITY a \"wp.deletePost\">]><methodCall><methodName>&a;</methodName></methodCall>".to_string(),
            "<?xml version=\"1.0\" encoding=\"utf-7\"?><methodCall><methodName>demo.sayHello</methodName></methodCall>".to_string(),
            call("demo.sayHello") + "<methodCall><methodName>wp.deletePost</methodName></methodCall>",
            "<methodCall><methodName>demo.sayHello".to_string(),
        ] {
            let got = rpc(&bad);
            assert!(got.contains(&Invalid) && got.contains(&Auth), "{bad}: {got:?}");
        }
    }

    /// Names PHP, ASP.NET and Rack read as the selector's.
    #[test]
    fn names_are_folded_as_backends_do() {
        let named = super::Named::new("rest_route");
        for key in [
            "rest_route",
            "Rest_Route",
            "rest.route",
            " rest route",
            "rest[route",
            "rest_route[0]",
            "rest_route ",
            "rest_route\0x",
        ] {
            assert!(named.matches(key.as_bytes()), "{key:?}");
        }
        for key in ["rest-route", "restroute", "rest_route2", "xrest_route"] {
            assert!(!named.matches(key.as_bytes()), "{key:?}");
        }
    }

    /// A dispatcher reached without a reading is held to every action.
    #[test]
    fn unread_dispatchers_are_closed() {
        let s = spec();
        let err = s.check("GET", "/index.php", "task=list").unwrap_err();
        assert!(matches!(err.status, 400 | 401), "{err:?}");
    }

    #[test]
    fn selectors_are_checked_when_compiled() {
        for (selector, why) in [
            ("{in: cookie, name: a, operations: {x: {}}}", "in"),
            ("{in: query, operations: {x: {}}}", "name"),
            ("{in: query, name: a}", "operations"),
            ("{in: query, name: a, operations: {x: {}, X: {}}}", "case"),
            (
                "{in: query, name: a, operations: {x: {secrity: []}}}",
                "not supported",
            ),
            (
                "{in: query, name: a, operations: {x: {security: 1}}}",
                "list",
            ),
            (
                "{in: query, name: a, operations: {x: {}}, defualt: {}}",
                "unknown field",
            ),
            ("{in: json, name: method, operations: {x: {}}}", "pointer"),
            ("{in: soap, name: a, operations: {x: {}}}", "no name"),
        ] {
            let text = format!(
                "openapi: 3.0.3\npaths: {{/p: {{post: {{x-wafi-selector: {selector}}}}}}}\n"
            );
            let doc = wafi_common::yaml::to_json(&text).unwrap();
            let err = Spec::compile(&doc).err().expect(selector);
            assert!(format!("{err:#}").contains(why), "{selector}: {err:#}");
        }
        let doc = wafi_common::yaml::to_json(
            "openapi: 3.0.3\npaths: {/p: {x-wafi-selector: {}, post: {}}}\n",
        )
        .unwrap();
        assert!(Spec::compile(&doc).is_err());
    }
}
