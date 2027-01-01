//! `application/x-www-form-urlencoded` and `multipart/form-data` bodies
//! held to the request body schema the contract declares for them, and to
//! the `readOnly` properties of every declared body.
//!
//! A form is strings: each field is read as its property's type says (a
//! number, a boolean, a list of repeated fields, a JSON document for an
//! object) and the resulting object is validated as a JSON body is. A file
//! part stands for a string of its size, so `maxLength` bounds its bytes.

use std::collections::BTreeMap;

use wafi_common::codec::percent::decode_form_part;
use wafi_common::json::{Map, Value};

use super::contract::{ContractDeviation, DeviationKind, Operation, ScalarType, coerce_scalar};
use super::selector::{media, multipart_ambiguous};

pub(super) const URLENCODED: &str = "application/x-www-form-urlencoded";
pub(super) const MULTIPART: &str = "multipart/form-data";

/// More fields than this and a form is refused (Rack's default is 4096).
const MAX_FIELDS: usize = 10_000;
/// Properties read from one schema, and how deep its combinators are read.
const MAX_PROPERTIES: usize = 512;
const MAX_SCHEMA_DEPTH: usize = 8;

/// Whether `essence` is a form media type.
pub(super) fn form_media(essence: &str) -> Option<&'static str> {
    [URLENCODED, MULTIPART].into_iter().find(|m| *m == essence)
}

/// How a property's text is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Field {
    Scalar(ScalarType),
    /// Repeated fields, each also split at `split` when the encoding joins
    /// them into one.
    Array {
        item: Box<Field>,
        split: Option<char>,
    },
    Object,
    File,
    /// No type: any text, or a file.
    Any,
}

/// The schema of one declared form media type.
pub(super) struct FormBody {
    pub(super) media: &'static str,
    pub(super) validator: crate::json_schema::Validator,
    pub(super) shape: Shape,
}

/// The properties of a form schema, and what undeclared fields hold.
#[derive(Default)]
pub(super) struct Shape {
    fields: BTreeMap<String, Field>,
    additional: Option<Field>,
}

/// The [`Shape`] of `schema`, with the `encoding` object of its media type.
pub(super) fn shape<'a>(
    schema: &'a Value,
    encoding: &'a Value,
    resolve: &impl Fn(&'a Value) -> &'a Value,
) -> Shape {
    let mut out = Shape::default();
    collect(schema, encoding, resolve, &mut out, 0);
    out
}

fn collect<'a>(
    schema: &'a Value,
    encoding: &'a Value,
    resolve: &impl Fn(&'a Value) -> &'a Value,
    out: &mut Shape,
    depth: usize,
) {
    if depth >= MAX_SCHEMA_DEPTH {
        return;
    }
    let schema = resolve(schema);
    for combiner in ["allOf", "oneOf", "anyOf"] {
        for sub in schema[combiner].as_array().into_iter().flatten() {
            collect(sub, encoding, resolve, out, depth + 1);
        }
    }
    for (name, property) in schema["properties"].as_object().into_iter().flatten() {
        if out.fields.len() >= MAX_PROPERTIES {
            return;
        }
        let found = field(property, &encoding[name.as_str()], resolve, 0);
        match out.fields.get(name) {
            // Branches that disagree: the validator decides on the text.
            Some(known) if *known != found => {
                out.fields.insert(name.clone(), Field::Any);
            }
            Some(_) => {}
            None => {
                out.fields.insert(name.clone(), found);
            }
        }
    }
    let additional = &schema["additionalProperties"];
    if additional.as_object().is_some() {
        out.additional = Some(field(additional, &Value::Null, resolve, 0));
    }
}

/// The type a schema names (`type: [integer, "null"]` is an integer), read
/// through `allOf`.
fn type_of<'a>(
    schema: &'a Value,
    resolve: &impl Fn(&'a Value) -> &'a Value,
    depth: usize,
) -> Option<&'a str> {
    match &schema["type"] {
        Value::String(t) => Some(t),
        Value::Array(types) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null"),
        _ if depth < MAX_SCHEMA_DEPTH => schema["allOf"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|sub| type_of(resolve(sub), resolve, depth + 1)),
        _ => None,
    }
}

fn field<'a>(
    schema: &'a Value,
    encoding: &'a Value,
    resolve: &impl Fn(&'a Value) -> &'a Value,
    depth: usize,
) -> Field {
    let schema = resolve(schema);
    let binary = schema["format"].as_str() == Some("binary")
        || schema["contentMediaType"].as_str().is_some();
    match type_of(schema, resolve, 0) {
        _ if binary => Field::File,
        Some("integer") => Field::Scalar(ScalarType::Integer),
        Some("number") => Field::Scalar(ScalarType::Number),
        Some("boolean") => Field::Scalar(ScalarType::Boolean),
        Some("string") => Field::Scalar(ScalarType::String),
        Some("object") => Field::Object,
        Some("array") if depth < MAX_SCHEMA_DEPTH => {
            let style = encoding["style"].as_str().unwrap_or("form");
            let explode = encoding["explode"].as_bool().unwrap_or(style == "form");
            let split = match style {
                "spaceDelimited" => Some(' '),
                "pipeDelimited" => Some('|'),
                _ if !explode => Some(','),
                _ => None,
            };
            Field::Array {
                item: Box::new(field(&schema["items"], &Value::Null, resolve, depth + 1)),
                split,
            }
        }
        Some(_) => Field::Any,
        None => Field::Any,
    }
}

/// One field as sent.
struct Sent {
    value: Vec<u8>,
    file: bool,
}

/// The fields of a body, `Err` with why it cannot be held to a schema.
fn urlencoded_fields(body: &[u8]) -> Result<Vec<(String, Sent)>, &'static str> {
    let mut out = Vec::new();
    for pair in body.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
        if out.len() >= MAX_FIELDS {
            return Err("the form has too many fields");
        }
        let eq = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
        let name = decode_form_part(&pair[..eq]);
        let value = decode_form_part(pair.get(eq + 1..).unwrap_or_default());
        out.push((
            String::from_utf8_lossy(&name).into_owned(),
            Sent {
                value: value.into_owned(),
                file: false,
            },
        ));
    }
    Ok(out)
}

fn multipart_fields(
    content_type: &str,
    body: &[u8],
) -> (Vec<(String, Sent)>, Option<&'static str>) {
    let parsed = wafi_modsec::variables::parse_multipart(content_type, body, None);
    let mut problem = multipart_ambiguous(&parsed)
        .then_some("a multipart body applications may read differently");
    if parsed.parts.len() > MAX_FIELDS {
        problem = Some("the form has too many fields");
    }
    let fields = parsed
        .parts
        .into_iter()
        .take(MAX_FIELDS)
        .map(|part| {
            let file = part.is_file();
            (
                part.name,
                Sent {
                    value: part.value,
                    file,
                },
            )
        })
        .collect();
    (fields, problem)
}

/// The path a field name writes in frameworks that nest by name:
/// `user[role]` and `user.role` are `user`, `role`; `tags[]` is `tags`, ``.
fn segments(name: &str) -> Vec<&str> {
    name.split(['[', '.'])
        .map(|s| s.strip_suffix(']').unwrap_or(s))
        .collect()
}

/// Whether a field of these segments writes at or under the `readOnly` path
/// (whose `*` is an optional index).
fn writes(segments: &[&str], path: &[String]) -> bool {
    let mut at = 0;
    path.iter().all(|want| {
        if want == "*" {
            if segments
                .get(at)
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
            {
                at += 1;
            }
            return true;
        }
        let hit = segments.get(at).is_some_and(|s| s == want);
        at += 1;
        hit
    })
}

/// The first `readOnly` property a field writes. Some applications also
/// split a urlencoded body at `;`, so a name after one counts too.
fn read_only_field(
    op: &Operation,
    fields: &[(String, Sent)],
    urlencoded: Option<&[u8]>,
) -> Option<String> {
    if op.read_only_paths.is_empty() {
        return None;
    }
    let after_semicolons = urlencoded
        .into_iter()
        .flat_map(|body| body.split(|&b| b == b'&'))
        .flat_map(|pair| pair.split(|&b| b == b';').skip(1))
        .take(MAX_FIELDS)
        .map(|part| {
            let eq = part.iter().position(|&b| b == b'=').unwrap_or(part.len());
            String::from_utf8_lossy(&decode_form_part(&part[..eq])).into_owned()
        });
    fields
        .iter()
        .map(|(name, _)| name.clone())
        .chain(after_semicolons)
        .find_map(|name| {
            let split = segments(&name);
            op.read_only_paths
                .iter()
                .find(|path| writes(&split, path) || (path.len() == 1 && path[0] == name))
                .map(|path| path.join("."))
        })
}

/// A field also named in the URL with another value, or more than once.
fn url_conflict(fields: &[(String, Sent)], url_params: &[(&str, &str)]) -> Option<String> {
    if url_params.is_empty() {
        return None;
    }
    let mut by_name: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (name, value) in url_params {
        by_name
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value);
    }
    let mut seen = std::collections::BTreeSet::new();
    fields.iter().find_map(|(name, sent)| {
        let folded = name.to_ascii_lowercase();
        let values = by_name.get(&folded)?;
        let first = seen.insert(folded);
        (!first || values.iter().any(|v| v.as_bytes() != sent.value)).then(|| {
            format!(
                "BOLA parameter pollution: form field {:?} conflicts with URL parameter",
                short(name)
            )
        })
    })
}

fn short(name: &str) -> String {
    name.chars().take(64).collect()
}

/// One field's text as its property reads it.
fn read_value(field: &Field, sent: &Sent) -> Result<Value, &'static str> {
    if sent.file {
        return match field {
            Field::File | Field::Any => Ok(Value::String("x".repeat(sent.value.len()))),
            _ => Err("is a file"),
        };
    }
    // Any bytes make a file.
    if *field == Field::File {
        return Ok(Value::String("x".repeat(sent.value.len())));
    }
    let Ok(text) = std::str::from_utf8(&sent.value) else {
        return Err("is not UTF-8");
    };
    Ok(match field {
        Field::Scalar(scalar) => coerce_scalar(text, *scalar),
        Field::Object => wafi_common::json::from_slice_unique(text.as_bytes())
            .unwrap_or_else(|_| Value::String(text.to_owned())),
        Field::Any | Field::File | Field::Array { .. } => Value::String(text.to_owned()),
    })
}

/// The object a form's fields make for `shape`, or the deviation of the
/// field that makes none.
fn instance(shape: &Shape, fields: &[(String, Sent)]) -> Result<Value, ContractDeviation> {
    let mut by_name: BTreeMap<&str, Vec<&Sent>> = BTreeMap::new();
    for (name, sent) in fields {
        // `tags[]` is how many clients repeat the array `tags`.
        let name = match name.strip_suffix("[]") {
            Some(base) if matches!(shape.fields.get(base), Some(Field::Array { .. })) => base,
            _ => name,
        };
        by_name.entry(name).or_default().push(sent);
    }
    let invalid = |name: &str, why: &str| {
        ContractDeviation::new(
            DeviationKind::ParamValidation,
            400,
            format!("form field {:?} {why}", short(name)),
        )
    };
    let mut object = Map::new();
    for (name, sent) in by_name {
        let field = shape
            .fields
            .get(name)
            .or(shape.additional.as_ref())
            .unwrap_or(&Field::Any);
        let value = match field {
            Field::Array { item, split } => {
                let mut items = Vec::new();
                for sent in sent {
                    match split {
                        Some(delimiter) if !sent.file && !sent.value.is_empty() => {
                            for part in sent.value.split(|&b| char::from(b) == *delimiter) {
                                let part = Sent {
                                    value: part.to_vec(),
                                    file: false,
                                };
                                items.push(
                                    read_value(item, &part).map_err(|why| invalid(name, why))?,
                                );
                            }
                        }
                        _ => items.push(read_value(item, sent).map_err(|why| invalid(name, why))?),
                    }
                }
                Value::Array(items)
            }
            // Which of the two an application takes is its framework's
            // choice.
            _ if sent.len() > 1 && shape.fields.contains_key(name) => {
                return Err(ContractDeviation::new(
                    DeviationKind::ParamLocationConflict,
                    400,
                    format!("parameter pollution: repeated form field {:?}", short(name)),
                ));
            }
            _ if sent.len() > 1 => Value::Array(
                sent.iter()
                    .map(|sent| read_value(field, sent))
                    .collect::<Result<_, _>>()
                    .map_err(|why| invalid(name, why))?,
            ),
            _ => read_value(field, sent[0]).map_err(|why| invalid(name, why))?,
        };
        object.insert(name.to_owned(), value);
    }
    Ok(Value::Object(object))
}

/// The deviations of a form body. A body of an undeclared type, on an
/// operation that declares a form, is searched for `readOnly` fields as a
/// urlencoded form too.
pub(super) fn check(
    op: &Operation,
    content_type: Option<&str>,
    body: &[u8],
    url_params: &[(&str, &str)],
) -> Vec<ContractDeviation> {
    let (essence, utf8) = content_type.map_or((String::new(), true), media);
    let declared = form_media(&essence);
    let looks_like_json = matches!(body.trim_ascii_start().first(), Some(b'{' | b'['));
    let media = match declared {
        Some(media) => media,
        None if !op.forms.is_empty()
            && !super::selector::is_json(&essence)
            && !op.body_content_types.contains(&essence)
            && !looks_like_json =>
        {
            URLENCODED
        }
        None => return Vec::new(),
    };
    if op.forms.is_empty() && op.read_only_paths.is_empty() && url_params.is_empty() {
        return Vec::new();
    }
    let form = declared.and_then(|m| op.forms.iter().find(|f| f.media == m));
    let (fields, problem) = if media == MULTIPART {
        multipart_fields(content_type.unwrap_or_default(), body)
    } else {
        match urlencoded_fields(body) {
            Ok(fields) => (fields, None),
            Err(why) => (Vec::new(), Some(why)),
        }
    };

    let mut out = Vec::new();
    let refuse = |why: &str| ContractDeviation::new(DeviationKind::ParamValidation, 400, why);
    if !utf8 {
        out.push(refuse("a form in a charset other than UTF-8"));
    } else if let Some(why) = problem
        && (form.is_some() || !op.read_only_paths.is_empty())
    {
        out.push(refuse(why));
    }
    if let Some(conflict) = url_conflict(&fields, url_params) {
        out.push(ContractDeviation::new(
            DeviationKind::ParamLocationConflict,
            400,
            conflict,
        ));
    }
    let semicolons = (media == URLENCODED).then_some(body);
    if let Some(field) = read_only_field(op, &fields, semicolons) {
        out.push(ContractDeviation::new(
            DeviationKind::ReadOnlyMassAssignment,
            400,
            format!("mass assignment denied: field {field:?} is readOnly in the API contract"),
        ));
    }
    // A partly read form would only be told that it lacks fields.
    if let Some(form) = form
        && problem.is_none()
    {
        match instance(&form.shape, &fields) {
            Ok(instance) => {
                let bytes = wafi_common::json::to_vec(&instance).unwrap_or_default();
                match form.validator.errors_json(&bytes, 5) {
                    Ok(errors) if errors.is_empty() => {}
                    Ok(errors) => out.push(ContractDeviation::invalid_body(&errors)),
                    Err(e) => out.push(refuse(&format!("invalid form: {e}"))),
                }
            }
            Err(deviation) => out.push(deviation),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Spec;

    fn operation(form: &str) -> std::sync::Arc<Operation> {
        let doc = wafi_common::yaml::to_json(&format!(
            "openapi: 3.0.3
info: {{title: f, version: '1'}}
paths:
  /users/{{id}}:
    post:
      requestBody:
        content:
          {form}:
            schema:
              type: object
              required: [name]
              additionalProperties: false
              properties:
                name: {{type: string, maxLength: 5}}
                age: {{type: integer}}
                active: {{type: boolean}}
                tags: {{type: array, items: {{type: string}}}}
                ids: {{type: array, items: {{type: integer}}}}
                avatar: {{type: string, format: binary, maxLength: 8}}
                meta: {{type: object}}
                role: {{type: string, readOnly: true}}
                owner:
                  type: object
                  properties:
                    id: {{type: string, readOnly: true}}
            encoding:
              ids: {{explode: false}}
"
        ))
        .unwrap();
        Spec::compile(&doc)
            .unwrap()
            .find_operation("POST", "/users/1")
            .unwrap()
    }

    fn kinds(op: &Operation, content_type: &str, body: &str) -> Vec<DeviationKind> {
        op.evaluate_body_contract(Some(content_type), body.as_bytes(), &[], &[])
            .into_iter()
            .map(|d| d.kind)
            .collect()
    }

    #[test]
    fn urlencoded_fields_are_typed() {
        use DeviationKind::{ParamLocationConflict, ParamValidation};
        let op = operation(URLENCODED);
        for body in [
            "name=ann&age=3&active=true&tags=a&tags=b&ids=1,2",
            "name=ann&tags[]=a",
            "name=a%2Bb&meta=%7B%22k%22%3A1%7D",
        ] {
            assert_eq!(kinds(&op, URLENCODED, body), [], "{body}");
        }
        for body in [
            "age=3",
            "name=annabel",
            "name=ann&age=three",
            "name=ann&active=on",
            "name=ann&ids=1,x",
            "name=ann&extra=1",
            "name=ann&meta=plain",
            "name=%FF",
            r#"name=ann&meta=%7B%22k%22%3A1%2C%22k%22%3A2%7D"#,
        ] {
            assert_eq!(kinds(&op, URLENCODED, body), [ParamValidation], "{body}");
        }
        assert_eq!(
            kinds(&op, URLENCODED, "name=ann&name=bob"),
            [ParamLocationConflict]
        );
        assert_eq!(
            kinds(&op, &format!("{URLENCODED}; charset=utf-7"), "name=ann"),
            [ParamValidation]
        );
    }

    #[test]
    fn read_only_fields_are_refused_however_nested() {
        use DeviationKind::ReadOnlyMassAssignment;
        let op = operation(URLENCODED);
        for body in [
            "name=a&role=admin",
            "name=a&%72ole=admin",
            "name=a&role[]=admin",
            "name=a&owner[id]=2",
            "name=a&owner.id=2",
            "name=a;role=admin",
        ] {
            let found = kinds(&op, URLENCODED, body);
            assert!(found.contains(&ReadOnlyMassAssignment), "{body}: {found:?}");
        }
        // Under another type, or none, as a form an application may still
        // read.
        for content_type in ["text/plain", ""] {
            let found = kinds(&op, content_type, "name=a&role=admin");
            assert!(
                found.contains(&ReadOnlyMassAssignment),
                "{content_type}: {found:?}"
            );
        }
        let json = kinds(&op, "application/json", r#"{"name":"a","role":"x"}"#);
        assert!(json.contains(&ReadOnlyMassAssignment), "{json:?}");
    }

    #[test]
    fn multipart_parts_are_typed() {
        use DeviationKind::{ParamLocationConflict, ParamValidation, ReadOnlyMassAssignment};
        let op = operation(MULTIPART);
        let ct = "multipart/form-data; boundary=B";
        let part = |name: &str, file: Option<&str>, value: &str| {
            let file = file.map_or_else(String::new, |f| format!("; filename=\"{f}\""));
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\n{value}\r\n"
            )
        };
        let body = |parts: &[String]| format!("{}--B--\r\n", parts.concat());
        let name = part("name", None, "ann");
        let ok = body(&[
            name.clone(),
            part("tags", None, "a"),
            part("tags", None, "b"),
            part("avatar", Some("a.png"), "12345678"),
        ]);
        assert_eq!(kinds(&op, ct, &ok), []);
        for bad in [
            body(&[name.clone(), part("avatar", Some("a.png"), "123456789")]),
            body(&[name.clone(), part("age", Some("a.txt"), "3")]),
            body(&[name.clone(), part("age", None, "x")]),
            format!("junk\r\n{}", body(std::slice::from_ref(&name))),
        ] {
            assert_eq!(kinds(&op, ct, &bad), [ParamValidation], "{bad}");
        }
        assert_eq!(
            kinds(&op, ct, &body(&[name.clone(), name.clone()])),
            [ParamLocationConflict]
        );
        let found = kinds(&op, ct, &body(&[name, part("role", None, "admin")]));
        assert!(found.contains(&ReadOnlyMassAssignment), "{found:?}");
    }

    #[test]
    fn a_field_cannot_contradict_the_url() {
        let op = operation(URLENCODED);
        let path = [("id".to_string(), "1".to_string())];
        let found = op.evaluate_body_contract(Some(URLENCODED), b"name=a&id=2", &path, &[]);
        assert!(
            found
                .iter()
                .any(|d| d.kind == DeviationKind::ParamLocationConflict),
            "{found:?}"
        );
    }

    #[test]
    fn too_many_fields_are_refused() {
        let op = operation(URLENCODED);
        let body = "a=1&".repeat(MAX_FIELDS + 1);
        assert_eq!(
            kinds(&op, URLENCODED, &body),
            [DeviationKind::ParamValidation]
        );
    }

    #[test]
    fn nested_names_match_paths() {
        let path: Vec<String> = ["items", "*", "price"].map(String::from).to_vec();
        for name in [
            "items[0][price]",
            "items[][price]",
            "items.price",
            "items[3].price",
        ] {
            assert!(writes(&segments(name), &path), "{name}");
        }
        for name in ["items", "items[x]", "price", "items[0][cost]"] {
            assert!(!writes(&segments(name), &path), "{name}");
        }
    }
}
