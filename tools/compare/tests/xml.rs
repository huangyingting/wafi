//! `wafi_inspect::xml`, the WAF's XML body reader, against quick-xml 0.41
//! (which it replaced), read as the body processor read it: empty
//! elements expanded, end names checked, attribute values normalized.
//! For random documents and random edits of them, both must refuse, or
//! report the same declaration, DOCTYPE, tags, attributes, text, CDATA
//! and references (adjacent text joined).

use quick_xml::events::Event as Q;
use wafi_compare::{Rng, each, same};
use wafi_inspect::xml::{Event, Reader};

/// A comparable reading of a document: one token per event, or an error.
fn ours(doc: &[u8]) -> Result<Vec<String>, String> {
    let mut reader = Reader::new(doc);
    let mut out: Vec<String> = Vec::new();
    loop {
        let event = reader.next_event().map_err(|e| e.to_string())?;
        let token = match event {
            Event::Eof => break,
            Event::Decl { version, encoding } => format!(
                "decl {:?} {:?}",
                version.map(String::from_utf8_lossy),
                encoding.map(String::from_utf8_lossy)
            ),
            Event::DocType(t) => format!("doctype {}", String::from_utf8_lossy(t).trim()),
            Event::Comment => "comment".into(),
            Event::Pi => "pi".into(),
            Event::Start(tag) => {
                let mut s = format!("start {}", String::from_utf8_lossy(tag.name()));
                for attr in tag.attributes() {
                    let attr = attr.map_err(|e| e.to_string())?;
                    let value = match attr.normalized_value() {
                        Ok(v) => v.into_owned(),
                        Err(wafi_inspect::xml::ValueError::UnknownEntity(n)) => format!("?{n}"),
                        Err(e) => return Err(format!("{e:?}")),
                    };
                    s += &format!(" {}={value:?}", String::from_utf8_lossy(attr.key));
                }
                s
            }
            Event::End(name) => format!("end {}", String::from_utf8_lossy(name)),
            Event::Text(t) => format!("text {}", String::from_utf8_lossy(t)),
            Event::CData(t) => format!("cdata {}", String::from_utf8_lossy(t)),
            Event::Ref(n) => format!("ref {}", String::from_utf8_lossy(n)),
        };
        push(&mut out, token);
    }
    Ok(out)
}

fn theirs(doc: &[u8]) -> Result<Vec<String>, String> {
    let mut reader = quick_xml::Reader::from_reader(doc);
    reader.config_mut().check_end_names = true;
    reader.config_mut().expand_empty_elements = true;
    let mut buf = Vec::new();
    let mut out: Vec<String> = Vec::new();
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|e| e.to_string())?;
        let token = match event {
            Q::Eof => break,
            Q::Decl(d) => format!(
                "decl {:?} {:?}",
                d.version()
                    .ok()
                    .map(|v| String::from_utf8_lossy(&v).into_owned()),
                d.encoding()
                    .and_then(|e| e.ok())
                    .map(|e| String::from_utf8_lossy(&e).into_owned())
            ),
            Q::DocType(t) => format!("doctype {}", String::from_utf8_lossy(&t).trim()),
            Q::Comment(_) => "comment".into(),
            Q::PI(_) => "pi".into(),
            Q::Start(e) => {
                let mut s = format!("start {}", String::from_utf8_lossy(e.name().as_ref()));
                for attr in e.attributes() {
                    let attr = attr.map_err(|e| e.to_string())?;
                    let value = match attr.decoded_and_normalized_value(
                        quick_xml::XmlVersion::Implicit1_0,
                        reader.decoder(),
                    ) {
                        Ok(v) => v.into_owned(),
                        Err(quick_xml::Error::Escape(
                            quick_xml::escape::EscapeError::UnrecognizedEntity(_, n),
                        )) => format!("?{n}"),
                        Err(e) => return Err(e.to_string()),
                    };
                    s += &format!(" {}={value:?}", String::from_utf8_lossy(attr.key.as_ref()));
                }
                s
            }
            Q::End(e) => format!("end {}", String::from_utf8_lossy(e.name().as_ref())),
            Q::Text(t) => format!("text {}", String::from_utf8_lossy(&t)),
            Q::CData(t) => format!("cdata {}", String::from_utf8_lossy(&t)),
            Q::GeneralRef(r) => format!("ref {}", String::from_utf8_lossy(&r)),
            Q::Empty(_) => unreachable!("expanded"),
        };
        push(&mut out, token);
        buf.clear();
    }
    Ok(out)
}

/// Whether a DOCTYPE's text has an internal subset (a `[` outside quotes),
/// as the processor decides it.
fn internal_subset(doctype: &str) -> bool {
    let mut quote = None;
    for c in doctype.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '[' => return true,
            None => {}
        }
    }
    false
}

/// Adjacent text joined; empty text dropped; a declaration whose version
/// is not 1.0 (the processor refuses the document whatever else it says)
/// as one token.
fn push(out: &mut Vec<String>, token: String) {
    if let Some(doctype) = token.strip_prefix("doctype ")
        && internal_subset(doctype)
    {
        out.push("doctype refused".into());
        return;
    }
    if token.starts_with("decl ") && !token.starts_with("decl Some(\"1.0\")") {
        out.push("decl refused".into());
        return;
    }
    if let Some(t) = token.strip_prefix("text ") {
        if t.is_empty() {
            return;
        }
        if let Some(last) = out.last_mut()
            && last.starts_with("text ")
        {
            last.push_str(t);
            return;
        }
    }
    out.push(token);
}

fn pick<'a>(rng: &mut Rng, list: &[&'a str]) -> &'a str {
    list[rng.usize(..list.len())]
}

/// A random document of nested elements with attributes, text, entity
/// and character references, CDATA, comments and PIs.
fn document(rng: &mut Rng) -> String {
    const NAMES: &[&str] = &["a", "b", "item", "x:y", "soap:Body", "n-1", "_z", "é"];
    const TEXT: &[&str] = &[
        "hello", " ", "\n  ", "1 OR 1=1", "<", "&amp;", "&lt;", "&#32;", "&#x41;", "&e;", "]]",
        "\"'", "é", "&#0;", "&", ">", "a\r\nb", "\t",
    ];
    const VALUES: &[&str] = &[
        "1",
        "",
        "a b",
        "&amp;",
        "&#x9;",
        "x\ty\nz\r\nw",
        "&e;",
        "<",
        ">",
        "'",
        "\"",
        "&quot;",
        "&#65;",
        "&",
        "&#xZ;",
    ];
    let mut out = String::new();
    if rng.bool() {
        out += pick(
            rng,
            &[
                "<?xml version=\"1.0\"?>",
                "<?xml version='1.0' encoding='UTF-8'?>",
                "<?xml version=\"1.1\"?>",
                "<?xml encoding=\"x\"?>",
                "<?xml version=\"1.0\" standalone=\"yes\"?>",
            ],
        );
    }
    if rng.u8(..4) == 0 {
        out += pick(
            rng,
            &[
                "<!DOCTYPE a>",
                "<!DOCTYPE a SYSTEM \"x[y]\">",
                "<!DOCTYPE a [<!ENTITY e \"v\">]>",
                "<!doctype a>",
            ],
        );
    }
    fn element(rng: &mut Rng, out: &mut String, depth: usize) {
        let name = pick(rng, NAMES);
        *out += &format!("<{name}");
        for i in 0..rng.usize(0..3) {
            let q = if rng.bool() { '"' } else { '\'' };
            let v = pick(rng, VALUES).replace(q, "");
            *out += &format!(" k{i}={q}{v}{q}");
        }
        if rng.u8(..5) == 0 {
            *out += "/>";
            return;
        }
        *out += ">";
        for _ in 0..rng.usize(0..4) {
            match rng.u8(..6) {
                0 if depth < 4 => element(rng, out, depth + 1),
                1 => *out += &format!("<![CDATA[{}]]>", pick(rng, TEXT)),
                2 => *out += "<!-- c -->",
                3 => *out += "<?pi x?>",
                _ => *out += pick(rng, TEXT),
            }
        }
        *out += &format!("</{name}>");
    }
    element(rng, &mut out, 0);
    out
}

#[test]
fn documents_agree_with_quick_xml() {
    each(
        "xml documents",
        100_000,
        |rng: &mut Rng, _| {
            let doc = document(rng);
            if rng.u8(..3) == 0 {
                let edited = wafi_compare::mutate(rng, doc.as_bytes(), b"<>&;/='\"!?[]- \n");
                return edited;
            }
            doc.into_bytes()
        },
        |doc: &Vec<u8>| {
            let (o, t) = (ours(doc), theirs(doc));
            // Where ours refuses what XML 1.0 forbids and quick-xml took
            // (libxml2, and so ModSecurity v3, refuse them too), plus one
            // deliberate WAF hardening against HTML5 bogus-comment smuggling:
            // `<` or bare quotes in a start tag, a tag or attribute without a
            // name, attributes not separated by white space, a reference to a
            // character XML does not allow, abrupt-closing `<!-->`/`<!--->`
            // comments, malformed, repeated or out-of-prolog DOCTYPEs, a PI
            // without a valid XML Name target, a PI containing `>`, an XML
            // declaration not at the start or malformed, and `]]>` in text.
            const STRICTER: &[&str] = &[
                "`<` in an attribute value",
                // XML 1.0 §3.1: `<` is never legal inside a start tag (`<<b/>`).
                "unexpected `<` in start tag",
                // XML 1.0 §3.1: bare `"`/`'` outside `= "..."` in a start tag
                // (refuses HTML5 bare-quote smuggling `<a ">`).
                "unexpected quote in start tag",
                "a tag without a name",
                "attributes not separated by white space",
                "an attribute value without quotes",
                "invalid character in an attribute name",
                // (quick-xml reads these as references the processor
                // cannot resolve, and refuses the document for them.)
                "`&` without `;`",
                "an attribute without a name",
                // XML 1.0 §2.5: `--` inside comments (refuses HTML5
                // abrupt-closing `<!-->` / `<!--->` which quick-xml swallows
                // up to a later `-->`).
                "a comment with invalid `--`",
                // XML 1.0 §2.8: DOCTYPE is allowed only in the prolog, with
                // white space + root name and only optional `SYSTEM`/`PUBLIC`
                // external IDs and `[intSubset]` before `>`.
                "a DOCTYPE outside the prolog",
                "a DOCTYPE without a name",
                "invalid syntax in DOCTYPE",
                "unexpected quote in DOCTYPE",
                "incomplete external ID in DOCTYPE",
                // XML 1.0 §2.8: `prolog ::= XMLDecl? Misc* (doctypedecl
                // Misc*)?`, one DOCTYPE at most.
                "a duplicate DOCTYPE in the prolog",
                // XML 1.0 §2.8: the XML declaration only at the very start
                // (§2.6 reserves the PI target `xml`).
                "an XML declaration outside the start of the document",
                // XML 1.0 §2.4: CharData holds no `]]>` outside a CDATA
                // section's end.
                "`]]>` in character data",
                // XML 1.0 §2.6: `PITarget ::= Name` (`<?)x?>`, `<?a/b ?>`).
                "a processing instruction without a valid target",
                // Deliberate WAF hardening (Pass-35): XML 1.0 §2.6 permits `>`
                // in PI data, but HTML5 parsers close bogus comments `<?x>` at
                // the first `>`. Refusing `>` in PI data sets `REQBODY_ERROR`
                // and routes `<?x><q>payload</q>?>` to lenient XML salvage.
                "a processing instruction containing `>`",
                "Malformed",
            ];
            // A DOCTYPE with an internal subset: the processor refuses the
            // document there, whatever the readers make of the rest.
            let refused = |events: &Result<Vec<String>, String>| {
                events
                    .as_ref()
                    .is_ok_and(|e| e.iter().any(|t| t == "doctype refused"))
            };
            let cut = |events: &Vec<String>| -> Vec<String> {
                match events.iter().position(|t| t == "doctype refused") {
                    Some(i) => events[..=i].to_vec(),
                    None => events.clone(),
                }
            };
            let no_decl = |e: Vec<String>| -> Vec<String> {
                e.into_iter().filter(|t| !t.starts_with("decl ")).collect()
            };
            if refused(&o) || refused(&t) {
                return match (&o, &t) {
                    (Ok(a), Ok(b)) => same("events", no_decl(cut(a)), no_decl(cut(b))),
                    // (One reader refused, the other found the subset.)
                    _ => Ok(()),
                };
            }
            // XML 1.0 §2.8 spells the keyword `<!DOCTYPE`, and §6 matches
            // a grammar's literal strings exactly (libxml2 refuses
            // `<!doctype` too); quick-xml takes it in any case.
            let other_case_doctype = |e: &str| {
                e.strip_prefix("unknown markup after `<!` at byte ")
                    .and_then(|at| at.parse::<usize>().ok())
                    .and_then(|at| doc.get(at + 2..at + 9))
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"DOCTYPE") && w != b"DOCTYPE")
            };
            match (&o, &t) {
                (Ok(a), Ok(b)) if a == b => Ok(()),
                (Err(e), Ok(_)) if other_case_doctype(e) => Ok(()),
                // A malformed declaration ours refuses, quick-xml read.
                (Ok(a), Ok(b))
                    if a.contains(&"decl refused".to_string())
                        && no_decl(a.clone()) == no_decl(b.clone()) =>
                {
                    Ok(())
                }
                (Ok(a), Ok(b)) => same("events", a, b),
                (Err(_), Err(_)) => Ok(()),
                (Err(e), Ok(_)) if STRICTER.iter().any(|s| e.contains(s)) => Ok(()),
                _ => Err(format!("ours {o:?}\ntheirs {t:?}")),
            }
        },
    );
}
