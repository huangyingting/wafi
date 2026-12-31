//! The carriers of one value: the encodings an application reads alike.
//! Std only: the fuzz target `waf_reencode` includes this file too.

use std::fmt::Write as _;

pub const BOUNDARY: &str = "wafiBoundary7MA4YWxk";
const FORM: &str = "application/x-www-form-urlencoded";
const FIELD: &str = "Content-Disposition: form-data; name=\"q\"";

/// A request carrying the value.
pub struct Req {
    pub uri: String,
    /// `None`: a GET without a body.
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// A spelling of the request: its name, and the request for a value (`None`:
/// the encoding cannot carry that value unchanged).
pub type Carrier = (&'static str, fn(&str) -> Option<Req>);

fn get(query: String) -> Option<Req> {
    Some(Req {
        uri: format!("/search?{query}"),
        content_type: None,
        body: Vec::new(),
    })
}

fn post(content_type: impl Into<String>, body: impl Into<Vec<u8>>) -> Option<Req> {
    Some(Req {
        uri: "/search".into(),
        content_type: Some(content_type.into()),
        body: body.into(),
    })
}

fn percent(v: &str, all: bool, lower: bool, plus: bool) -> String {
    let mut out = String::new();
    for &b in v.as_bytes() {
        if b == b' ' && plus {
            out.push('+');
        } else if !all && (b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
            out.push(char::from(b));
        } else if lower {
            let _ = write!(out, "%{b:02x}");
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `name=value`, the value percent-encoded no further than it must be.
fn pair(v: &str) -> String {
    format!("q={}", percent(v, false, false, false))
}

fn form(body: String) -> Option<Req> {
    post(FORM, body)
}

/// One part: its header lines and its data.
fn multipart(parts: &[(&str, &str)]) -> Vec<u8> {
    let mut body = String::new();
    for (headers, data) in parts {
        let _ = write!(body, "--{BOUNDARY}\r\n{headers}\r\n\r\n{data}\r\n");
    }
    let _ = write!(body, "--{BOUNDARY}--\r\n");
    body.into_bytes()
}

fn multipart_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

fn parts(content_type: impl Into<String>, list: &[(&str, &str)]) -> Option<Req> {
    if list.iter().any(|(_, data)| data.contains(BOUNDARY)) {
        return None;
    }
    post(content_type, multipart(list))
}

fn field(headers: &str, v: &str) -> Option<Req> {
    parts(multipart_type(), &[(headers, v)])
}

#[derive(Clone, Copy)]
enum Escapes {
    Needed,
    All,
    Mixed,
}

fn string(v: &str, escapes: Escapes) -> String {
    let mut out = String::from("\"");
    for (i, c) in v.chars().enumerate() {
        let unicode = match escapes {
            Escapes::All => true,
            Escapes::Mixed => i % 2 == 0,
            Escapes::Needed => false,
        };
        if unicode {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
            continue;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '/' if matches!(escapes, Escapes::Mixed) => out.push_str("\\/"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `{"q": value}`.
fn object(v: &str, escapes: Escapes) -> String {
    format!("{{\"q\":{}}}", string(v, escapes))
}

fn json(body: String) -> Option<Req> {
    post("application/json", body)
}

fn json_as(content_type: &str, v: &str) -> Option<Req> {
    post(content_type, object(v, Escapes::All))
}

/// XML 1.0's characters; a document cannot carry the others at all.
fn xml_chars(v: &str) -> bool {
    v.chars().all(|c| {
        matches!(c, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
    })
}

/// A document whose element `q` holds `text`, which spells `v`.
fn xml(content_type: &str, v: &str, text: String) -> Option<Req> {
    xml_chars(v).then_some(())?;
    post(
        content_type,
        format!("<?xml version=\"1.0\"?><request><q>{text}</q></request>"),
    )
}

fn entity(c: char, out: &mut String) {
    match c {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '"' => out.push_str("&quot;"),
        '\'' => out.push_str("&apos;"),
        '\r' => out.push_str("&#13;"),
        c => out.push(c),
    }
}

fn entities(v: &str) -> String {
    v.chars().fold(String::new(), |mut out, c| {
        entity(c, &mut out);
        out
    })
}

fn references(v: &str) -> String {
    v.chars().fold(String::new(), |mut out, c| {
        let _ = write!(out, "&#x{:x};", u32::from(c));
        out
    })
}

/// The characters one by one, `between` them something a parser drops.
fn split(v: &str, between: &str) -> String {
    let mut out = String::new();
    for c in v.chars() {
        entity(c, &mut out);
        out.push_str(between);
    }
    out
}

/// A parser turns a CR in a CDATA section into LF: another value.
fn cdata(v: &str, pieces: bool) -> Option<String> {
    (!v.contains('\r')).then_some(())?;
    Some(if pieces {
        v.chars().fold(String::new(), |mut out, c| {
            let _ = write!(out, "<![CDATA[{c}]]>");
            out
        })
    } else {
        format!("<![CDATA[{}]]>", v.replace("]]>", "]]]]><![CDATA[>"))
    })
}

/// The parameter `q` with the value, every way compared. The first of each
/// family (query, form, multipart, JSON, XML) is its usual spelling.
pub const CARRIERS: &[Carrier] = &[
    ("query", |v| get(pair(v))),
    ("query, every byte percent-encoded", |v| {
        get(format!("q={}", percent(v, true, false, false)))
    }),
    ("query, lowercase hex and +", |v| {
        get(format!("q={}", percent(v, false, true, true)))
    }),
    ("query, after other parameters", |v| {
        get(format!("lang=en&page=2&{}", pair(v)))
    }),
    ("query, before another parameter", |v| {
        get(format!("{}&lang=en", pair(v)))
    }),
    ("query, empty parameters around", |v| {
        get(format!("&&{}&&", pair(v)))
    }),
    ("query, the parameter twice", |v| {
        get(format!("q=ok&{}", pair(v)))
    }),
    ("query, name percent-encoded", |v| {
        get(format!("%71={}", percent(v, false, false, false)))
    }),
    ("query, array name", |v| {
        get(format!("q[]={}", percent(v, false, false, false)))
    }),
    ("form", |v| form(pair(v))),
    ("form, every byte percent-encoded", |v| {
        form(format!("q={}", percent(v, true, false, false)))
    }),
    ("form, lowercase hex and +", |v| {
        form(format!("q={}", percent(v, false, true, true)))
    }),
    ("form, after another field", |v| {
        form(format!("name=Alex&{}", pair(v)))
    }),
    ("form, empty parameters around", |v| {
        form(format!("&&{}&&", pair(v)))
    }),
    ("form, the parameter twice", |v| {
        form(format!("{}&q=ok", pair(v)))
    }),
    ("form, with a charset", |v| {
        post(format!("{FORM}; charset=UTF-8"), pair(v))
    }),
    ("form, space before the semicolon", |v| {
        post(format!("{FORM} ; charset=utf-8"), pair(v))
    }),
    ("form, type in upper case", |v| {
        post(FORM.to_ascii_uppercase(), pair(v))
    }),
    ("multipart", |v| field(FIELD, v)),
    ("multipart, quoted boundary", |v| {
        parts(
            format!("multipart/form-data; boundary=\"{BOUNDARY}\""),
            &[(FIELD, v)],
        )
    }),
    ("multipart, charset before the boundary", |v| {
        parts(
            format!("multipart/form-data; charset=UTF-8; boundary={BOUNDARY}"),
            &[(FIELD, v)],
        )
    }),
    ("multipart, Java's quoted boundary", |v| {
        const JAVA: &str = "----=_Part_1_123.456";
        (!v.contains(JAVA)).then_some(())?;
        post(
            format!("multipart/form-data; boundary=\"{JAVA}\""),
            format!("--{JAVA}\r\n{FIELD}\r\n\r\n{v}\r\n--{JAVA}--\r\n"),
        )
    }),
    ("multipart, no space before the boundary", |v| {
        parts(
            format!("multipart/form-data;boundary={BOUNDARY}"),
            &[(FIELD, v)],
        )
    }),
    ("multipart, type in mixed case", |v| {
        parts(
            format!("Multipart/Form-Data; boundary={BOUNDARY}"),
            &[(FIELD, v)],
        )
    }),
    ("multipart, header name in lower case", |v| {
        field("content-disposition: form-data; name=\"q\"", v)
    }),
    ("multipart, header name in upper case", |v| {
        field("CONTENT-DISPOSITION: form-data; name=\"q\"", v)
    }),
    ("multipart, header without spaces", |v| {
        field("Content-Disposition:form-data;name=\"q\"", v)
    }),
    ("multipart, space before the semicolon", |v| {
        field("Content-Disposition: form-data ; name=\"q\"", v)
    }),
    ("multipart, unquoted name", |v| {
        field("Content-Disposition: form-data; name=q", v)
    }),
    ("multipart, another part header", |v| {
        field(
            "X-Request-Part: 1\r\nContent-Disposition: form-data; name=\"q\"",
            v,
        )
    }),
    ("multipart, text part", |v| {
        field(
            "Content-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset=utf-8",
            v,
        )
    }),
    ("multipart, JSON part", |v| {
        field(
            "Content-Disposition: form-data; name=\"q\"\r\nContent-Type: application/json",
            v,
        )
    }),
    ("multipart, no CRLF after the last boundary", |v| {
        let mut req = field(FIELD, v)?;
        req.body.truncate(req.body.len() - 2);
        Some(req)
    }),
    ("multipart, after a file and a field", |v| {
        parts(
            multipart_type(),
            &[
                (
                    "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain",
                    "hello",
                ),
                ("Content-Disposition: form-data; name=\"name\"", "Alex"),
                (FIELD, v),
            ],
        )
    }),
    ("json", |v| json(object(v, Escapes::Needed))),
    ("json, \\u escapes", |v| json(object(v, Escapes::All))),
    ("json, mixed escapes", |v| json(object(v, Escapes::Mixed))),
    ("json, pretty-printed", |v| {
        json(format!(
            "{{\r\n\t\"lang\" : \"en\",\r\n\t\"q\" : {}\r\n}}\r\n",
            string(v, Escapes::Needed)
        ))
    }),
    ("json, escaped name", |v| {
        json(format!("{{\"\\u0071\":{}}}", string(v, Escapes::Needed)))
    }),
    ("json, the name twice", |v| {
        json(format!(
            "{{\"q\":\"ok\",\"q\":{}}}",
            string(v, Escapes::Needed)
        ))
    }),
    ("json, nested", |v| {
        json(format!(
            "{{\"a\":{{\"b\":[{}]}}}}",
            string(v, Escapes::Needed)
        ))
    }),
    ("json, a string alone", |v| json(string(v, Escapes::All))),
    ("json, with a byte-order mark", |v| {
        json(format!("\u{feff}{}", object(v, Escapes::Needed)))
    }),
    ("json, with a charset", |v| {
        json_as("application/json; charset=utf-8", v)
    }),
    ("json, type in mixed case", |v| {
        json_as("Application/JSON", v)
    }),
    ("json, as reports+json", |v| {
        json_as("application/reports+json", v)
    }),
    ("json, as csp-report", |v| {
        json_as("application/csp-report", v)
    }),
    // What `navigator.sendBeacon` sends; its endpoints parse it as JSON.
    ("json, as text/plain", |v| json_as("text/plain", v)),
    ("xml", |v| xml("application/xml", v, entities(v))),
    ("xml, as text/xml", |v| xml("text/xml", v, entities(v))),
    ("xml, as soap+xml", |v| {
        xml("application/soap+xml", v, references(v))
    }),
    ("xml, type in upper case", |v| {
        xml("APPLICATION/XML", v, references(v))
    }),
    ("xml, with a charset", |v| {
        xml("application/xml; charset=utf-8", v, entities(v))
    }),
    ("xml, character references", |v| {
        xml("application/xml", v, references(v))
    }),
    ("xml, CDATA", |v| {
        xml("application/xml", v, cdata(v, false)?)
    }),
    ("xml, a CDATA section a character", |v| {
        xml("application/xml", v, cdata(v, true)?)
    }),
    ("xml, split by comments", |v| {
        xml("application/xml", v, split(v, "<!-- a -->"))
    }),
    ("xml, split by processing instructions", |v| {
        xml("application/xml", v, split(v, "<?a?>"))
    }),
    ("xml, namespace prefixes, no declaration", |v| {
        xml_chars(v).then_some(())?;
        post(
            "application/xml",
            format!(
                "<a:request xmlns:a=\"urn:x\"><a:q>{}</a:q></a:request>",
                entities(v)
            ),
        )
    }),
];

fn file(content_type: &str, headers: &str) -> Option<Req> {
    post(content_type, multipart(&[(headers, "hello")]))
}

fn disposition(name: &str) -> String {
    format!("Content-Disposition: form-data; name=\"f\"; filename=\"{name}\"")
}

/// A file part named by the value, every way compared. Only values without
/// quotes, backslashes before quotes and control characters are one name in
/// all of them.
pub const FILE_CARRIERS: &[Carrier] = &[
    ("file", |n| file(&multipart_type(), &disposition(n))),
    ("file, quoted boundary", |n| {
        file(
            &format!("multipart/form-data; boundary=\"{BOUNDARY}\""),
            &disposition(n),
        )
    }),
    ("file, header name in lower case", |n| {
        file(
            &multipart_type(),
            &format!("content-disposition: form-data; name=\"f\"; filename=\"{n}\""),
        )
    }),
    ("file, filename before name", |n| {
        file(
            &multipart_type(),
            &format!("Content-Disposition: form-data; filename=\"{n}\"; name=\"f\""),
        )
    }),
    ("file, with a content type", |n| {
        file(
            &multipart_type(),
            &format!("{}\r\nContent-Type: image/png", disposition(n)),
        )
    }),
    ("file, after a field", |n| {
        post(
            multipart_type(),
            multipart(&[
                ("Content-Disposition: form-data; name=\"name\"", "Alex"),
                (&disposition(n), "hello"),
            ]),
        )
    }),
];
