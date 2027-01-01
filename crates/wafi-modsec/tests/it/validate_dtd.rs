//! `@validateDTD` (v3, `operators/validate_dtd.cc`): the XML body validated
//! against a DTD file. The rule matches an invalid document, and, as in v3,
//! when there is no document to validate (no XML body, one with an error,
//! SecParseXmlIntoArgs OnlyArgs) or the DTD cannot be read. A DTD file that
//! does not exist fails the load.

use wafi_common::scratch::Scratch;
use wafi_modsec::ModSecurity;

const DTD: &str = "<!ELEMENT Envelope (Header?,Body)>\n\
    <!ELEMENT Header (#PCDATA)>\n\
    <!ELEMENT Body (getInput)>\n\
    <!ELEMENT getInput (id)>\n\
    <!ELEMENT id (#PCDATA)>\n\
    <!ATTLIST id type CDATA #REQUIRED>\n";

const VALID: &str = "<?xml version=\"1.0\"?>\n<!DOCTYPE Envelope SYSTEM \"SoapEnvelope.dtd\">\n\
    <Envelope>\n  <Body><getInput><id type=\"string\">12</id></getInput></Body>\n</Envelope>";

fn dtd_file(text: &str) -> Scratch {
    let file = Scratch::file("wafi-modsec-dtd", "dtd");
    std::fs::write(&file, text).unwrap();
    file
}

/// The status of a request with `body` against `@validateDTD` of `dtd`.
fn status(dtd: &str, extra: &str, content_type: &str, body: &str) -> Option<u16> {
    let file = dtd_file(dtd);
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{extra}\n\
         SecRule REQUEST_HEADERS:Content-Type \"^text/xml$\" \
           \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule XML \"@validateDTD {}\" \"id:2,phase:2,deny,status:403\"",
        file.path().display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", content_type).unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn a_valid_document_passes_and_an_invalid_one_matches() {
    assert_eq!(status(DTD, "", "text/xml", VALID), None);
    for invalid in [
        VALID.replace("Body>", "xBody>"),
        VALID.replace(" type=\"string\"", ""),
        VALID.replace("<id ", "<id lang=\"en\" "),
        VALID.replace("<Body>", "<Body>text"),
    ] {
        assert_eq!(
            status(DTD, "", "text/xml", &invalid),
            Some(403),
            "{invalid}"
        );
    }
}

/// As v3: no document tree is a match.
#[test]
fn no_document_is_a_match() {
    // Not well formed; not XML at all; XML 1.1, which is refused.
    assert_eq!(
        status(DTD, "", "text/xml", &VALID.replace("</Envelope>", "")),
        Some(403)
    );
    assert_eq!(status(DTD, "", "text/plain", "a=1"), Some(403));
    assert_eq!(
        status(DTD, "", "text/xml", &VALID.replace("1.0", "1.1")),
        Some(403)
    );
    // OnlyArgs builds no tree.
    let only_args = "SecParseXmlIntoArgs OnlyArgs";
    assert_eq!(status(DTD, only_args, "text/xml", VALID), Some(403));
    assert_eq!(
        status(DTD, "SecParseXmlIntoArgs On", "text/xml", VALID),
        None
    );
}

/// A DTD that cannot be read matches every request (v3: "Failed to load
/// DTD"); one that does not exist fails the load.
#[test]
fn a_dtd_that_cannot_be_read_matches_and_a_missing_one_fails_the_load() {
    let bad = DTD.replace("ATTLIST", "ATLIST");
    assert_eq!(status(&bad, "", "text/xml", VALID), Some(403));
    assert!(ModSecurity::from_string(
        "SecRule XML \"@validateDTD /nonexistent/x.dtd\" \"id:2,phase:2,deny\""
    )
    .is_err());
}

/// A document is validated in time linear in its size, whatever the
/// content model: no backtracking over a model like `(a*, a*)*`.
#[test]
fn validation_is_linear_in_the_document() {
    let dtd = "<!ELEMENT r ((a*, a*)*, b)><!ELEMENT a EMPTY><!ELEMENT b EMPTY>";
    let body = format!("<r>{}<c/></r>", "<a/>".repeat(50_000));
    let started = std::time::Instant::now();
    assert_eq!(status(dtd, "", "text/xml", &body), Some(403));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn dtd_huge_model_and_epsilon_chains_are_bounded() {
    // Exceeding MAX_MODEL_PARTICLES (1024) fails DTD loading closed (matches 403).
    let huge_seq = (0..1100).map(|_| "a?").collect::<Vec<_>>().join(",");
    let huge_dtd = format!("<!ELEMENT r ({huge_seq})><!ELEMENT a EMPTY>");
    assert_eq!(status(&huge_dtd, "", "text/xml", "<r><a/></r>"), Some(403));

    // A large but valid model (800 optional particles) builds and runs linearly.
    let big_seq = (0..800).map(|_| "a?").collect::<Vec<_>>().join(",");
    let big_dtd = format!("<!ELEMENT r ({big_seq})><!ELEMENT a EMPTY>");
    let started = std::time::Instant::now();
    assert_eq!(status(&big_dtd, "", "text/xml", "<r><a/><a/></r>"), None);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn xml_1_0_whitespace_c0_and_invalid_utf8_rejected() {
    let dtd = "<!ELEMENT r (a)><!ELEMENT a (#PCDATA)>";
    // Valid baseline.
    assert_eq!(status(dtd, "", "text/xml", "<r><a>ok</a></r>"), None);
    // Form Feed (0x0C) is not XML 1.0 whitespace.
    assert_eq!(
        status(dtd, "", "text/xml", "<r>\x0c<a>ok</a></r>"),
        Some(403)
    );
    assert_eq!(
        status(dtd, "", "text/xml", "\x0c<r><a>ok</a></r>"),
        Some(403)
    );
    // Raw C0 control bytes (0x01, 0x0B) are forbidden in XML 1.0.
    assert_eq!(status(dtd, "", "text/xml", "<r><a>\x01</a></r>"), Some(403));
    assert_eq!(status(dtd, "", "text/xml", "<r><a>\x0b</a></r>"), Some(403));
    // Non-characters U+FFFE and U+FFFF are forbidden in XML 1.0.
    assert_eq!(
        status(dtd, "", "text/xml", "<r><a>\u{fffe}</a></r>"),
        Some(403)
    );
    assert_eq!(
        status(dtd, "", "text/xml", "<r><a>\u{ffff}</a></r>"),
        Some(403)
    );
    // Undeclared invalid UTF-8 is rejected, whereas declared ISO-8859-1 passes.
    let file = dtd_file(dtd);
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule REQUEST_HEADERS:Content-Type \"^text/xml$\" \
           \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule XML \"@validateDTD {}\" \"id:2,phase:2,deny,status:403\"",
        file.path().display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    let run_bytes = |raw: &[u8]| {
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "text/xml").unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(raw).unwrap();
        tx.process_request_body().unwrap();
        tx.intervention().map(|i| i.status)
    };
    assert_eq!(run_bytes(b"<r><a>caf\xe9</a></r>"), Some(403));
    assert_eq!(
        run_bytes(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r><a>caf\xe9</a></r>"),
        None
    );
}

#[test]
fn empty_prolog_comment_and_cdata_end_strictly_enforced() {
    let dtd = "<!ELEMENT r (e,t)><!ELEMENT e EMPTY><!ELEMENT t (#PCDATA)>";
    assert_eq!(status(dtd, "", "text/xml", "<r><e/><t>ok</t></r>"), None);
    for invalid in [
        // EMPTY must reject comments and PIs.
        "<r><e><!--x--></e><t>ok</t></r>",
        "<r><e><?pi x?></e><t>ok</t></r>",
        // Comment must reject `--` inside and `--->`.
        "<r><e/><t><!--a--b-->ok</t></r>",
        "<r><e/><t><!--a--->ok</t></r>",
        // Literal `]]>` forbidden in text.
        "<r><e/><t>a]]>b</t></r>",
        // Text / CDATA outside root.
        "junk<r><e/><t>ok</t></r>",
        "<![CDATA[x]]><r><e/><t>ok</t></r>",
        "<r><e/><t>ok</t></r>junk",
        // Duplicate or lowercase DOCTYPE.
        "<!DOCTYPE r><!DOCTYPE r><r><e/><t>ok</t></r>",
        "<!doctype r><r><e/><t>ok</t></r>",
        // XML declaration not at byte 0, or `<?XML` PI target.
        " <?xml version=\"1.0\"?><r><e/><t>ok</t></r>",
        "<?XML version=\"1.0\"?><r><e/><t>ok</t></r>",
    ] {
        assert_eq!(
            status(dtd, "", "text/xml", invalid),
            Some(403),
            "expected rejection for: {invalid}"
        );
    }
}

#[test]
fn non_cdata_attribute_whitespace_padding_rejected() {
    let dtd = "<!ELEMENT r EMPTY>\n\
        <!ATTLIST r tok NMTOKEN #IMPLIED id ID #IMPLIED en (a|b) #IMPLIED fx CDATA #FIXED \"v\">";
    assert_eq!(
        status(
            dtd,
            "",
            "text/xml",
            "<r tok=\"abc\" id=\"x1\" en=\"a\" fx=\"v\"/>"
        ),
        None
    );
    for invalid in [
        "<r tok=\" abc \"/>",
        "<r id=\" x1 \"/>",
        "<r en=\" a \"/>",
        "<r fx=\" v \"/>",
    ] {
        assert_eq!(
            status(dtd, "", "text/xml", invalid),
            Some(403),
            "expected padded attribute rejection for: {invalid}"
        );
    }
}
