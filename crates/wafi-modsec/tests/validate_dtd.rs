//! `@validateDTD` (v3, `operators/validate_dtd.cc`): the XML body validated
//! against a DTD file. The rule matches an invalid document, and, as in v3,
//! when there is no document to validate (no XML body, one with an error,
//! SecParseXmlIntoArgs OnlyArgs) or the DTD cannot be read. A DTD file that
//! does not exist fails the load.

use std::io::Write as _;

use wafi_modsec::ModSecurity;

const DTD: &str = "<!ELEMENT Envelope (Header?,Body)>\n\
    <!ELEMENT Header (#PCDATA)>\n\
    <!ELEMENT Body (getInput)>\n\
    <!ELEMENT getInput (id)>\n\
    <!ELEMENT id (#PCDATA)>\n\
    <!ATTLIST id type CDATA #REQUIRED>\n";

const VALID: &str = "<?xml version=\"1.0\"?>\n<!DOCTYPE Envelope SYSTEM \"SoapEnvelope.dtd\">\n\
    <Envelope>\n  <Body><getInput><id type=\"string\">12</id></getInput></Body>\n</Envelope>";

fn dtd_file(text: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(text.as_bytes()).unwrap();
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
