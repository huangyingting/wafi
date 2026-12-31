//! Operator parsing for SecRule.
//!
//! Optimized with perfect hash function for O(1) operator name lookup.

use crate::error::{Error, Result};

/// An operator specification in a SecRule.
#[derive(Debug, Clone)]
pub struct OperatorSpec {
    /// Whether the operator is negated (! prefix).
    pub negated: bool,
    /// The operator name.
    pub name: OperatorName,
    /// The operator argument.
    pub argument: String,
}

impl OperatorSpec {
    /// Whether the operand has `%{...}` macros to expand per transaction.
    /// Dataset, file-path, program-path, DNS zone, and route-template
    /// operators never expand request-controlled macros in their operand.
    pub fn expands_macros(&self) -> bool {
        !matches!(
            self.name,
            OperatorName::PmFromDataset
                | OperatorName::IpMatchFromDataset
                | OperatorName::PmFromFile
                | OperatorName::Pmf
                | OperatorName::IpMatchFromFile
                | OperatorName::IpMatchF
                | OperatorName::InspectFile
                | OperatorName::ValidateSchema
                | OperatorName::ValidateDtd
                | OperatorName::FuzzyHash
                | OperatorName::Rbl
                | OperatorName::RestPath
        ) && self.argument.contains("%{")
    }
}

/// Operator names supported by ModSecurity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorName {
    // Pattern matching
    /// Regular expression match.
    Rx,
    /// Every match of a regular expression (`@rxGlobal`, v3): all the
    /// matches' groups are the captures.
    RxGlobal,
    /// Phrase match (Aho-Corasick).
    Pm,
    /// Phrase match from file.
    PmFromFile,
    /// Phrase match (alias).
    Pmf,
    /// Phrase match against a `SecDataset` list (Coraza).
    PmFromDataset,
    /// A path template whose placeholders fill `ARGS_PATH` (Coraza).
    RestPath,

    // String comparison
    /// String equals.
    StreQ,
    /// Contains substring.
    Contains,
    /// Contains word.
    ContainsWord,
    /// Begins with.
    BeginsWith,
    /// Ends with.
    EndsWith,
    /// Within list.
    Within,
    /// String match (single pattern, case-insensitive).
    StrMatch,

    // Numeric comparison
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,

    // Detection
    /// Detect SQL injection.
    DetectSqli,
    /// Detect XSS.
    DetectXss,
    /// WaFi: SQL injection by grammar (`@detectSQLi2 [low|medium|high]`,
    /// docs/waf/semantic-engine.md).
    DetectSqli2,
    /// WaFi: semantic XSS (`@detectXSS2 [low|medium|high]`).
    DetectXss2,
    /// WaFi: semantic Log4j / EL / SpEL / OGNL lookup (`@detectLookup [low|medium|high]`).
    DetectLookup,
    /// WaFi: semantic path traversal (`@detectPath [low|medium|high]`).
    DetectPath,
    /// WaFi: semantic shell / RCE (`@detectRCE [low|medium|high]`).
    DetectRce,
    /// WaFi: semantic template / SSTI (`@detectSSTI [low|medium|high]`).
    DetectSsti,
    /// WaFi: semantic NoSQL operator injection (`@detectNoSQL [low|medium|high]`).
    DetectNosql,
    /// WaFi: semantic SSRF (`@detectSSRF [low|medium|high]`).
    DetectSsrf,
    /// WaFi: semantic XML / XXE (`@detectXXE [low|medium|high]`).
    DetectXxe,
    /// WaFi: semantic deserialization & prototype pollution (`@detectDeser [low|medium|high]`).
    DetectDeser,
    /// WaFi: semantic LDAP filter injection (`@detectLDAP [low|medium|high]`).
    DetectLdap,
    /// WaFi: semantic XPath injection (`@detectXPath [low|medium|high]`).
    DetectXpath,
    /// WaFi: semantic server-side code injection (`@detectCode [low|medium|high]`).
    DetectCode,
    /// WaFi: unified multi-language semantic engine (`@detectSemantic [tier] [decode] [langs=...]`).
    DetectSemantic,
    /// WaFi: response-side leakage and DLP scanner (`@detectResponseLeak [tier] [pii]`).
    DetectResponseLeak,

    // Validation
    /// Validate URL encoding.
    ValidateUrlEncoding,
    /// Validate UTF-8 encoding.
    ValidateUtf8Encoding,
    /// Validate byte range.
    ValidateByteRange,
    /// Validate hash.
    ValidateHash,
    /// Validate DTD.
    ValidateDtd,
    /// Validate schema.
    ValidateSchema,

    // Verification
    /// Verify credit card.
    VerifyCc,
    /// Verify SSN.
    VerifySsn,
    /// Verify CPF (Brazilian ID).
    VerifyCpf,
    /// Austrian social insurance number (`@verifySVNR`, v3).
    VerifySvnr,
    /// A national identity number, Chile's or the US's (`@validateNid`,
    /// Coraza).
    ValidateNid,

    // Network
    /// IP address match.
    IpMatch,
    /// IP address match from file.
    IpMatchFromFile,
    /// IP address match (alias).
    IpMatchF,
    /// IP address match against a `SecDataset` list (Coraza).
    IpMatchFromDataset,
    /// RBL lookup.
    Rbl,
    /// Geo lookup.
    GeoLookup,
    /// GSB lookup.
    GsbLookup,

    // File operations
    /// Inspect file.
    InspectFile,

    // Fuzzy matching
    /// Fuzzy hash.
    FuzzyHash,

    // Special
    /// No match (always false).
    NoMatch,
    /// Unconditional match (always true).
    UnconditionalMatch,
    /// Rsub (regex substitution).
    Rsub,
}

/// The operator a (lower-case) name stands for.
fn operator_named(name: &str) -> Option<OperatorName> {
    match name {
        "rx" => Some(OperatorName::Rx),
        "rxglobal" => Some(OperatorName::RxGlobal),
        "pm" => Some(OperatorName::Pm),
        "pmfromfile" => Some(OperatorName::PmFromFile),
        "pmf" => Some(OperatorName::Pmf),
        "pmfromdataset" => Some(OperatorName::PmFromDataset),
        "restpath" => Some(OperatorName::RestPath),
        "streq" => Some(OperatorName::StreQ),
        "contains" => Some(OperatorName::Contains),
        "containsword" => Some(OperatorName::ContainsWord),
        "beginswith" => Some(OperatorName::BeginsWith),
        "endswith" => Some(OperatorName::EndsWith),
        "within" => Some(OperatorName::Within),
        "strmatch" => Some(OperatorName::StrMatch),
        "eq" => Some(OperatorName::Eq),
        "ne" => Some(OperatorName::Ne),
        "gt" => Some(OperatorName::Gt),
        "ge" => Some(OperatorName::Ge),
        "lt" => Some(OperatorName::Lt),
        "le" => Some(OperatorName::Le),
        "detectsqli" => Some(OperatorName::DetectSqli),
        "detectxss" => Some(OperatorName::DetectXss),
        "detectsqli2" => Some(OperatorName::DetectSqli2),
        "detectxss2" => Some(OperatorName::DetectXss2),
        "detectlookup" => Some(OperatorName::DetectLookup),
        "detectpath" => Some(OperatorName::DetectPath),
        "detectrce" => Some(OperatorName::DetectRce),
        "detectssti" => Some(OperatorName::DetectSsti),
        "detectnosql" => Some(OperatorName::DetectNosql),
        "detectssrf" => Some(OperatorName::DetectSsrf),
        "detectxxe" => Some(OperatorName::DetectXxe),
        "detectdeser" => Some(OperatorName::DetectDeser),
        "detectldap" => Some(OperatorName::DetectLdap),
        "detectxpath" => Some(OperatorName::DetectXpath),
        "detectcode" => Some(OperatorName::DetectCode),
        "detectsemantic" => Some(OperatorName::DetectSemantic),
        "detectresponseleak" => Some(OperatorName::DetectResponseLeak),
        "validateurlencoding" => Some(OperatorName::ValidateUrlEncoding),
        "validateutf8encoding" => Some(OperatorName::ValidateUtf8Encoding),
        "validatebyterange" => Some(OperatorName::ValidateByteRange),
        "validatehash" => Some(OperatorName::ValidateHash),
        "validatedtd" => Some(OperatorName::ValidateDtd),
        "validateschema" => Some(OperatorName::ValidateSchema),
        "verifycc" => Some(OperatorName::VerifyCc),
        "verifyssn" => Some(OperatorName::VerifySsn),
        "verifycpf" => Some(OperatorName::VerifyCpf),
        "verifysvnr" => Some(OperatorName::VerifySvnr),
        "validatenid" => Some(OperatorName::ValidateNid),
        "ipmatch" => Some(OperatorName::IpMatch),
        "ipmatchfromfile" => Some(OperatorName::IpMatchFromFile),
        "ipmatchf" => Some(OperatorName::IpMatchF),
        "ipmatchfromdataset" => Some(OperatorName::IpMatchFromDataset),
        "rbl" => Some(OperatorName::Rbl),
        "geolookup" => Some(OperatorName::GeoLookup),
        "gsblookup" => Some(OperatorName::GsbLookup),
        "inspectfile" => Some(OperatorName::InspectFile),
        "fuzzyhash" => Some(OperatorName::FuzzyHash),
        "nomatch" => Some(OperatorName::NoMatch),
        "unconditionalmatch" => Some(OperatorName::UnconditionalMatch),
        "rsub" => Some(OperatorName::Rsub),
        _ => None,
    }
}

impl OperatorName {
    /// Parse an operator name from a string (O(1) lookup).
    // Not `std::str::FromStr`: an unrecognised SecLang token is a plain
    // `None` here, not a parse error with a payload, and callers branch on
    // that. Implementing the trait would force an error type nobody uses.
    #[allow(clippy::should_implement_trait)]
    #[inline]
    pub fn from_str(s: &str) -> Option<Self> {
        // Fast path: check if already lowercase ASCII
        if s.bytes().all(|b| b.is_ascii_lowercase()) {
            return operator_named(s);
        }
        // Slow path: need to lowercase
        let mut buf = [0u8; 32];
        let len = s.len().min(32);
        for (i, b) in s.bytes().take(len).enumerate() {
            buf[i] = b.to_ascii_lowercase();
        }
        let lower = std::str::from_utf8(&buf[..len]).ok()?;
        operator_named(lower)
    }

    /// Whether the operator compares or matches its argument as text, blanks
    /// and all.
    fn takes_text(self) -> bool {
        matches!(
            self,
            Self::Rx
                | Self::RxGlobal
                | Self::StreQ
                | Self::Contains
                | Self::ContainsWord
                | Self::BeginsWith
                | Self::EndsWith
                | Self::Within
                | Self::StrMatch
        )
    }

    /// Check if this operator requires an argument.
    #[inline]
    pub fn requires_argument(&self) -> bool {
        !matches!(
            self,
            Self::DetectSqli
                | Self::DetectXss
                | Self::DetectSqli2
                | Self::DetectXss2
                | Self::DetectLookup
                | Self::DetectPath
                | Self::DetectRce
                | Self::DetectSsti
                | Self::DetectNosql
                | Self::DetectSsrf
                | Self::DetectXxe
                | Self::DetectDeser
                | Self::DetectLdap
                | Self::DetectXpath
                | Self::DetectCode
                | Self::DetectSemantic
                | Self::DetectResponseLeak
                | Self::ValidateUrlEncoding
                | Self::ValidateUtf8Encoding
                | Self::NoMatch
                | Self::UnconditionalMatch
                | Self::GeoLookup
        )
    }

    /// Whether this operator converts its argument to an integer (`@eq`,
    /// `@gt`, `@ge`, `@lt`, `@le`), so that an empty argument reads as 0.
    #[inline]
    pub fn reads_argument_as_integer(&self) -> bool {
        matches!(self, Self::Eq | Self::Gt | Self::Ge | Self::Lt | Self::Le)
    }
}

/// Parse an operator specification from a string.
#[inline]
pub fn parse_operator(input: &str) -> Result<OperatorSpec> {
    // v3's grammar wants an operator or a pattern after `!` and blanks:
    // blanks alone, or a second `!`, are a syntax error (a bare `!` is a
    // negated empty pattern, as Coraza reads it).
    if let Some(after) = input.trim_start().strip_prefix('!') {
        let rest = after.trim_start();
        if rest.len() < after.len() && (rest.trim_end().is_empty() || rest.starts_with('!')) {
            return Err(Error::parse(
                format!("syntax error: a negated operator needs an operator: {input:?}"),
                "1:1",
            ));
        }
    }
    // A text operator's argument is kept to its last blank, as v3 keeps it
    // (`!@beginsWith Bearer `); the others read a list, a number or a path.
    let input = input.trim_start();
    let bytes = input.as_bytes();

    // Check for negation
    let (negated, input) = if bytes.first() == Some(&b'!') {
        (true, input[1..].trim_start())
    } else {
        (false, input)
    };

    // Check for @ prefix
    if let Some(rest) = input.strip_prefix('@') {
        // Find the operator name and argument
        // Find the end of the operator name (first space or end)
        let space_pos = rest.bytes().position(|b| b.is_ascii_whitespace());
        let (name_str, argument) = match space_pos {
            Some(pos) => (&rest[..pos], rest[pos..].trim_start()),
            None => (rest, ""),
        };

        let name = OperatorName::from_str(name_str).ok_or_else(|| Error::UnknownOperator {
            name: name_str.to_string(),
        })?;
        let argument = if name.takes_text() {
            argument
        } else {
            argument.trim_end()
        };

        Ok(OperatorSpec {
            negated,
            name,
            argument: argument.to_string(),
        })
    } else {
        // Default to @rx (regex) operator
        Ok(OperatorSpec {
            negated,
            name: OperatorName::Rx,
            argument: input.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_rx_operator() {
        let op = parse_operator("@rx ^admin").unwrap();
        assert_eq!(op.name, OperatorName::Rx);
        assert_eq!(op.argument, "^admin");
        assert!(!op.negated);
    }

    #[test]
    fn test_parse_implicit_rx() {
        let op = parse_operator("^admin").unwrap();
        assert_eq!(op.name, OperatorName::Rx);
        assert_eq!(op.argument, "^admin");
    }

    #[test]
    fn test_parse_negated_operator() {
        let op = parse_operator("!@rx ^admin").unwrap();
        assert_eq!(op.name, OperatorName::Rx);
        assert!(op.negated);
    }

    #[test]
    fn test_parse_contains() {
        let op = parse_operator("@contains /admin").unwrap();
        assert_eq!(op.name, OperatorName::Contains);
        assert_eq!(op.argument, "/admin");
    }

    #[test]
    fn test_parse_detectsqli() {
        let op = parse_operator("@detectSQLi").unwrap();
        assert_eq!(op.name, OperatorName::DetectSqli);
        assert!(op.argument.is_empty());
    }

    #[test]
    fn test_parse_pm() {
        let op = parse_operator("@pm admin root user").unwrap();
        assert_eq!(op.name, OperatorName::Pm);
        assert_eq!(op.argument, "admin root user");
    }

    #[test]
    fn test_operator_lookup_case_insensitive() {
        assert_eq!(OperatorName::from_str("rx"), Some(OperatorName::Rx));
        assert_eq!(OperatorName::from_str("RX"), Some(OperatorName::Rx));
        assert_eq!(OperatorName::from_str("Rx"), Some(OperatorName::Rx));
        assert_eq!(
            OperatorName::from_str("detectSQLi"),
            Some(OperatorName::DetectSqli)
        );
        assert_eq!(
            OperatorName::from_str("DETECTSQLI"),
            Some(OperatorName::DetectSqli)
        );
    }
}
