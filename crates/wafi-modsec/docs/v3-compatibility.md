# ModSecurity v3 compatibility

This page lists every known difference between `wafi-modsec` and
ModSecurity v3, the reference it follows, and says for each whether it is a
deliberate decision or a gap still to close. It is for developers changing
the engine and for anyone judging whether a rule set written for
ModSecurity behaves the same on WaFi. Feature coverage (which directives,
operators and variables exist) is in
[waf/feature-parity.md](../../../docs/waf/feature-parity.md); how the
engine works is in [architecture.md](architecture.md).

## The reference

Behavior is measured against libmodsecurity, the C++ ModSecurity v3, at
[`owasp-modsecurity/ModSecurity`](https://github.com/owasp-modsecurity/ModSecurity)
branch `v3/master`. When the engine and v3 disagree, v3 is right unless this
page lists the difference as deliberate.

- Cite the v3 source file when claiming parity, as the code comments do
  (`operators/rx.cc`, `actions/set_var.cc`, `seclang-scanner.ll`,
  `rule_with_operator.cc`). A claim without a source is a guess.
- Coraza and ModSecurity v2 are not the reference. Where they differ from v3,
  follow v3.
- Where this engine accepts something v3 rejects or ignores, it logs a warning
  when the rules load. Where it cannot do what v3 does, it says so at load and
  fails toward "the rule does not match", never toward "the rule matches
  everything".

## Known divergences and gaps

Each row is either deliberate (a decision with a reason) or a gap (to be
closed). A new divergence gets a row in the change that introduces it.

### Parsing and loading

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| Lone `\r` in a rule file | Treated as whitespace anywhere between tokens, without a warning (`skip_whitespace` in `src/parser/lexer.rs`). | The scanner accepts `\n` and `\r\n` as line ends and `[ \t]` as whitespace. | Deliberate, no warning yet |
| `multiMatch` | The operator runs on the value before any transformation and after each transformation that changed it; the first stage that matches is the match. `setvar` and logging run once, and `MATCHED_VAR`/`TX:0` come from that stage (`run_phase` and `match_stages` in `src/engine/transaction/evaluate.rs`). | Every matching stage runs `updateMatchedVars`, the rule's `setvar`s and `performLogging` (`RuleWithOperator::evaluate`, `src/rule_with_operator.cc`), so `t:lowercase,multiMatch,setvar:tx.c=+1` on `../ETC` adds 2 and `MATCHED_VAR` is the last matching stage. CRS anomaly scores can differ; block decisions at default thresholds do not. | Deliberate |
| `Include` nesting | Limited to 100 levels; a file that includes itself is an error. | No depth limit. | Deliberate |
| `Include` resolution | A relative path is tried as given, then beside the declaring file (v3's `find_resource` order). A missing literal path is a load error (since issue #76). A glob with no matches is allowed; a glob match that cannot be inspected (dangling symlink) is skipped with a warning; one that exists but cannot be read fails the load. | Same search order. Error handling for unreadable glob matches not compared in detail. | Matches for the search order |
| `SecUnicodeMapFile` | A relative path is tried beside the declaring file, then as given, as a `@pmFromFile` file is (`ParserHost::data_file`). A code page the file has no section for maps only the full stops, with a warning. | A relative path is tried as given, then beside the declaring file (`find_resource`, `seclang-parser.yy`); an unlisted code page maps the full stops silently (`ConfigUnicodeMap::loadConfig` in `src/rules_set_properties.cc`). | Deliberate |
| Unknown directives | A name of no ModSecurity or Coraza directive fails the load. Directives of theirs that are not implemented (`IGNORED_DIRECTIVES` in `src/parser/mod.rs`) are skipped with a warning; `SecRuleScript` and `SecRemoteRules` are also listed with the rules that can never match (`CompiledRuleset::dead_rules`). | Unknown and unsupported directives fail the load. | Deliberate (configurations of both engines load) |
| `SecRuleUpdateActionById` | Merged into the rule's actions at load. An ID that is not a number, or a missing or invalid action list, is skipped with a warning. The update's `msg`, `log` and the like win over the `SecDefaultAction` but not over the rule's own; a rule's own action equal to a default it overrides, written before its first action that is not a default (usually `id`), counts as the default (`apply_action_update` in `src/engine/ruleset/updates.rs`). An update without a disruptive action keeps the rule's; every id and range listed is updated, each rule once. Loading warns when an update's `block` resolves to the `SecDefaultAction`'s `pass` and so takes away a rule's blocking, and when it names an ID no rule has. | Rejects those at load (`seclang-parser.yy:1541-1566`). Reads one id (`std::stod`: `4001-4002` is rule 4001). Drops the rule's disruptive action whenever the update has an action that runs after the match (fails open). Keeps the defaults apart from the rule's actions. Says nothing about a removed disruptive action or an unknown ID. | Deliberate |
| `SecRuleRemoveByTag` / `SecRuleRemoveByMsg` / `SecRuleUpdateTargetByTag` / `SecRuleUpdateTargetByMsg` | Compared exactly against the tag or message as written in the rule, once at load. | Compared per transaction against the macro-expanded tag or message (`RuleWithActions::containsTag`, `containsMsg`, used in `src/rules_set.cc` and `src/rule_with_operator.cc`). A rule with `tag:'%{tx.foo}'` differs. | Deliberate |

### Variables and collections

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| Regex key selections (`ARGS:/.../`, `TX:/.../`, `!ARGS:/.../`) | Compiled once with the rule (`KeyRegex`, `src/variables/key_regex.rs`): caseless, Unicode off, DOTALL and multi-line as `@rx`, matched against the key's bytes, so only ASCII letters fold, and CRS 922110's `TX:/MULTIPART_HEADERS_CONTENT_TYPES_*/` finds the lowercased TX keys 922150 sets. | Built case-insensitively (`VariableRegex`, `KeyExclusionRegex` in `src/variables/variable.h` pass `ignoreCase`) with `Utils::Regex`'s DOTALL and MULTILINE, compiled without PCRE's UTF flag, so only ASCII letters fold (`src/utils/regex.cc`). | Matches |
| `REQUEST_LINE` | Always built as `METHOD URI PROTOCOL`. An HTTP/0.9 line (`GET /`, no protocol) is never produced, so CRS 905100 is inert. 905110 works. | Built from the request as received. | Gap, low impact |
| Persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`) | Implemented (`src/engine/persistent.rs`): `initcol`, `setsid`, `setuid`, `setrsc`, `expirevar`, `SecWebAppId`, `SecCollectionTimeout`. The store is bounded, because a request chooses the keys: 100,000 records by default, least recently used first out, each expiring `SecCollectionTimeout` after its last write (an hour without the directive), at most 256 variables of at most 64 KiB per record. Reading a whole collection reads this transaction's record only. A `setvar` into a collection that is neither TX nor one of these is removed when the rules load, with one warning per collection (since issue #78). | An in-memory store without bounds; reading a whole collection lists every record in the store. | Deliberate (the bounds, and one client never reads another's record) |
| `%{...}` naming no variable the engine resolves | Expands to an empty string; in a numeric operator the rule never matches, with a load warning (issue #80). A member of any collection it resolves expands, as in v3: `%{ARGS._method}`, `%{ENV.x}`, a persistent collection's `%{IP.score}`. | Resolved. | Gap (only for names no variable stands for) |
| `XML:` targets | `XML:/*` and `XML://@*` resolve against the flattened body. Other expressions are evaluated by an in-house XPath 1.0 subset (`src/variables/xpath.rs`): location paths with the child, descendant, descendant-or-self, self, parent and attribute axes, name tests, `text()`, `node()`, unions, and predicates with positions, comparisons, `and`, `or` and the functions rules use. No DTD entity is expanded. An expression outside the subset selects nothing and is reported when the rules load. | XPath via libxml2. | Gap for expressions outside the subset |
| `SecParseXmlIntoArgs` / `ctl:parseXmlIntoArgs` | `Off` (default), `On` and `OnlyArgs` as in v3: with `On` or `OnlyArgs` each leaf element is an argument named `xml.` and the local names of its path, its value the text as written, attributes never; `OnlyArgs` leaves `XML:` empty; `REQUEST_BODY` stays raw (`parse_xml_body` in `crates/wafi-inspect/src/model/request/body.rs`). The arguments are also in `ARGS_POST`, as JSON arguments are. Parsing stops with `REQBODY_ERROR` at `SecArgumentsLimit` and when argument names and values take more than max(8 × the body, 64 KiB) bytes, as in v3.0.19 (`crates/wafi-inspect/src/model/budget.rs`). | The arguments are in `ARGS` only, with origin `XML` (`Transaction::addArgument`, `src/transaction.cc`); a second SAX parser fills them and stops at `SecArgumentsLimit` or the argument budget (`MSCSAXHandler`, `src/request_body_processor/xml.cc`, `argument_budget.h`). | Deliberate (`ARGS_POST`) |
| Multipart processor (`crates/wafi-inspect/src/model/multipart.rs`) | Follows `request_body_processor/multipart.cc`, with three departures: an empty boundary (`boundary=`) is a body error; lines are read whole, so a part header line longer than 4 KiB is accepted; `MULTIPART_FILE_LIMIT_EXCEEDED` is always 0, since uploads are never written to disk. | Stops without an error on an empty boundary, leaving the body uninspected; reads lines through a 4 KiB buffer and rejects a longer header line; checks the file limit while writing uploads (`SecUploadFileLimit`). | Deliberate |
| Capture slots `TX:0`..`TX:9` | All ten are cleared before a capturing match stores its groups (`store_captures` in `src/variables/tx.rs`). | Each capture is stored on its own and nothing is removed (`operators/rx.cc`), so a stale higher slot can survive. | Deliberate |

### Operators and macros

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| Bare `%{NAME}` in an operator argument | A variable this engine resolves is read as that variable (`%{REQUEST_METHOD}`, `%{REMOTE_PORT}`), as in v3. A name that is no variable is looked up as `TX:NAME`; in a numeric operator it never matches, with a load warning (issue #87). | A bare name is a variable, never TX. | Deliberate (the `TX:NAME` fallback for a name that is no variable) |
| Numeric operand macro on an unresolvable collection | Rule never matches; one load warning per macro with a count (issue #80). | Resolves the macro. | Deliberate fallback for a gap |
| Mixed macro operand (`@gt %{tx.a}%{env.b}`) | Treated as unresolvable as a whole. | Resolves both. | Deliberate |
| Numeric operator width | 64-bit, saturating (`leading_integer` in `src/operators/comparison.rs`). | `atoll` for `@gt`/`@lt`/`@ge`/`@le`; `stoi` (32-bit, 0 on overflow) for `@eq`. | Deliberate |
| `@strmatch` | Implemented as `@contains`. | Plain substring search after macro expansion (`operators/str_match.cc`), so the result is the same for a literal argument. | Matches for literal arguments |
| `@rbl`, `@geoLookup` (GEO from a MaxMind DB), `@inspectFile`, `@fuzzyHash` (in-house ssdeep), `@validateDTD` (an in-house DTD reader; a DTD with parameter entities or conditional sections cannot be read, so every request matches), `@validateSchema` with a JSON Schema file (Coraza's form) | Implemented ([waf/feature-parity.md](../../../docs/waf/feature-parity.md)). | Implemented (some need build options or external data); `@validateDTD` through libxml2; `@validateSchema` takes an XSD. | Matches |
| `@validateSchema` with an XSD, `@gsbLookup`, `@rsub`, `@validateHash` | Parse, never match, with a warning at load (issue #104). | `@validateSchema` validates against the XSD with libxml2; `@gsbLookup` and `@rsub` are not implemented either; there is no `@validateHash`. | Gap (`@validateSchema` with an XSD) |
| `@rx` matching | Compiled with `regex::bytes`, Unicode off, `.` matching a newline, `^` and `$` matching at each line feed, and run over the value's bytes, as PCRE without UTF and with DOTALL and MULTILINE; `\x{HH}` is rewritten to `\xHH` first, since `regex` reads the braced form as a code point (`src/operators/pattern.rs`). A pattern only Unicode mode can express (`\p{Greek}`, a class of non-ASCII characters) is compiled in Unicode mode instead, still over bytes. `^` does not match after a line feed that ends the value, as in PCRE, except where it follows a consumed byte and nothing after it has to match one (`\n^`, `a\n^$`, `.*^$`). Such a pattern can match where v3 does not, or match more: `.*^$` matches `a\n`, and on `a\n\n` sets `TX:0` to `a\n\n` where v3 sets `a\n`. No CRS pattern has that shape (`LineRegex`, `src/line_regex.rs`). | PCRE with `PCRE_DOTALL` and `PCRE_MULTILINE`, without `PCRE_UTF8` (`utils/regex.cc`, `operators/rx.cc`; a build with `MODSEC_REGEX_DOLLAR_ENDONLY` drops MULTILINE); such a pattern is matched byte by byte or rejected. PCRE's multi-line `^` does not match after a newline that ends the subject, so `^$` does not match `a\n`. | Deliberate (the Unicode-mode fallback); a `^` after a consumed final line feed is a `regex` limitation |
| `@rx` pattern with a PCRE-only construct (look-around, back-references, atomic groups, possessive quantifiers, `\K`, `\G`) | Run by a backtracking matcher that follows PCRE2 (`src/pcre.rs`, checked against libpcre2), bounded by `SecPcreMatchLimit` (1,000,000 steps when unset) and 262,144 backtracking points; past them the rule neither matches nor fails and MSC_PCRE_LIMITS_EXCEEDED and MSC_PCRE_ERROR are set, with TX copies. | PCRE2 with its match limit (10,000,000 by default), `reportRegexSearchError`. | Matches, with a lower default limit |
| Invalid `@rx`, `@verifyCC`, `@verifySSN` or `@verifyCPF` pattern | Rule never matches, with a warning; a `!` on it is dropped so it cannot match everything. | Load error (`Rx::init` in `operators/rx.cc`, `VerifyCC::init` in `operators/verify_cc.cc`). `@verifySSN` and `@verifyCPF` load, their `Utils::Regex` holding no compiled pattern (`utils/regex.cc`). | Deliberate: neither engine takes some valid PCRE (recursion, conditionals, backtracking verbs), and refusing the whole ruleset for one such rule would leave nothing loaded |
| Malformed `@validateByteRange` entry (`256`, `1-`, `x`, `5-2`) | Skipped, with a load warning naming the rule and the entry; the rule checks the other entries. An argument expanded from a macro with such an entry leaves the rule unmatched, negated or not. Entries are otherwise read as v3 reads them. | Load error (`ValidateByteRange::init` in `operators/validate_byte_range.cc`). | Deliberate: a configuration that loaded before still loads |
| `@detectSQLi` | Pure Rust port of libinjection 4.0.3 (`src/libinjection/sqli.rs`), with the same verdict and fingerprint as C 4.0.3 (issue #84). Assumes signed `char`, as on x86-64. | C libinjection v4.0.2 (the `others/libinjection` submodule on `v3/master`), through `libinjection_sqli` (`operators/detect_sqli.cc`). | Matches |
| `@detectXSS` | Pure Rust port of libinjection 4.0.3 (`src/libinjection/xss.rs`, with its HTML5 tokenizer in `html5.rs`), with the same verdict as C 4.0.3, which adds the GHSA-r97g-xfh2-h3jj fix (TAB/CR/LF in URL schemes) to the 4.0.2 that v3 bundles. libinjection has no XSS fingerprint, so the match (`TX:0` with `capture`) is the whole input, as v3 stores it. | C libinjection v4.0.2, `libinjection_xss` (`operators/detect_xss.cc`). | Matches |

### Transformations

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| A byte that is not UTF-8 (`%c0%af` in an argument, `t:urlDecode` `%ff`, `t:escapeSeqDecode` `\xff`, a binary body) | Values are UTF-8 strings, so each byte of an invalid sequence is kept as a stand-in character, U+F700 plus the byte (`crates/wafi-inspect/src/bytes.rs`). `@rx`, `@validateUtf8Encoding`, `@validateByteRange`, `t:length` and the encoders and hashes (`t:base64Encode`, `t:hexEncode`, `t:urlEncode`, `t:md5`, `t:sha1`, `t:sha256`) read it back as the byte; other operators (`@pm`, `@contains`, `@streq`, ...) compare the stand-in's text. A request that sends the UTF-8 of U+F780..U+F7FF itself is read as the byte it stands for. | Kept as the raw byte (`std::string`). | Deliberate |
| `t:normalizePath` / `t:normalizePathWin` on a path ending in a back-reference (`/a/b/..`), under `multiMatch` | The value is normalized as in v3 (`/a`), and it counts as a change: the operator runs on it as a stage. | `normalize_path_inplace` leaves `changed` unset there (`if (done) goto skip_copy;` in `normalise_path.cc`), so the value is normalized but adds no `multiMatch` stage. | Deliberate |

### Actions and `ctl:`

| Area | This engine | ModSecurity v3 | Kind |
|---|---|---|---|
| `setvar` arithmetic | 64-bit, saturating at `i64::MIN`/`i64::MAX` (issue #82). | `int` via `stoi` (`actions/set_var.cc`). | Deliberate |
| `drop` | Intervention status 444 unless the rule names one, and the intervention's `drop` flag set. | 403 unless a status was set (`actions/disruptive/drop.cc`). | Deliberate: the embedder closes the connection, and 444 is nginx's code for that |
| `block` with no `SecDefaultAction` | Denies. | Inherits the built-in default, which passes. | Deliberate: a hand-written `block` is not silently downgraded. CRS always sets a default. |
| `ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag` | The target is parsed like a rule variable. A keyed target compares the key exactly for arguments and ASCII case-insensitively for header names; a regex target (`ARGS:/.../`) is refused and removes nothing (`target_matches_resolved` in `src/engine/control.rs`), with a load warning. | Compares keys of every collection without case (`v3/master`'s `action-ctl_rule_remove_target_by_id.json` and `_by_tag.json`: `ARGS:foo` leaves out `FOO`), and accepts a regex target. | Deliberate: an exclusion never widens past what was written (excluding `ARGS:password` must not leave `PASSWORD` uninspected on a backend that reads both as one parameter) |
| `ctl:ruleRemoveByTag` | Exact, case-sensitive tag comparison. | Compared through `containsTag`, macro-expanded. | Deliberate; every CRS use is a literal tag |
| `ctl:auditEngine`, `ctl:auditLogParts` | Control the audit log the engine writes (SecAuditLog, `src/engine/audit.rs`), and are exposed through `Transaction::audit_engine_override` and `audit_log_parts`. Add/remove operations follow `src/actions/ctl/audit_log_parts.cc`. | Control the audit log. | Matches |
| Rule messages (`Transaction::messages`, `RuleMessage::log_line`) | One per matched rule whose last `log`, `nolog`, `auditlog` or `noauditlog`, counting its phase's `SecDefaultAction` first and a chain's links before its starter, is not `nolog` or `noauditlog`, written as `RuleMessage::_details` writes the fields this engine knows (`id`, `rev`, `msg`, `data`, `severity`, `ver`, `maturity`, `accuracy`, `tag`), in its order and with its escaping, then through `toHexIfNeeded` as `RuleMessage::log` sends it. The file, line, hostname, URI, unique id and reference, and the match description `RuleMessage::log` puts before them, are left to the embedding application. | `RuleMessage::log` (`rule_message.cc`) writes them all. | Deliberate |
| `ctl:forceRequestBodyVariable` | Under `SecRequestBodyVariable Processor` it exposes `REQUEST_BODY` when no body processor ran; under `Always` (the default) the raw body is there anyway. | Not among the `ctl:` actions in `src/actions/ctl/` on `v3/master`. | Deliberate: CRS uses it |

## Matching v3 more closely

Closing a gap is a normal change: cite the v3 file, add a test, record the CRS
count (the crate's README), update [waf/feature-parity.md](../../../docs/waf/feature-parity.md), and delete the row here.

### Body limits

`SecRequestBodyLimit` and `SecResponseBodyLimit` and their limit actions follow
`Transaction::appendRequestBody` and `appendResponseBody` in v3's
`src/transaction.cc` (reference revision `475aece84b0823a4318cf31c558a9584d660dc47`).
A limit of zero is unbounded, and a body exactly at its limit is accepted;
without the directive the limit is v3's, 128 MiB for requests and 512 KiB
for responses. On overflow the prefix that fits is kept; Reject, or no limit
action (v3.0.19's `bodyLimitAction`), records a 403 intervention in enabled
mode, ProcessPartial inspects the prefix. The corresponding data-error
variable becomes 1; OUTBOUND_DATA_ERROR is empty when the response body is
not inspected.
Callers must check `intervention()` after appending a body, before forwarding it.

Request access can be overridden by `ctl:requestBodyAccess`. A response body
is buffered only with `SecResponseBodyAccess On` (off when not set, as in v3).
Response MIME lists accumulate; without any, every type is inspected;
`SecResponseBodyMimeTypesClear` sets the list empty, so none is, as in v3. Limits do not retroactively shrink an acquired body.
`SecRequestBodyNoFilesLimit` is as in v3.0.19: a urlencoded, JSON or XML body
over it is a request body error and is not parsed; for a multipart body, the
part header lines, the form fields' content and the part names
`MULTIPART_PART_HEADERS` repeats count toward it. `SecArgumentsLimit` counts
`ARGS`, the query's and the body's together: the arguments over it are
skipped, a request body error for multipart, JSON and XML (as `ARGS`), not
for the query string or a urlencoded body.
`SecRequestBodyInMemoryLimit` remains unsupported: v3 rejects it and delegates
buffering to the connector (`src/parser/seclang-parser.yy`).

Previously ignored body access and response MIME directives now take effect:
`Off` disables inspection, and a MIME allowlist can reduce response inspection
for existing configurations. MIME matching is exact and case-insensitive after
removing parameters such as `; charset=utf-8`.
