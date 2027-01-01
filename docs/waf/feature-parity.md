# WAF engine: feature parity with ModSecurity v3 and Coraza

WaFi's WAF engine, `wafi-modsec`, reads rules written in SecLang, the
rule language of ModSecurity, so that the OWASP Core Rule Set (CRS) and
operators' existing rule files run unchanged. This document says which
SecLang features it supports of those that ModSecurity v3.0.19
(libmodsecurity, the reference) and Coraza v3.9.0 (the Go engine)
implement, what is missing, and what differs on purpose and why. It is for
operators bringing their own rule files and for anyone working on the
engine.

Status as of 2026-12-29, after the last v3.0.19 suite gaps (issue #107)
and `@validateDTD` (issue #104) were closed; the work is tracked in issue
#109, with one issue per gap below. Speed against the two engines is in
[benchmarks/waf-engine.md](../benchmarks/waf-engine.md); the request-body
processors and the strictness rules the gateway loads in
[waf/request-bodies.md](request-bodies.md); Azure Application
Gateway's rules in [waf/azure-coverage.md](azure-coverage.md).

## How it is measured

- **`scripts/waf/feature-inventory.py`** collects every name the two
  engines know: directives, operators, actions, `ctl:` options,
  transformations and variables. It reads them from v3's scanner and
  Coraza's registries, then asks this engine what it makes of each
  (`crates/wafi-modsec/examples/feature_probe.rs`). The full table goes to
  `~/wafi-work/reports/waf-features.tsv`.
- **The ModSecurity v3.0.19 regression and unit suites, and the CRS
  corpus** (docs/development/testing.md) check behaviour. Every remaining failure is
  listed with a reason in `crates/wafi-modsec/tests/data/*.known`.

The inventory below was taken on 2026-12-26, before GEO, uploads on disk
and the later rows of "Done recently" landed (GEO, FILES_TMPNAMES and
FILES_TMP_CONTENT are supported now); re-run the script
([Regenerating](#regenerating)) for current counts. The suite results
after it are current (2026-12-29; they match the `.known` ratchets).

| kind | supported | accepted, no effect | not known |
| --- | --- | --- | --- |
| transformations | 38 | 0 | 0 |
| variables | 118 | 2 (GEO, FILES_TMPNAMES) | 1 (FILES_TMP_CONTENT) |
| operators | 36 (+8 that need a file, a dataset or a valid argument) | 0 | 0 |
| actions | 42 | 0 | 6 (v3 does not run them either) |
| `ctl:` options | 18 | 3 (`debugLogLevel`, Coraza's hash options) | 0 |
| directives | 22 (+11 the probe gave a bad argument) | 55 | 0 |

Suites:
- **ModSecurity v3.0.19 regression:** 964 cases pass, 583 pass in part, 101 are known failures (all but one deviations and log-text differences, below), and 88 are unsupported (Lua, remote rules, legacy GeoIP, v3's XML Schema). v3.0.14's: 287 pass, 266 in part, 61 known failures.
- **ModSecurity unit tests:** 4,508 pass.
- **CRS corpus:** 5463/5463.

## Done recently

| Feature | Commit |
| --- | --- |
| WaFi's GQL_ARGS, GQL_VARS, GRPC_FIELDS: the values the gateway's GraphQL and gRPC guards extract (`Transaction::add_protocol_value`) | `ce958f6` |
| SecArgumentSeparator, FULL_REQUEST(_LENGTH), header blanks trimmed, quoted `maturity`/`accuracy` | `136f589` |
| HIGHEST_SEVERITY, RULE and `%{rule.*}`, ENV + `setenv`, REMOTE_USER, URLENCODED_ERROR, STATUS(_LINE), RESPONSE_PROTOCOL, RESPONSE_CONTENT_LENGTH, MODSEC_BUILD, MSC_PCRE_ERROR | `be0bc3b` |
| `@rxGlobal`, `@verifySVNR`, `%{COLLECTION:key}` macros | `be0bc3b` |
| Persistent collections: IP, SESSION, USER, GLOBAL, RESOURCE; `initcol`, `setsid`, `setuid`, `setrsc`, `expirevar`; SESSIONID, USERID, WEBAPPID; SecWebAppId, SecCollectionTimeout | `a941ccc` |
| Coraza's `SecDataset` with `@pmFromDataset` and `@ipMatchFromDataset`; `@validateNid`; `@restpath` with ARGS_PATH (also in ARGS, ARGS_NAMES, ARGS_COMBINED_SIZE); blanks around an action's value (`id: 2`) as Coraza reads them | `befc4d2` |
| Coraza's ARGUMENTS_LIMIT_REACHED, URI_PARSE_ERROR and REQUEST_XML | `a5b946d` |
| Coraza's `ctl:ruleRemoveByMsg`, `ctl:ruleRemoveTargetByMsg`, `ctl:requestBodyLimit`, `ctl:responseBodyAccess`, `ctl:responseBodyLimit`, `ctl:forceResponseBodyVariable`; key regexes in `ctl:` target removals; target removals that reach a chain's links | `ed3be41` |
| `@geoLookup`, GEO, SecGeoLookupDb (MaxMind DB); `@rbl`, SecHttpBlKey; the MaxMind reader moved to `wafi_common::mmdb` | `f3b6d03` |
| Uploads on disk: SecUploadDir, SecUploadKeepFiles, SecTmpSaveUploadedFiles, SecUploadFileLimit, SecUploadFileMode, FILES_TMPNAMES, FILES_TMP_CONTENT, MULTIPART_FILE_LIMIT_EXCEEDED; `@inspectFile` | `863efb3` |
| A key selector matches regardless of case (v3; it matched exactly); PCRE's octal escapes; cookie values kept as sent (v3); response header values trimmed as request ones | `44b5c61` |
| Arguments and cookies found under their PHP names; `@pm` phrases that are not ASCII also in lower case; `lowercase`/`uppercase` change `A-Z`/`a-z` only and `removeWhitespace` drops v3's bytes (0xA0, 0xC2); `normalizePathWin` drops directory streams; `skipAfter` to a rule id; a `,` separates rule targets as v3's scanner reads it (`ARGS:a,ARGS:b` was one key) | `4b72d51` |
| A cookie pair without `=` is also a value | `09d10b0` |
| Coraza's `@validateSchema` with a JSON Schema; the JSON Schema validator moved to `wafi_common::json_schema` | `0c32eed` |
| `@fuzzyHash` (ssdeep, in-house) | `c0d0c35` |
| PCRE-only patterns on a backtracking matcher, `SecPcreMatchLimit`, MSC_PCRE_LIMITS_EXCEEDED (issue #106); the verify operators step as v3 for `\K` and `\G` | `b7579ce` |
| The audit log (issue #105): SecAuditEngine and the other SecAuditLog directives, native and JSON, serial and concurrent; `redirect:'...'` without its quotes | `b861f8b` |
| Coraza's response body processor (`ctl:responseBodyProcessor=JSON` fills RESPONSE_ARGS; XML, as Coraza's, reads nothing into RESPONSE_XML), RES_BODY_PROCESSOR, RES_BODY_ERROR(_MSG), RES_BODY_PROCESSOR_ERROR(_MSG), SecResponseBodyJsonDepthLimit; SecIgnoreRuleCompilationErrors (a faulty rule is left out with its whole chain); the JSON variable (empty, as Coraza's) | `d20e550` |
| Configuration errors v3 reports (issue #107): SecDefaultAction without a disruptive action (or only `block`), with `id`/`rev`/`ver`/`maturity`/`accuracy`/`chain` or `t:none`, or twice for a phase; `xmlns` not `prefix=http://...`; a `!` with no operator after it | `3144331` |
| Response bodies as v3 (issue #107): SecResponseBodyAccess off unless On; SecResponseBodyLimit 512 KiB and SecRequestBodyLimit 128 MiB when not set (they were unbounded); SecResponseBodyMimeTypesClear inspects no type; OUTBOUND_DATA_ERROR empty for a body not inspected | `d1f5c8c` |
| XML into ARGS as v3 (issue #107): attributes (`xml.r.a.@id`) and the text of an element with children are arguments, counted against SecArgumentsLimit and the argument budget (namespace declarations are counted, not added: below); with OnlyArgs a parse error reads `Failed to parse document for ARGS.` | `d1f5c8c`, `a7b407f` |
| `@validateDTD` (issue #104): an in-house DTD reader and validator, content models run as automata (linear) | `d1f5c8c` |
| XPath in `XML:` targets (issue #107): location paths, predicates, unions and the common functions, over a tree built for the rule (`variables/xpath.rs`), bounded; prefixes the rule binds with `xmlns` resolved by namespace URI | `d1f5c8c`, `eada139` |
| `COLLECTION.key` as `COLLECTION:key` (`TX.score`), as v3's scanner reads it | `d1f5c8c` |
| SecRuleUpdateActionById keeps the rule's disruptive action unless the update names one (it took a rule's `deny` away: fails open), and updates every id and range listed; SecRuleUpdateTargetById takes ids after a range (`13-15 16 18`) | `8a0b0e2` |

## Missing

Ordered by what to do first. "Both" means v3 and Coraza implement it.

### 1. Coraza's extensions (issue #101)

Done but for `ctl:debugLogLevel`, which comes with the debug log (section 5).
Coraza's own engine tests (`testing/engine`, 165 profiles, 462 stages) run
against this engine in the gates' suites step (`fetch.sh coraza`); 96 stages
fail, each profile listed in
`crates/wafi-modsec/tests/data/ext_coraza_engine.known`: 94 are the
deviations below (most of them `block` without SecDefaultAction), and two are
gaps (issue #107): `@restpath` on a CONNECT target with a path, and XML:/*
values, which are trimmed, so a rule does not see a leading line break.

### 2. GEO and `@geoLookup`, `@rbl` (issue #102)

Done: `@geoLookup` with SecGeoLookupDb (a MaxMind DB, read by
`wafi_common::mmdb`) fills GEO as v3 does from one; `@rbl` with
SecHttpBlKey asks the resolver the host gives the engine
(`ModSecurity::with_dns_resolver`; `SystemResolver` blocks as v3 does, the
gateway's `RblCache` never waits on DNS). Not done: v3's legacy GeoIP
(`.dat`) databases, a format MaxMind retired.

### 3. File uploads (both) (issue #103)

Done: with SecUploadKeepFiles On or SecTmpSaveUploadedFiles On, file parts
go to SecUploadDir under names of the engine's own (created new, mode
SecUploadFileMode), up to SecUploadFileLimit (MULTIPART_FILE_LIMIT_EXCEEDED
and REQBODY_ERROR past it), and are removed with the transaction unless
kept; FILES_TMPNAMES and FILES_TMP_CONTENT name them. `@inspectFile` runs a
program as v3 does (output starting with 1 approves the value; anything
else, none, a NUL byte in the value, or a program that cannot run is a
match), killed after 10 s, 4 KiB of its output read. Not done: Lua
approvers (`.lua` is refused at load, as all Lua). SecTmpDir is accepted
and unused (v3 uses it only for its own temporary files).

### 4. Validation and fuzzy hashing (issue #104)

- **`@validateSchema`:** Coraza's JSON Schema form is done: a `.json` operand is a schema file, compiled at load by `wafi_common::json_schema` (drafts 4 to 2020-12, `$ref`s to files, none fetched); a value that is not JSON, repeats a member name, or violates the schema matches. v3's form, an XML Schema (`.xsd`), is not implemented (the operator does not match).
- **`@validateDTD`:** done, as v3 (`operators/validate_dtd.rs`): the DTD file is read when the rules load (a missing one fails the load), and the XML body the processor read as a tree is validated against it as libxml2's `xmlValidateDtd` does: elements declared, content models (`EMPTY`, `ANY`, mixed, element content run as an automaton over the children, linear whatever the model), attributes declared and of their type (`ID` unique, `IDREF` to an `ID`, enumerations, `#REQUIRED`, `#FIXED`). As v3, the rule matches when there is no tree (no XML body, a body with an error, SecParseXmlIntoArgs OnlyArgs) or the DTD cannot be read; a parameter entity reference or a conditional section in the DTD is not expanded, so such a DTD cannot be read (fails closed). v3's XML Schema `@validateSchema`, `@validateHash`, `@gsbLookup` and `@rsub` never match, and say so in a warning when the rules load.
- **`@fuzzyHash`:** done, as v3 (`<file of ssdeep digests> <threshold>`): the value's digest (`wafi_common::ssdeep`, written from the algorithm and checked against libfuzzy digest for digest and score for score, `scripts/test/testdata/ssdeep-ref.sh`) scores at least the threshold against one of the file's.
- **SecXmlExternalEntity:** not planned. This engine never fetches external entities, and that stays so.

### 5. ModSecurity audit and debug logs (both) (issue #105)

Done: the audit log as v3 writes it (`engine/audit.rs`, `engine/transaction/audit.rs`): SecAuditEngine (On, RelevantOnly, Off), SecAuditLog, SecAuditLog2, SecAuditLogParts (A to K, Z), SecAuditLogType Serial and Concurrent (Parallel), SecAuditLogFormat Native and JSON, SecAuditLogStorageDir, SecAuditLogRelevantStatus (PCRE syntax, look-ahead included), SecAuditLogDirMode, SecAuditLogFileMode and SecAuditLogPrefix, with `ctl:auditEngine` and `ctl:auditLogParts`. A record is kept as v3 keeps it: with the engine On, or RelevantOnly and a relevant status or a message for the audit log. The parts and fields are v3's, the match text (`Matched "Operator ...`) included; times are UTC; the match reference (offsets) is empty. Files open when the rules load (a path that cannot be written fails the load); a concurrent record is a file under the storage directory, named by time and unique id (cut to safe characters), with an index line. The `sanitise*` actions (ModSecurity v2's; v3 and Coraza lack them: `sanitiseArg`, `sanitiseMatched`, `sanitiseMatchedBytes`, `sanitiseRequestHeader`, `sanitiseResponseHeader`, also spelt `sanitize`) mask the named or matched values in the record. Not done: v3's HTTPS type (refused at load), the debug log (SecDebugLog, SecDebugLogLevel, `ctl:debugLogLevel`, accepted and ignored). The gateway runs the logging phase at the end of each request when an audit log or a phase-5 rule that writes a persistent collection is configured; it keeps its own security audit log besides.

### 6. PCRE-only regular expressions (v3) (issue #106)

Done: a pattern the linear-time engine refuses for a construct only PCRE's backtracking has (look-around, back-references, atomic groups, possessive quantifiers, `\K`, `\G`, `\Z`, `\h`, `\R`, `\Q...\E`, `(*UTF)`, `(*FAIL)`) runs on a backtracking matcher (`wafi-modsec/src/pcre.rs`), in `@rx`, `@rxGlobal`, the verify operators and key selectors. It matches as PCRE2 does, group for group: checked against libpcre2 on generated patterns (over a million cases, `scripts/test/testdata/pcre-ref.sh`). Its work is bounded: `SecPcreMatchLimit` steps (1,000,000 when unset; PCRE2's own default is ten times that) and 262,144 backtracking points; past them the rule neither matches nor fails, and MSC_PCRE_LIMITS_EXCEEDED and MSC_PCRE_ERROR are set, with their TX copies (v3's `reportRegexSearchError`; the gateway's 200005 and 200015 deny, as the recommended rule 200005 does). Linear-time matching stays the default: CRS never reaches this matcher. Not done: recursion and subroutine calls, conditionals, callouts and the backtracking control verbs other than `(*FAIL)` (the pattern is reported at load and its rule never matches).

### 7. Configuration errors and remaining v3.0.19 suite gaps (issue #107)

Done: the configuration errors the suite checks, response bodies, XML
into ARGS, nested Include paths (the suite's runner now resolves them from
v3's `test/` directory, as v3's runner does), XPath. Left:

| Gap | Suite cases |
| --- | --- |
| Directives v3 refuses at load ("not yet supported"), which this engine accepts and ignores: SecConnEngine, SecHash\*, SecGsbLookupDb, SecGuardianLog, SecContentInjection, SecStream\*BodyInspection, SecRuleInheritance, SecRulePerfTime, SecSensorId, SecServerSignature, SecCacheTransformations, SecChrootDir, SecCookieV0Separator, SecStatusEngine, SecInterceptOnError, SecConn\*StateLimit, SecDisableBackendCompression | none fails |
| XPath: axes other than child, descendant, descendant-or-self, self, parent and attribute; arithmetic (such an expression selects nothing and is reported at load) | none fails |

### 8. Not planned without a need

- **`exec` / SecRuleScript (Lua):** v3 runs Lua; Coraza accepts and ignores it. It would need an embedded interpreter on the request path; WASM plugins (`wafi-wasm`) cover custom logic.
- **SecRemoteRules:** v3 fetches rules over HTTPS at load; Coraza refuses it. The gateway's CRS updater fetches and verifies rule sets instead.
- **SecDataDir:** v3's on-disk (LMDB) collections. Collections are in memory; with `[security.redis]` they are also kept in Redis and shared by every gateway (docs/gateway.md, "WAF collections across instances"). They do not survive on disk without it.
- **Not implemented by either engine:** `append`, `prepend`, `proxy`, `pause`, `deprecatevar`, `@validateHash`, `@gsbLookup` and `@rsub`. v3 marks them "not yet supported" and Coraza lacks them.

## Different on purpose

Each is in the `.known` ratchets with its reason.

| This engine | v3 / Coraza | Why |
| --- | --- | --- |
| Linear-time regexes, but for the patterns only backtracking can run (section 6), which stop at 1,000,000 steps when `SecPcreMatchLimit` is unset | PCRE with limits (v3, ten times that by default), RE2 (Coraza) | no regex denial of service |
| An empty `@rx` pattern matches every value | as v3 (it was refused) | v3's `Rx::evaluate` |
| ENV holds only what `setenv` set | v3 exposes the process environment | it holds the gateway's secrets |
| `block` with no SecDefaultAction denies | both let it pass | a rule that says block should block (decided 2026-12-26, [decisions.md](../development/decisions.md)) |
| Reading a whole persistent collection reads this transaction's record | v3 lists every record in the store | one client must not read another's |
| A setvar on a collection no rule named does nothing | v3 writes to one record every request shares | as ModSecurity v2 |
| Collections are bounded: 100,000 records, timeout, 256 variables of 64 KiB | v3's in-memory store is unbounded | keys come from requests |
| A malformed response Content-Type has its body inspected | v3 skips it | fails closed |
| A lone `%` in an action's text is kept | v3's scanner drops it | a lexer quirk |
| `drop` reports 444 | v3 reports 403 | nginx's close-the-connection status |
| SecRuleUpdateActionById without a disruptive action keeps the rule's | v3 drops the rule's disruptive action whenever the update has any action that runs after the match; Coraza and v2 keep it | a tuning line (`SecRuleUpdateActionById 949110 "nolog"`) must not stop a rule from blocking |
| SecRuleUpdateActionById names every id and range listed (`4001-4002`, `5101 5102`) | v3 reads the first number (`std::stod`); Coraza as here | an update meant for a range applied to its first rule only |
| With no SecRuleEngine the engine is On (its rules block) | v3 runs disruptive actions only with SecRuleEngine On | a rule set loaded to protect should protect |
| An XPath name without a prefix matches the local name in any namespace | libxml2 matches elements in no namespace only | a default namespace (`xmlns="urn:x"`) would hide the document from every `XML:/a/b` rule |
| ARGS_COMBINED_SIZE is an integer (`22`) | v3 writes a double (`22.000000`) | as Coraza |
| With SecParseXmlIntoArgs, a namespace declaration is not an argument (it is charged to SecArgumentsLimit and the budget) | v3 adds `xml.r.@xmlns:p` | as a name it put `xmlns` into ARGS_NAMES, which CRS 941130 reads as an XSS vector: every namespaced body was blocked |
| A quoted argument ends on its line, and one a rule file never closes is refused | v3 reads on to the closing quote, or the end of the file | a silent half-rule is worse |
| An action written after a quoted value without a comma (`msg:'x' deny`) is refused | Coraza reads it; v3 does not load it | read as the value's text, its `deny` would be lost |
| A blank before `!` is ignored (` !@within a` is a negated `@within`) | Coraza reads a regex of that text | the negation the rule writes, not a regex that hardly matches |
| A line continued with `\` joins the next without a blank (`@pm foo\` then `bar` is one phrase) | as v3; Coraza keeps the words apart | v3's scanner |
| `@pmFromFile` takes each line as it is, blanks and all | as v3; Coraza trims | v3's `pm_from_file.cc` |
| `setenv` runs once per rule, after its last match | as v3; Coraza runs it per match | v3's action kind |
| MATCHED_VAR and MATCHED_VARS are cleared after each rule | as v3; Coraza keeps them | v3's `cleanMatchedVars` |
| A SecAction that says `chain`, and one without an id inside a chain, are chain rules | v3 has no SecAction chains (it refuses their id-less links) | as Coraza; alone, the head acted unconditionally |
| Header names are lower case in REQUEST_HEADERS_NAMES, MATCHED_VAR_NAME and FULL_REQUEST | v3 and Coraza keep the case sent | the gateway receives them so (HTTP/2 and /3 send them so): a rule writes `(?i)` or `t:lowercase` |
| A regex key selector matches names as bytes | Coraza matches code points | as v3's PCRE without UTF |
| Exclusions match argument keys exactly | v3 ignores case | never widens past what was written |
| A negated `@rx` reads `^` and `$` as the start and end of the whole value (unless the pattern writes `(?m)`) | v3 compiles every `@rx` multi-line | an allowlist (`!@rx ^[0-9]+$`) would pass `12\nattack` on its clean first line (as Coraza) |
| A key selector also folds Unicode case (`ARGS:is_admin` takes `iſ_admin`) | v3 folds ASCII case only | a backend comparing names that way reads it as `is_admin` (as Coraza) |
| A multipart field sent quoted-printable or base64 is inspected decoded as well as raw | v3 inspects the raw value | a backend that decodes it reads the decoded one (as Coraza) |
| Urlencoded body arguments over SecArgumentsLimit are a body error (REQBODY_ERROR) | v3 drops them unreported; Coraza as here | they would go uninspected |
| SecArgumentsLimit counts the query's and the body's arguments together | Coraza counts each source apart | as v3; a long query leaves less room for the body, which then errs |
| `@inspectFile` kills a program after 10 s (a match) | v3 waits for it | a request is not held forever |
| A urlencoded, JSON or XML body over SecRequestBodyNoFilesLimit gets SecRequestBodyLimitAction once phase 2's rules have run and none decided: Reject (also when unset) refuses it, ProcessPartial inspects its first bytes | v3 leaves it unparsed and to a rule on REQBODY_ERROR (as here when such a rule decides); ModSecurity v2 and Coraza reject it | without the rule, the body passed uninspected |
| A body-processor parse error (`MULTIPART`, `JSON`, `XML`, `URLENCODED`) still sets `REQBODY_ERROR` / `URLENCODED_ERROR` AND salvages readable fields, filenames, and XML text nodes into `ARGS_POST` / `FILES` / `XML:/*` within the argument budget (issue #126, after the WAFFLED evaluation; the salvage is frozen, [waf/request-bodies.md](request-bodies.md)) | v3 drops all parsed values after a parse/header/DTD/encoding error | backends (PHP, Go, Flask, Spring, libxml2) still parse malformed bodies; keeping `REQBODY_ERROR` enforces `200002` while salvage ensures OWASP CRS rules still block payloads when `200002` is off |
| A raw `#` ends the request target (URI_PARSE_ERROR is set) | Coraza keeps the query after it | rules written for v3 match the values without it; a rule can reject on the flag |
| REQBODY_PROCESSOR_ERROR is REQBODY_ERROR | Coraza leaves it 0 for arguments over the limit | a rule blocking on it keeps blocking |
| A `ctl:ruleEngine=On` after `Off` turns the engine back on | Coraza keeps it off for the transaction | the rules after it still run |
| A body of a type no processor takes (`text/plain`, `application/x-ndjson`, none) is also parsed into ARGS: one strict JSON document (an object or array, within the JSON processor's limits) as JSON (`json.` names; REQBODY_PROCESSOR stays empty, never a body error), with no media type also the form arguments of each of its strings holding the separator, `=`, `%` or `+`; anything else as a form. `SecRequestBodyUnknownArgs Off` turns it off | both leave ARGS empty: only rules reading REQUEST_BODY see it | an application that parses such a body anyway would get an attack no ARGS rule saw. JSON is sniffed because beacons, CSP reports and bot telemetry (Akamai's `sensor_data`) send it so, and split as a form it gave fragments of JSON syntax and of opaque strings that CRS 942550 and the semantic rules took for injections. With no media type Rack and Python's `cgi` read the body as a form, so what they get is still inspected in pieces: each string's form arguments, and the strings, numbers and literals between, though not a value spanning two strings as one (the JSON joining them, such as `","`, is not inspected with them; REQUEST_BODY has it). A declared type the transaction leaves unparsed no mainstream framework reads as a form (they read urlencoded and multipart only, which the transaction parses as such); code that form-parses the raw body itself gets fragments whose text is in a JSON value, `%`-encoded. An application reading the body as JSON now has its values inspected decoded (`\u0027`). The cost of the form view: a body with line breaks gives argument names with line breaks (CRS 921150) once a site allows such types (the evaluation's comparison of the CRS as shipped against the CRS tuned for APIs, E11 in [evaluation.md](../benchmarks/evaluation.md)) |
| A body with no Content-Type has no REQBODY_PROCESSOR | Coraza names it URLENCODED | as v3 |
| `@geoLookup` without a database, or for an address it lacks, does not match | Coraza's always matches and fills nothing | as v3 |
| A key or regex selector on ARGS, ARGS_GET, ARGS_POST (a form, not JSON or XML), REQUEST_COOKIES or the FILES collections also finds what was sent under a name PHP files under it (`user.id`, ` user id`, `user[id` are `user_id`); the `*_NAMES` lists hold both names, each entry named by its own (so CRS 921180 counts one parameter once) | v3 knows the name as sent | a PHP backend reads `$_GET['user_id']` (as Coraza, which does not do it for cookies) |
| A cookie pair without `=` is also a value (under an empty name), besides a name with an empty value | v3 keeps the name only | some backends read `{{payload}}` in `a=1; {{payload}}` as a value (as Coraza) |
| `@pm` also looks for a phrase that is not ASCII in lower case (`Админ`, `админ`) | v3 folds ASCII case only | as Coraza |
| `removeWhitespace` also drops the Unicode spaces of three bytes (U+2000 to U+200A, U+3000 and others) | v3 drops `isspace`, 0xA0 and 0xC2 bytes | as Coraza; both v3's bytes and these go |
| `normalizePathWin` drops a directory stream (`::$INDEX_ALLOCATION`, `:$I30:$INDEX_ALLOCATION`) from a segment a separator follows | v3 keeps it | Windows opens the directory: `.ssh::$INDEX_ALLOCATION\id_rsa` is `.ssh/id_rsa` (as Coraza; its other Windows rewrites, trailing dots and streams on the last segment, would hide `wp-config.` from CRS's file lists, so they are left out) |
| `removeComments` ends a `/*` or `<!--` comment at either `*/` or `-->` | Coraza ends each only at its own | as v3: either way hides something, and v3's way hides nothing v3 sees |
| `skipAfter` naming a rule id, not a marker, resumes after that rule (and its chain; where it would be in another phase, or was if removed at load) | v3 skips the rest of the phase | as Coraza; it runs more rules, never fewer |
| A number beyond 64 bits saturates in `@gt`, `@eq` and the others | Coraza compares it exactly | as v3 (`atoll`) |
| In the gateway, `@rbl` answers "not listed" for a name until its DNS answer arrives (asked in the background, at most 256 at once, kept for its TTL) | v3 waits on DNS in the request | a request never waits on DNS |

## Regenerating

```bash
python3 -I scripts/waf/feature-inventory.py          # gaps table; full TSV in ~/wafi-work/reports
WAFI_TEST_DATA=~/wafi-work/testdata cargo test --profile gate -p wafi-modsec --test 'ext_*' -- --nocapture
scripts/test/crs-conformance.sh
```
