# The semantic detection engine (`wafi-semantic`)

This document explains WaFi's semantic attack detection: what the engine
decides, how one value travels through it, how its work is bounded, how it
is wired into the WAF as SecLang operators and a built-in rule file, and
how it is combined with the OWASP CRS. It is written for someone who knows
HTTP and has seen a WAF rule, but not this code. The second half of the
document is history: the measurements that shaped the design, on a corpus
that has since been retired, kept so later changes can be compared with
them.

Related documents: [evaluation.md](../benchmarks/evaluation.md) (how the engine is
measured, and the current numbers), [waf/beyond-crs.md](beyond-crs.md)
(why: the CRS against SafeLine and open-appsec),
[waf/declarative-engine.md](declarative-engine.md) (a pilot
that describes languages as data instead of Rust),
[gateway.md](../gateway.md) (the `[waf]` settings and the per-scope modes),
[security/practices.md](../security/practices.md) (the rules every parser
here follows).

## Contents

1. [What the engine is for](#1-what-the-engine-is-for)
2. [The pipeline, per value](#2-the-pipeline-per-value)
3. [Bounded work: budgets, windows and incomplete inspections](#3-bounded-work-budgets-windows-and-incomplete-inspections)
4. [Field context: `kind=` and request-level analysis](#4-field-context-kind-and-request-level-analysis)
5. [The WAF operators](#5-the-waf-operators)
6. [The built-in rules (`semantic.conf`)](#6-the-built-in-rules-semanticconf)
7. [Response-side leak detection](#7-response-side-leak-detection)
8. [Engineering rules, tests and fuzzing](#8-engineering-rules-tests-and-fuzzing)
9. [Measuring it](#9-measuring-it)
10. [Known gaps and next steps](#10-known-gaps-and-next-steps)
11. [History: measurements on the retired Dev/Holdout corpus](#11-history-measurements-on-the-retired-devholdout-corpus)

## 1. What the engine is for

A **WAF** (web application firewall) inspects HTTP requests and refuses
those that carry attacks. WaFi's WAF is `wafi-modsec`, an engine that runs
ModSecurity's rule language (SecLang). The rule set most WAFs run is the
**OWASP CRS** (Core Rule Set): a few hundred rules, mostly regular
expressions over keywords and characters, each of which adds points to an
**anomaly score**; a request whose score reaches a threshold (5 by
default, one "critical" rule) is refused. The CRS's **paranoia level**
(PL1 to PL4) chooses how many of its rules run; PL1 is the default and
the least noisy.

Regexes over keywords are noisy on ordinary traffic (a search for
`select a union rep` or a JSON telemetry blob full of quotes and
brackets) and can be evaded by spellings the regex did not foresee. The
semantic engine asks a different question of each value:

> Placed where an application might put it (inside a SQL string, an HTML
> attribute, a shell command line, a file path, ...), does this value
> break out of its place and form a working attack in that language?

It answers with a lexer and a bounded parser per language, so
`' OR 1=1 --` is a SQL tautology after a quote breakout, while
`O'Brien` closes a quote and builds nothing. The goal is fewer false
positives than the CRS's regexes and better detection of obfuscated
payloads, while staying deterministic, in-process and linear in time, with
no online learning.

**Terms used below.**

| Term | Meaning |
| --- | --- |
| value | one byte string the WAF inspects: a query argument, a header, a cookie, a JSON field, a raw body |
| language | one of the 13 attack languages the engine parses (§2.3) |
| analyser | the code for one language (`crates/wafi-semantic/src/<language>`) |
| finding | an analyser's verdict: a tier, a construct name such as `sql.union_select`, the context the value was assumed to land in, and the byte span that holds the injected part |
| tier | how sure and how dangerous: **Low** (suspicious tokens only), **Medium** (a valid injection fragment), **High** (a complete, dangerous construct); the WAF blocks at Medium and above by default |
| incomplete inspection | a notice that an analyser or the decoder stopped early at a budget and did not read the whole value (§3) |
| decoded variant | the value after one or more decodings (URL, HTML entities, Base64, ...), with the decode path that produced it |

**Where the code is.**

| Part | Path |
| --- | --- |
| the engine: decoder, byte profile, 13 analysers, request context | `crates/wafi-semantic/src` (pure, no I/O, `#![forbid(unsafe_code)]`) |
| the SecLang operators (`@detectSemantic`, `@detectSQLi2`, ...) | `crates/wafi-modsec/src/operators/detection.rs` |
| the built-in rules | `crates/wafi-core/waf/semantic.conf`, `crs-semantic.conf`, `modes-semantic.conf` |
| how the gateway loads them | `crates/wafi-core/src/waf.rs` (`Waf::load`) |
| the evaluator and profilers | `crates/wafi-modsec/examples/semantic_eval.rs`, `semantic_profile.rs`, `replay_raw.rs`, `crs_vs_semantic.rs` |

The engine is independent of the libinjection port in
`crates/wafi-modsec/src/libinjection`, which keeps ModSecurity's
`@detectSQLi` and `@detectXSS` exact and serves the tests as a reference.

## 2. The pipeline, per value

`Engine::inspect` (`crates/wafi-semantic/src/lib.rs`) takes one value and
returns an `InspectionReport`. It runs four steps; the code and the
comments name them "step 1" to "step 4".

```mermaid
flowchart LR
    V["value (bytes)"] --> P["step 2: ByteProfile<br/>one pass, 31 byte classes"]
    P --> G{"guess: maybe_matches<br/>per language"}
    V --> D["step 1: decode<br/>bounded, at most 16 variants"]
    D --> DV["decoded variants<br/>each with its profile and decode path"]
    DV --> G
    G -->|"plausible"| A["step 3: analysers<br/>13 languages, in DETECT_ORDER"]
    G -->|"ruled out"| SK["skipped, costs nothing more"]
    A --> F["findings<br/>tier, construct, span"]
    A --> I["incomplete notices<br/>language, reason"]
    F --> J["step 4: judge<br/>InspectionReport: best, findings, incomplete"]
    I --> J
    J --> O["operator policy<br/>minimum tier, incomplete="]
```

The raw value is analysed first. Decoding runs only when the rule asks for
it (`decode`); the decoded variants are then analysed one after another,
and a language that already has a High finding is not run again on later
variants.

### 2.1 Step 1: decode

`crates/wafi-semantic/src/decode.rs` produces the decoded variants of a
value: a breadth-first search over decodings, iterative (no recursion),
deduplicated, each variant keeping the list of decodings that made it
(`url>base64`). The decodings (`DecodeStep`):

| Step | Decodes |
| --- | --- |
| `url` | `%XX`, `%uXXXX`, `+` as a space |
| `html_entity` | HTML character references, named (the WHATWG list) and numeric |
| `unicode_escape` | `\uXXXX`, `\u{...}`, `\xXX`, three-digit octal escapes (only when there are at least three), RFC 2152 UTF-7 shift sequences (`+ADw-`), UTF-16/UTF-32 text interleaved with NULs, overlong UTF-8 and IDNA/fullwidth confusables mapped to their ASCII |
| `base64` | runs of Base64 (also inside `data=...`, `/api/<b64>`, `tok-<b64>`, MIME-wrapped, UTF-16LE) that decode to mostly printable text |
| `hex` | runs of hex (`0x...`, contiguous or space-separated) that decode to printable text with letters, or to text that is itself encoded (`&#`, `\<digit>`, `%XX`); a decimal number is not |

Budgets (`DecodeConfig::default`): depth 4 decodings, 16 variants, 32 KiB
plus four times the value's length of variant bytes, and 128 KiB plus 16
times the length of bytes read by the decoders. A run of Base64 or hex
must be at least 16 bytes. A repeated decoding of one kind (`url` four
times over) is followed to its end before mixed paths are explored, so a
decoy encoding layered over a payload cannot use up the variant budget
first. When a budget ends the search, the report gets a `decode_budget`
notice (§3).

Each variant's byte profile is computed once, by the decoder, and reused
by the analysers. A finding on a decoded variant also carries `raw_span`,
the span in the raw value: `decode::span_map` replays the variant's
decode path, recording each splice (input range to output range), and
maps the span back; a bound inside a decoded region widens to the whole
region. This replay runs only for findings, not for every variant.

A finding's span is on the bytes that matched, and its context says how a
part of the value was read (`json_value`, `json_object`, `single_quoted`,
`embedded_paren`, ...). The field checks read more than the value: a
finding from the parameter's name is `field_name`, and one from an
assembled duplicate parameter `hpp_assembly`, both without a `raw_span`
(their span indexes that text); one from `name=value` is `name_value`,
mapped onto the value (#189).

**Decoded variants of binary values are read around their changes.** In
random bytes, `+` and stray `%xx`, `\x..` or overlong UTF-8 sequences turn
up every few hundred bytes, so a binary value of 100 KiB used to get four
decoded variants that were near-copies of it, each analysed in full by
every analyser. The decoder now records where each variant differs from
the raw value (`DecodeResult::changes`: the ranges a decoding replaced,
carried through each later decoding), and the engine reads a variant that
holds control bytes only around those changes:

- A *segment* is a run of bytes between two control bytes (C0 controls
  other than tab, line feed, vertical tab, form feed and carriage return,
  and DEL; outside comments and strings they are syntax errors in
  JavaScript, SQL, XML and template expressions, and end a shell
  command's name). Each change is read with the segment around it, the
  control byte on each side included; parts closer than 16 bytes are read
  together (`variant_regions` in `lib.rs`).
- A variant with no control bytes (every text value), or whose one part
  is the whole variant, is read whole, as before. The choice depends on no
  share of the value, so padding cannot move it: padding in front only
  extends the first segment.
- A part whose bytes the parent variant (the one it was decoded from)
  already had, read in parts too, is not read again: only parts holding a
  change of the last decoding are new.
- Reading in parts is a limit like a scan window: a construct can still
  cross a control byte (a comment or a string holding one), and a segment
  read alone starts where the value does not (after a quote, or with a
  comment opening it). So only a segment's **High** findings count, and
  every variant read in parts adds a `variant_segments` notice (§3.1):
  never a silent pass. The tests are
  `encoded_attacks_in_binary_values_are_found_in_their_segments` and
  `reading_in_segments_is_reported`
  (`crates/wafi-semantic/tests/it/linearity.rs`).

A caller that already has decoded variants can pass them to
`Engine::inspect_with_variants` instead; those are read whole.

### 2.2 Step 2: guess (the byte profile)

`ByteProfile::of` (`crates/wafi-semantic/src/profile.rs`) reads the value
once and records, in a 32-bit mask, which of 31 byte classes it holds
(lower and upper letters, digits, quotes, `<`, `>`, brackets, `$`, `%`,
`;`, `|`, `&`, `/`, `\`, NUL, control bytes, non-ASCII, ...). Each analyser's
`maybe_matches` tests that mask against what its language needs (SQL needs
a quote, a space, a parenthesis, an `=` or similar; HTML needs `<` or
`on...=` or `javascript:`; a path needs `.` or `%`), so most benign
values leave after a few bitwise operations.

The profile also holds the masks of the head and tail windows of each
scan window size shorter than the value (16, 128 and 256 KiB:
`SCAN_WINDOWS`), so an analyser that reads only its windows of a long
value (§3) does not profile them again.

The same module has the exact search helpers the analysers share:
`find_ci` (case-insensitive substring search, candidates found by the
needle's first byte eight bytes at a time), `find_each_ci` (a list of
needles sharing a lead byte in one pass), and the case-sensitive
`find_byte`, `find_byte2`, `find_any`, `find`.

### 2.3 Step 3: the 13 analysers

Each analyser has a lexer, a bounded parser and a model of the contexts a
value can land in. It tries the value in each context, and reports an
attack only when the value breaks out of the context and what follows is a
working construct of the language. The table lists them in the engine's
attribution order (`DETECT_ORDER`, below), with the operator that runs
each one alone.

| Language | Operator | Contexts and what counts as an attack | Constructs (examples) |
| --- | --- | --- | --- |
| `xml` | `@detectXXE` | XML documents: a DOCTYPE with external entities, XInclude, XSLT that executes, entity-expansion bombs; Apple and W3C plist DTDs are allowed | `xml.xxe_external_entity`, `xml.entity_expansion`, `xml.xinclude`, `xml.xslt_exec` |
| `lookup` | `@detectLookup` | Log4j `${...}` lookups, evaluated statically (nested `${${lower:j}ndi:...}` resolved without I/O), Java EL, SpEL, OGNL; Text4Shell | `lookup.jndi`, `lookup.code_exec`, `lookup.text4shell`, `lookup.obfuscated` |
| `template` | `@detectSSTI` | server-side template injection in Jinja2, Twig, Freemarker, ERB, Velocity, Thymeleaf, Smarty, Razor, Handlebars, Pug, XWiki, Apache Commons Jelly and others: an expression that reaches code execution | `template.gadget_chain`, `template.directive_exec`, `template.jelly_evaluate`, `template.probe` |
| `deser` | `@detectDeser` | serialized objects: Java (`rO0AB`, raw, hex) with a known gadget, Fastjson/Jackson `@type`, XStream and `XMLDecoder`, PHP `serialize`, Python pickle, .NET `$type` and `BinaryFormatter`, Ruby Marshal and YAML, `node-serialize`, YAML alias bombs, JavaScript prototype pollution; Shiro `rememberMe` cookies under a published default key, Hessian calls with gadget classes, and JDBC URLs whose options load classes, run scripts or read local files (#117) | `deser.java_serialized`, `deser.php_object`, `deser.prototype_pollution`, `deser.shiro_remember_me`, `deser.hessian_gadget`, `deser.jdbc_url_gadget` |
| `code` | `@detectCode` | server-side code: PHP, Python, Node.js, Java and Ruby execution sinks, JSP/ASP.NET directives, Server-Side Includes | `code.php_exec`, `code.python_exec`, `code.ssi_directive` |
| `xss` | `@detectXSS2` | HTML text, quoted and unquoted attributes, URL attributes, script bodies: an HTML5 tokenizer, then a JavaScript parse (`js/`) of the script part, which needs a call, an assignment to a sink or `eval`; framework directives (Alpine, htmx, Vue, Angular) and mutation-XSS forms | `xss.script_tag`, `xss.event_handler`, `xss.attr_breakout`, `xss.javascript_uri` |
| `nosql` | `@detectNoSQL` | MongoDB operators where data is expected (`{"$ne":1}`, `$where` with JavaScript), Redis RESP and inline commands | `nosql.operator_injection`, `nosql.code_exec`, `nosql.redis_command` |
| `sql` | `@detectSQLi2` | the value bare, inside `'...'`, `"..."`, `` `...` `` (with and without backslash escapes), after a number, or appended to a value the application wrote; dialects of MySQL (with `/*! */`), MSSQL, PostgreSQL, Oracle, SQLite; after a quote that closes the application's string, a subquery calling a dangerous function glued to it (`'(select*from(select(sleep(20)))a)'`, scanners' time-based probe), which no dialect runs as written, is Medium | `sql.union_select`, `sql.tautology`, `sql.stacked_statement`, `sql.comment_truncation`, `sql.dangerous_function`, `sql.subquery_probe` |
| `xpath` | `@detectXPath` | XPath 1.0/2.0 breakouts from a string or predicate (`' or count(//user)=1 or 'a'='b`), as against a complete standalone query | `xpath.injection` (High), `xpath.query_standalone` (Medium) |
| `ldap` | `@detectLDAP` | RFC 4515 search filters after a breakout (`admin)(&)`, `*)(uid=*`), RFC 4526 absolute filters, NUL truncation, as against a complete standalone filter | `ldap.filter_injection` (High), `ldap.filter_standalone` (Medium) |
| `shell` | `@detectRCE` | POSIX `sh`, `cmd.exe`, PowerShell, argument injection: a dangerous command word after `;`, `\|`, `&`, a backtick, `$(` or a newline, a redirection to a sensitive path, a subshell; a POSIX command counts only if its line parses as `sh` would parse it (`shell/posix.rs`); in a `(...)` group opened after a word (`notes (rev 3)`), which no POSIX shell runs and PowerShell evaluates as an argument, only a command PowerShell can run (`cat`, `curl`, `whoami`, not `rev` or `sed`) counts; after a quote that closes the application's string, a command substitution counts wherever it is (glued to a word, inside a double-quoted string: ``'"a`id` ``); the value is also read as the text of a double-quoted string (`echo "$VALUE"`), so an apostrophe or `#` hides no substitution at any distance (`O'Brien ... $(id)`); a probe (`id`, `ls`, `ps`, `df`, `netstat`, `env`, ...) that ends the value is Medium after `&` or a line break (`x&id`, a last line `ls`) and when it touches `;`, `\|`, `&&` or `\|\|` (`;ps`) | `shell.command_chain`, `shell.command_substitution`, `shell.redirection`, `shell.powershell` |
| `ssrf` | `@detectSSRF` | URL-shaped values: a WHATWG-style parse with every IP spelling resolved (decimal, octal, hex, IPv4-mapped IPv6), pointing at loopback, private ranges, cloud metadata, internal service names or out-of-band callback domains; a Content-Security-Policy is checked per directive; an open-redirect probe, a `Refresh` value with a quoted external URL (`5;url='https://…'`) where the value or a path segment starts, followed by nothing, `/` or `?` (Medium; a URL alone never counts) | `ssrf.cloud_metadata`, `ssrf.loopback`, `ssrf.private_network`, `ssrf.oast_domain`, `ssrf.refresh_redirect` |
| `path` | `@detectPath` | file paths with every encoding and both separators normalised: escaping the root, naming a sensitive file (`/etc/passwd`, Kubernetes and cloud secrets, `/proc/<pid>/`), PHP stream wrappers, UNC shares | `path.traversal`, `path.sensitive_file`, `path.lfi_wrapper`, `path.unc_share` |

The analysers of `deser`, `ldap`, `xpath` and `code` were split out of
`nosql`, `lookup`, `xml` and `template`; a rule that names one of those
four old umbrella names in `langs=` still gets both, with a load-time
warning (§5.1).

### 2.4 Step 4: judge

Each analyser returns at most one finding and at most one incomplete
notice per value (`AnalysisOutcome`). The engine keeps the highest-tier
finding per language over the raw value and its variants, and builds the
`InspectionReport`:

- `best`: the single highest-tier finding. On a tie the language earlier
  in `DETECT_ORDER` wins: `xml`, `lookup`, `template`, `deser`, `code`,
  `xss`, `nosql`, `sql`, `xpath`, `ldap`, `shell`, `ssrf`, `path`.
  Containers come first, so a payload that nests one language in another
  is named after the outer one (XXE wrapping a `file://` URL is `xml`,
  JNDI wrapping `ldap://` is `lookup`, a template wrapping a shell command
  is `template`).
- `findings`: the highest finding of each language that matched.
- `incomplete`: every budget reached (§3).

A finding in the report (`DetailedFinding`) also carries the decode path,
a matched snippet of at most 128 bytes, the span in the raw value, and
`also_matched`: the other languages that found something at the same tier.
These become the rule's captures (§5.3).

## 3. Bounded work: budgets, windows and incomplete inspections

Hostile input must not make the WAF spend unbounded CPU or memory
(AGENTS.md §2), so every analyser is linear in its input and every loop
that could repeat has a cap. A cap is a risk of its own: an attacker who
pads a payload past it must not get a clean pass. Three rules govern this,
each with invariant tests (`crates/wafi-semantic/tests/it/budget_and_exemption_invariants.rs`)
and checks in the `semantic_detect` fuzz target.

**Rule 1: no budget ends silently.** Every cap either still inspects the
rest of the value, or adds an `IncompleteInspection` (the language, a
stable reason, the bytes read and the length) to the report.

- Long values are read as a **head and a tail window**: an analyser with a
  128 KiB window reads the first 96 KiB and the last 32 KiB of a longer
  value (`head_tail_slices`), so padding in front of a payload cannot push
  it out of sight; the middle is reported as `scan_bytes_truncated`.
- Caps on loops that are linear anyway were removed rather than kept.
- A decision taken on a share of the whole value is one that padding
  controls, so such decisions are taken per segment instead: UTF-16 text
  is decoded wherever a run of it is, not when NULs make up a share of the
  value; a check of "the first occurrence only" tries every occurrence.
- The invariant test: any length of harmless padding (several kinds,
  lengths from 0 to over 256 KiB) in front of a detected sample of each
  language leaves it detected or reported incomplete.

**Rule 2: an exemption may demote, never drop High.** Some benign content
looks like an attack: bot-telemetry "symbol soup", CSP reports, transport
headers. But an attacker writes every byte an exemption looks at. So the
telemetry-noise check (`has_local_telemetry_noise`) reads the match alone,
never what surrounds it, and only demotes findings below High; and a file
header exempts nothing. Until 2026-12-31 a value that began like a PNG,
JPEG, gzip, ZIP or PDF file lost its Medium findings, so 33 forged bytes let
`;id` through (issue #193). What the removal costs, measured: on 4,390 real
PNG, JPEG, PDF, ZIP and gzip files sent through the default rules, no
refusal more as a multipart file part and one more as a raw body (a PNG); on
the evaluation's 106,525 benign requests, one more (a compressed telemetry
beacon sent without a Content-Type). Both are raw bodies read as form
fields, with the finding in the field that starts with the file header.
The invariant test: High samples behind forged file headers, control
bytes, noise and CSP wrappers stay High.

**Rule 3: no gate on the length of the whole value.** Such a cap is one
that padding controls. Two checks that could match anywhere in prose keep
one, measured without the blanks around the value: Pug code (lifted when the
value starts with a `- var` line) and the `.constructor(` sink.

The engine's request-context API (§4) can also skip languages on a
transport header, but only when the value parses completely in the
header's own RFC grammar, which an attack does not.

### 3.1 Incomplete reasons

| Reason | Language | Meaning | Kind |
| --- | --- | --- | --- |
| `scan_bytes_truncated` | every analyser | the value is longer than the analyser's window and only the head and tail were read; windows are 16 KiB (`ldap`, `xpath`), 256 KiB (`xml`), 128 KiB (the rest) | size |
| `decode_budget` | none (engine) | the decoder stopped at a depth, variant or byte budget | size |
| `variant_segments` | none (engine) | a decoded variant holding control bytes was read only in the segments around its changes, where only High findings count (§2.1) | size |
| `engine_work_budget` | none, or the language it stopped at | the engine's per-value budget of analysed bytes across all analysers and variants (`max_work_bytes`, 64 MiB) ran out | size |
| `token_budget` | `sql` | more SQL tokens in one context than the grammar's budget (4,096, `sql/grammar.rs`) | **structural** |
| `segment_budget` | `path` | more path segments than the budget (4,096) | **structural** |
| `shell_budget` | `shell` | a structural budget of the shell parser reached (tokens, commands, nesting) | **structural** |
| `template_budget` | `template` | a structural budget of the template parser reached (blocks, expression tokens) | **structural** |
| `token_budget` | `xml` | more XML tokens than the lexer's budget | size |
| `embedded_probe_budget` | `sql` | the scan for SQL embedded in longer text stopped after its probes | size |
| `eval_budget` | `lookup` | the static lookup evaluator stopped (passes, expansions or resolved bytes) | size |
| `url_probe_budget`, `bare_oast_window` | `ssrf` | the URL probes or the bare-host OAST scan stopped | size |
| `xss_or_js_budget` | `xss` | the HTML or JavaScript scan stopped at a token or probe budget | size |
| `shell_scan_budget`, `template_scan_budget` | `shell`, `template` | a lexer's lookahead for a closing `)`, backtick, brace or block end stopped | size |
| `probe_budget` | `deser` | the serialized-stream probes stopped | size |
| `hpp_budget`, `hpp_key_budget` | none | request-level parameter assembly stopped (§4; only `detect_request`) | size |

**Structural budgets** are the four marked above. They mean "this value
has more structure than any normal input" (thousands of SQL tokens or
path segments), not "this value is large". A reason is structural when
its benign rate was below 0.001% of requests on the evaluation corpus and
it was not seen in attacks without a finding, measured per field and
through the shipped rule file (the measurement is in §11.6). Under the
default operator policy, a structural budget counts as a Medium finding;
every other reason is a notice. The list is `is_structural_budget` in
`crates/wafi-modsec/src/operators/detection.rs`.

The XML 256 KiB window is deliberately not structural: through rule
210003 on a large `REQUEST_BODY` it was reached by 0.068% of benign
requests, so it is a size limit and scores like the other notices.

### 3.2 Fail-closed over-budget findings

Separately from notices, a few analysers report a **Medium finding** named
`<language>.over_budget` (`sql`, `path`, `xss`, `shell`, `template`,
`lookup`, `xml`) when genuine language syntax exhausts a structural work
budget, and the engine reports `engine.over_budget` when its per-value
work budget runs out before any finding. These are fail-closed: a value
too complex to finish reading is treated as an attack. The operator
option `fail_open_budget` drops them (and stops structural budgets from
matching), for a rule that prefers to pass such values.

A budget that only limits size never produces a finding. An earlier
version turned several lookahead budgets into Medium findings and the
false-positive rate on benign traffic rose from 0.17% to 6.3% of requests
(JSON-in-JSON telemetry is full of `\":`, `{`, `$(` and `${`); they are
notices now, and the test `budgets_are_not_findings`
(`tests/it/reported_payload_rows.rs`) keeps them so (§11.6).

## 4. Field context: `kind=` and request-level analysis

Some values are attacks in one field and the field's purpose in another:
`{"$gt":18}` at a login is NoSQL injection, in a query API it is the API.
The engine cannot tell from the value, so a rule can declare what the
fields it inspects hold, with `kind=` on `@detectSemantic` (`ContentKind`
in `crates/wafi-semantic/src/context.rs`). The rule's targets choose the
fields; a `chain` or a location block narrows them to a path.

| `kind=` | For | Effect |
| --- | --- | --- |
| `plain` (default) | ordinary parameters | none |
| `url` | a URL or `host:port` parameter (webhooks, callbacks) | also reports a bare `127.0.0.1:6379` or `localhost:8080` as SSRF |
| `richtext` | editor or CMS content | embeds (`xss.dangerous_tag`, a YouTube `<iframe>`) and `on*` handlers that only call page code (`track('x')`) drop to Low; a handler with a dangerous call or sink stays High |
| `code` | tickets, documentation, code snippets | every finding is at most Low |
| `querydsl` | an API that takes query documents | MongoDB operators and standalone LDAP/XPath queries drop to Low; `$where`, code execution and the other languages stay |

Low findings are below the default rules' Medium threshold: logged by a
rule that asks for `low`, never blocked by the default ones.

```
SecRule ARGS:description|ARGS:body "@detectSemantic medium decode kind=richtext" "id:1001,phase:2,deny,log,capture"
SecRule ARGS:snippet "@detectSemantic medium decode kind=code" "id:1002,phase:2,deny,log,capture"
SecRule REQUEST_URI "@beginsWith /api/search" "id:1003,phase:2,deny,log,chain"
    SecRule ARGS:filter "@detectSemantic medium decode kind=querydsl" "capture"
SecRule ARGS:webhook_url "@detectSemantic medium decode kind=url" "id:1004,phase:2,deny,log,capture"
```

On a site with an API contract the gateway declares the kinds itself, from
the schema (`x-wafi-kind`, `contentMediaType`, `format`), for query
parameters and JSON body fields
([api-contract.md](../security/api-contract.md#field-kinds-from-the-contract));
its rules take those fields out of 210002 and inspect them with their
kind (ids from 9500000, tagged `wafi-api-kind`).

The engine also has a richer API that the WAF operators do not use yet
and the evaluator (`semantic_eval --detect-request`) measures:

- `Engine::detect_field` / `inspect_field` with a **surface** (path, query
  key or value, header, cookie, JSON or form field, XML or raw body) and
  the field's name. A transport header (`Accept`, `Accept-Language`, ...)
  skips `sql`, `path`, `xml` and `xpath` on its raw value only when the
  value parses completely in the header's own RFC grammar
  (`Accept: 1 UNION SELECT ...` does not, and is inspected with every
  language); decoded variants always get every language. A keyed field
  whose name holds structural syntax (`user[$ne]`, `__proto__`) is also
  inspected as its name and as `name=value`.
- `Engine::detect_request` over all of a request's fields: duplicate
  parameters (HTTP parameter pollution, `a=UNION&a=SELECT`) joined and
  inspected again, up to 8 values per name and 128 names, and a promotion
  of findings that several fields share.

The WAF operators inspect each value with surface "unknown", so in the
gateway headers are inspected with every language and parameter names are
inspected by listing `ARGS_NAMES` as a target.

## 5. The WAF operators

`wafi-modsec` adds the engine to SecLang as operators
(`crates/wafi-modsec/src/operators/detection.rs`). They run on the value
as the request carried it: a byte that is not UTF-8 reaches the analyser
as that byte.

### 5.1 `@detectSemantic`

All 13 languages, one byte profile and one decoding per value. Arguments,
whitespace-separated, all optional:

| Argument | Default | Meaning |
| --- | --- | --- |
| `low`, `medium`, `high` (or `tier=...`) | `medium` | the lowest tier that matches |
| `decode`, `nodecode` | `nodecode` | run step 1 (bounded decoding) |
| `incomplete=pass\|structural\|match` | `structural` | what a value with no finding but an incomplete inspection does (§5.4) |
| `markdown` | off | the values are texts that people write: a harmless command in a Markdown code span matches as `shell.markdown_code_span`, tier low, whatever the lowest tier (§5.1.1) |
| `fail_open_budget` | off | drop `*.over_budget` findings and do not match structural budgets (§3.2) |
| `kind=plain\|url\|richtext\|code\|querydsl` | `plain` | the field's business content (§4) |
| `langs=sql,xss,!deser,...` (or bare names) | all 13 | the languages to run; `!name` excludes one; aliases such as `sqli`, `rce`, `lfi`, `xxe`, `ssti` are accepted |
| `oast=d1,d2,...` | none | extra out-of-band callback domains that `ssrf` reports as High (`ssrf.oast_domain`) |

`langs=nosql`, `lookup`, `xml` and `template` still also select `deser`,
`ldap`, `xpath` and `code`, the languages later split out of them, and
the rule's load logs a warning naming both ways to write it
(`langs=nosql,deser` to keep the meaning, `langs=nosql,!deser` for
`nosql` alone).

#### 5.1.1 `markdown`: commands in code spans

``Use `kubectl get pods` to list all pods in the namespace.`` is a command
substitution to a shell and a sentence to everybody else. Tickets, comments,
wikis and chats are full of them: the engine refused 12.5% of the requests
that carry Kubernetes documentation, most of them for this (#177). With
`markdown`, such a value is logged and not refused. `semantic.conf` sets it for parameters
only; the path, headers, cookies and names hold no sentences.

The analysis stays in charge (`crates/wafi-semantic/src/shell/code_span.rs`):

1. The backticks are paired as a shell pairs them, each with the next. A
   value in which a shell could start one backtick later (a `'` or a `\`
   inside a span, a line end inside a span that a `#` comment hides) is not
   accepted: the shell would run the text *between* two spans.
2. The harmless parts are found: spans, lines of a fenced block and the
   block's language (`` ```bash copy ``). At least five words of prose must
   stand outside the spans, and a span must stand free.
3. They are replaced, and the value is analysed again as what the shell may
   see: a word, an assignment, nothing. Every other span is analysed on its
   own. Whatever else the value holds is found as before.

Harmless is a list, not the absence of a danger: commands that print
(`ls`, `cat file.txt`), the subcommands of `kubectl`, `docker` and
`systemctl` that only read (`kubectl get`, `describe`, `logs`; `docker
ps`, `images`, `logs`; `systemctl status`, `show`), a command named
without arguments (`docker run`), and `sudo` before a command that is not
reported without it (`sudo kubectl ...` and `sudo systemctl ...` are judged
as the command without `sudo`). A subcommand that changes a cluster, a
container or a service (`kubectl create`, `apply`, `patch`, `scale`;
`docker start`, `build`, `compose up`; `systemctl enable`, `restart`) is
not harmless: a shell handed the text runs it as surely as a download. Downloads, interpreters, deletions, `exec`, probes (`id`, `whoami`,
`sleep`), separators, redirections, expansions, paths outside the working
directory, hidden files and names of secrets never are.

What it costs: when an application passes a whole parameter to a shell, an
attacker can now run the listed commands from within a sentence. What it
gains, requests refused by the engine before and after (snapshot v3.2,
parameters with a backtick; the Kubernetes documentation was not used to
write the list):

| Texts | Requests | Before | After |
| --- | ---: | ---: | ---: |
| Kubernetes documentation | 8,000 | 12.53% | 8.26% |
| tldr pages | 20,321 | 13.38% | 10.14% |
| GitHub Docs | 45,654 | 2.72% | 2.42% |
| GitHub security advisories | 30,000 | 3.64% | 3.50% |
| 430,744 attack requests, those with a backtick | 9,425 refused | | 9,425 refused |

The list first also held subcommands that change state (`kubectl create`
and `apply`, `docker start`, `systemctl enable` and `restart`), so a
parameter holding, for example, a cluster-admin role binding in backticks
was only logged. Keeping only the reading subcommands (2026-12-31) costs,
with the gateway's default rules (refused, before and after): Kubernetes
documentation 9.80% → 11.10% (+104 of 8,000), tldr pages 11.56% → 11.69%
(+27), GitHub Docs 3.87% → 3.89% (+7), GitHub security advisories 5.85% →
5.87% (+6); on wafi-datasets' `val` no request changed. A field that
carries documentation is declared `kind=code`.

15,000 accepted values, random mixtures of prose, spans, fences, quotes and
separators, were run in dash, bash, zsh and BusyBox at six places of a
command line with stub commands. None ran anything that it would not run
with the harmless parts taken out. What is left of the false positives is
mostly `` `id` `` as the name of a field and real downloads and deletions.

### 5.2 Single-language operators

`@detectSQLi2`, `@detectXSS2`, `@detectLookup`, `@detectPath`,
`@detectRCE`, `@detectSSTI`, `@detectNoSQL`, `@detectSSRF`, `@detectXXE`,
`@detectDeser`, `@detectLDAP`, `@detectXPath` and `@detectCode` run one
analyser (the table in §2.3) on the raw value. They take
`[low|medium|high] [incomplete=pass|structural|match]` and do not decode:
decoding is left to the rule's transformations (`t:urlDecodeUni`, ...).
`@detectSQLi` and `@detectXSS` are ModSecurity's libinjection operators,
unchanged.

### 5.3 Captures

With the rule action `capture`, a match sets:

| Variable | A finding | An incomplete inspection that matched |
| --- | --- | --- |
| `TX.0` | the construct (`sql.union_select`) | the reason (`decode_budget`, `token_budget`) |
| `TX.1` | the language | the language (empty for engine-wide reasons) |
| `TX.2` | the tier: `low`, `medium`, `high` | `medium` for a structural budget, `incomplete` otherwise |
| `TX.3` | the decode path (`url>base64`; empty for the raw value) | empty |
| `TX.4` | the matched snippet, at most 128 bytes | the reason |
| `TX.5` | other languages that matched at the same tier, comma-separated | empty |

The single-language operators set `TX.0` to `TX.2` and `TX.4` the same
way; `TX.3` is empty since they do not decode.

### 5.4 From report to match: the incomplete policy

```mermaid
flowchart TD
    R["InspectionReport of one value"] --> B{"a finding at or above<br/>the rule's tier?"}
    B -->|"yes"| M["match<br/>TX.0 construct, TX.2 its tier"]
    B -->|"no"| N{"incomplete notices?"}
    N -->|"none"| X["no match"]
    N -->|"yes"| S{"a structural budget, tier at most medium,<br/>no fail_open_budget, policy not pass?"}
    S -->|"yes"| MS["match<br/>TX.0 reason, TX.2 medium"]
    S -->|"no"| P{"incomplete=match?"}
    P -->|"yes"| MI["match<br/>TX.0 reason, TX.2 incomplete"]
    P -->|"no"| X
```

- `incomplete=structural` (the default): a structural budget matches as a
  Medium finding would; every other reason does not match.
- `incomplete=match`: every other reason matches too, with tier
  `incomplete`, so the rule can record it apart from findings.
- `incomplete=pass`: nothing but findings match.

Why only structural reasons match by default: incomplete inspections are
common in ordinary traffic. On the evaluation corpus about 1.4% of hard
benign requests had at least one notice, mostly large values past a
16 KiB or 128 KiB window, `decode_budget` and the lookup evaluator's
budget, while the structural reasons were below 0.001% (the table is in
§11.6). Blocking on any notice would refuse more benign traffic than all
findings together.

## 6. The built-in rules (`semantic.conf`)

The gateway carries `crates/wafi-core/waf/semantic.conf` built in and
loads it when `[waf] semantic = true`, the default
([gateway.md](../gateway.md), "WAF"). Without the CRS it comes after the
policy's tuning; with the CRS it is inserted just before the CRS's
blocking evaluation (`REQUEST-949`), so its anomaly score counts there
(`Waf::load` in `crates/wafi-core/src/waf.rs`). Its rule ids
(210001–210016; 210010 is in crs-semantic.conf) avoid those of the
built-in engine settings (`engine.conf`, 200002–200016, the ids of
modsecurity.conf-recommended) and the CRS's (900000–999999), so it can be
loaded with or without the CRS.

The file inspects each value once, records what it found in `TX`
variables, and leaves the verdict to separate rules:

| Rule | Phase | What it does |
| --- | --- | --- |
| 210001 | 1 | `@detectSemantic medium decode incomplete=match` on `REQUEST_FILENAME` (the URL path) and every request header except `Cookie` |
| 210013 | 1 | before 210001: leaves the `Content-Type` header out of it when the one such header is `multipart/form-data` with a quoted boundary (and at most a `charset`); dashes and a quote read as SQL there (`boundary="----=_Part_1"`, as Java writes it) |
| 210004 | 1 | denies (403) when `tx.semantic_high` or `tx.semantic_medium` is set: an attack in the path or a header is refused before the body is read |
| 210015 | 1 | with `block_at = "high"` (§6.3), where 210004 leaves Medium findings out: denies (403) an inspection that hit a budget |
| 210007 | 2 | when the body was read as JSON without error and without reaching the argument limit, removes `GQL_VARS` from 210002 for this request (GraphQL variables are then already `ARGS`, so each value is inspected once) |
| 210002 | 2 | the same operator with `markdown` (§5.1.1) on argument values (`ARGS`), XML nodes, and the GraphQL and gRPC values (`GQL_ARGS`, `GQL_VARS`, `GRPC_FIELDS`) |
| 210012 | 2 | the same operator, without `markdown`, on cookies and their names, argument names (`ARGS_NAMES`) and XML attributes |
| 210028 | 2 | removes `REQUEST_BODY` from 210003 for a body that was read as JSON, by the JSON processor or because no processor takes its type (`text/plain`, a CSP report): it is judged once, as a JSON document |
| 210003 | 2 | the raw `REQUEST_BODY` (form bodies, and types no processor takes that are not one JSON document) with `langs=xml,xpath,nosql,deser,code`: document-level structure (DOCTYPE, JSON operator objects, serialized streams, code tags) that is lost once a body is flattened into arguments |
| 210017 | 2 | `WAFI_PARSED_BODY`, the body a JSON, NDJSON or XML processor read (there `REQUEST_BODY` is hidden), or one read as JSON because no processor takes its type, with `langs=xml,deser`: polymorphic `@type`, `__proto__`, DOCTYPE and entities |
| 210019 | 2 | `WAFI_UNPARSED_BODY`, a body no processor took (no `Content-Type`, or a type none reads) that is not one JSON document, whole, with every language: split into form arguments it is cut at `=` and `&`, which an application reading it raw does not do |
| 210022-210024 | 2 | (in `engine.conf`) a CSP violation report (`application/csp-report`, `reports+json`) whose every `blocked-uri` / `blockedURL` is a loopback address or a CSP keyword (`inline`, `eval`, ...): the browser writes it, so a page talking to a local program is no attack |
| 210025 | 2 | (in `crs-semantic.conf`) such a report's blocked URLs are left out of the CRS's remote-file-inclusion rules (931100, 931120, 931130) |
| 210026, 210027 | 2 | ... and out of 210002: they are judged by every language but SSRF |
| 210018 | 2 | records a finding for a MongoDB operator as an argument name (`password.$ne`, a JSON key or dotted parameter); `$type`, `$set`, `$oid` and the like are not operators here. A contract's `querydsl` fields are left out; a hand-declared one needs `SecRuleUpdateTargetById 210018 "!ARGS_NAMES:/^json\.filter\./"` |
| 210011 | 2 | when a body processor failed (`REQBODY_ERROR` not 0: malformed JSON, XML or multipart), the raw body (`REQUEST_BODY`, or `WAFI_PARSED_BODY` for JSON and XML) with every language |
| 210014 | 2 | records a finding for an upload named as a web server's configuration file (`.htaccess`, `.htpasswd`, `.user.ini`, `web.config`, `php.ini`; the whole name, with what Windows drops from its end). The CRS's 932180 also matches ordinary names (`version.txt`, `config.json`), so it only scores. Where such uploads are wanted: `disable_rules = ["210014"]` |
| 210030, 210031 | 2 | records a finding for Drupalgeddon2 (CVE-2018-7600): a parameter name that sets a render callback (`#post_render`, `#lazy_builder`, ...), or an `element_parents` path into a property |
| 210032 | 2 | records a finding for ProxyShell and ProxyNotShell (CVE-2021-34473, CVE-2022-41040): Exchange's `autodiscover.json` with an `@` query |
| 210033 | 2 | records a finding for F5 iControl (CVE-2022-1388): `X-F5-Auth-Token` named in `Connection`. With 210030-210032 they are the CVE pack (tag `wafi-cve`); `disable_rules` turns one off where a site needs the shape |
| 210005 | 2 | denies (403) on `tx.semantic_high` or `tx.semantic_medium` |
| 210016 | 2 | 210015 for the body phase |
| 210006 | 2 | on `tx.semantic_incomplete`: logs the reason, adds 3 to `tx.semantic_incomplete_score` and 3 (a CRS "warning") to `tx.inbound_anomaly_score_pl1` |
| 210008, 210009 | 1, 2 | under the CRS only: when a CRS rule marked to block alone matched (`tx.crs_blocks_alone`, §6.4), raise the inbound anomaly score to the threshold |

The inspection rules are tagged `attack-%{TX.1}`, the language they found. A
`ctl:ruleRemoveTargetByTag` of that class (`attack-xss`, or a CRS tag such as
`attack-sqli`) leaves only that language out of the target's inspection, and a
`ctl:wafiRuleActionByTag` of it decides what such a finding does
(`crates/wafi-modsec/src/engine/finding_classes.rs` has the mapping).

Every inspection rule records its match with
`setvar:'tx.semantic_%{TX.2}=%{TX.0}'`: a finding (or a structural
budget) sets `tx.semantic_medium` or `tx.semantic_high` to the construct,
any other incomplete inspection sets `tx.semantic_incomplete` to the
reason. Each is kept once more by construct
(`tx.semantic_<tier>_<construct>`), as a later value's finding takes an
earlier one's place in the tier's variable. The rules log the construct, language, tier, decode path and
snippet (`msg`, `logdata`) and tag the match `wafi-semantic` and
`attack-<language>`.

```mermaid
flowchart TD
    subgraph phase1["Phase 1: request line and headers"]
        R1["210001 path and headers"] -->|"finding or structural budget"| T1["tx.semantic_medium or tx.semantic_high"]
        R1 -->|"other incomplete"| TI["tx.semantic_incomplete"]
        T1 --> D1["210004 deny 403"]
    end
    subgraph phase2["Phase 2: body"]
        R7["210007 JSON body read cleanly:<br/>drop GQL_VARS from 210002"] --> R2["210002 args, XML nodes,<br/>GraphQL and gRPC values"]
        R2 --> R12["210012 cookies, names,<br/>XML attributes"]
        R12 --> R3["210003 raw body: xml, xpath,<br/>nosql, deser, code"]
        R3 --> R11["210011 body parse error:<br/>raw body, all languages"]
        R11 --> D2{"210005 tx.semantic_medium<br/>or tx.semantic_high?"}
        D2 -->|"yes"| DENY["deny 403"]
        D2 -->|"no"| S6{"210006 tx.semantic_incomplete?"}
        S6 -->|"yes"| SC["log the reason,<br/>anomaly score +3"]
    end
    TI -.-> S6
    phase1 --> phase2
```

So a finding at Medium or above refuses the request, and an incomplete
inspection never blocks alone: it is logged in the audit log and adds 3
to the CRS's inbound score, where it counts with other signals if an
operator sets a CRS threshold low enough (§6.4).

### 6.1 GraphQL and gRPC values

The gateway's GraphQL and gRPC guards (`crates/wafi-core/src/api/protocols.rs`)
enforce the protocols' structure and extract their string values. Those
reach the WAF's body phase as the collections `GQL_ARGS` (key
`<field>.<argument>`), `GQL_VARS` (key the variable's path) and
`GRPC_FIELDS` (key the field path), added by
`Transaction::add_protocol_value` before phase 2, and rule 210002
inspects them with the other parameters: the same tiers, incomplete
policy, audit evidence and score. A gRPC stream is forwarded as it
arrives: the WAF takes the fields of the frames read before forwarding,
and the guard judges the frames that follow with the same operator
(`@detectSemantic medium decode incomplete=match`) when `[waf] semantic`
is on: a finding refuses, any other incomplete inspection is a notice.
Before this, the guards ran `Engine::detect`, which drops incomplete
inspections, so a padded argument was a silent pass
([security/findings.md](../security/findings.md), finding E10).

### 6.2 Prompts on LLM routes

The completion, embedding and Responses endpoints of the LLM API take free text by
design. The policy's tuning (`crates/wafi-core/src/security/waf_tuning.rs`,
`LLM_SEMANTIC`) removes `ARGS` and `REQUEST_BODY` from the rules tagged
`wafi-semantic` on those paths; the request line, headers and cookies are
still inspected, and the LLM guard inspects the prompts.

### 6.3 Modes per site and route

Each site and route has a mode per capability in the security policy
(`waf.semantic.mode`: `block` by default, `detect` or `off`;
[gateway.md](../gateway.md), "Profiles: how each site and route is
protected"). The tuning turns a mode into SecLang actions
(`waf_tuning.rs`):

- `off` removes rules 210001–210099;
- `detect` removes the verdict rules 210004/210005 and the CRS threshold
  rule 210010, and sets `tx.wafi_semantic_detect`. Then
  `crates/wafi-core/waf/modes-semantic.conf` (rules 210101 and 210102,
  loaded after semantic.conf) logs the same findings without refusing, and
  the gateway reports a request in which one matched as a verdict that
  does not refuse.

In both, rule 210010 is gone, so under the CRS the CRS decides alone again,
at its own anomaly threshold (§6.4): with the semantic rules not blocking,
injection would otherwise not be blocked by anything.

Detect mode is how a site runs the semantic rules in shadow before
blocking with them.

**Confidence tiers (`block_at`).** In `block`,
`waf.semantic.block_at = "high"` refuses on High findings only; Medium
ones are recorded (rules 210103 and 210104, logged like a finding in
`detect`, in a verdict that does not refuse). The default, `"medium"`,
refuses on every finding the rules report (Low ones, such as a command in
a Markdown code span, never refuse). The preset takes `tx.semantic_medium`
out of 210004 and 210005
(`ctl:ruleRemoveTargetById`), and an inspection that hit a budget, a
Medium finding, still refuses (210015, 210016): padding past a budget
would otherwise turn a High finding into a recorded one. One limit
remains: where the same value also holds an unrelated Medium finding, the
budget is not reported, so a High attack hidden past it is only recorded.
The CRS rules that block alone (§6.4) match fixed names and signatures and
block at either setting; where the CRS decides alone (semantic rules off
or in `detect`), its anomaly threshold and paranoia level are the
confidence settings. The floor keeps `block_at` at `medium` where
`[floor] mode = "block"`, unless `[floor] block_at = "high"`. On
wafi-datasets `val` (2026-12-31, gateway defaults otherwise), `high`
refused 88.21% of attacks against 93.06% at `medium`, 1.28% against 1.40%
of `benign_full` requests and 0.80% against 0.83% of `benign_hard`: it
gives up much detection for little, so use it where a route's own traffic
needs it.

### 6.4 With the CRS: `crs-semantic.conf`

When both the CRS and the semantic rules run, the gateway loads
`crates/wafi-core/waf/crs-semantic.conf` before the CRS rules. It decides
which engine decides which class of attack, the way F5's violation
rating or Cloudflare's managed rules beside its OWASP score layer
detectors by confidence:

| Class | Decided by | CRS rules |
| --- | --- | --- |
| injection (SQL, XSS, shell, PHP and code, generic) and protocol anomalies | the semantic rules (210004/210005) | 911, 920, 921, 932–934, 941–943 score and log, and block only if the operator sets a threshold |
| classes the semantic engine does not parse, matched on fixed names, signatures and structures | the CRS, alone | scanners (913), multipart attacks (922100–922130), LFI (930), RFI (931), Java (944) |
| uploads named as PHP scripts or session files (the semantic engine reads no file names) | the CRS, alone | 933110, 933111 (paranoia level 3), 933220 |
| header injection in a query parameter (CR or LF before a header name; no semantic analyser) | the CRS, alone | 921160 |
| the access policy the site's tuning sets | the CRS, alone | allowed methods (911100), content types (920420) and charsets (920480), HTTP versions (920430), restricted extensions (920440) and headers (920450) |

How it works: rule 210010 sets the CRS's inbound anomaly threshold to
10000 (out of reach; the CRS's own advice for introducing it without
blocking) unless crs-setup, the policy's `anomaly_threshold` or a
`before_crs` file set one. `SecRuleUpdateActionById` makes each rule of
the last two rows also set `tx.crs_blocks_alone=1`, and 210008/210009 in
semantic.conf then raise the inbound score to the threshold, so the CRS's
own blocking evaluation (949110) refuses the request. A test checks that
every rule in that list scores.

`anomaly_threshold = 5` in the policy, or `disable_rules =
["210008-210010"]`, restores the CRS's usual behaviour: any CRS rule
blocks, and the two rule sets act as an OR. The measurements behind this
default (detection and false positives of each candidate policy on the
wafi-datasets `val` split) are in [evaluation.md](../benchmarks/evaluation.md),
"Combining the CRS and the semantic rules".

### 6.5 Writing your own rules

The built-in file is one configuration of the operators; rules of your
own can use them directly. A log-only rule beside the CRS, placed before
the CRS's blocking evaluation so it runs before 949110 ends phase 2:

```
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*|XML://@* \
    "@detectSemantic medium decode" \
    "id:10021,phase:2,pass,log,capture,\
    msg:'semantic: %{TX.0} (lang=%{TX.1} tier=%{TX.2})',logdata:'decode=%{TX.3} detail=%{TX.4}'"
```

To block only on High findings in one argument and log the rest:
`"@detectSemantic high decode"` with `deny`, beside a `low` rule with
`pass,log`.

## 7. Response-side leak detection

`crates/wafi-semantic/src/response.rs` inspects responses, apart from the
13 request languages: it never runs the request grammars on responses.

- A Content-Type gate skips binary media, archives, fonts and
  server-sent events.
- It looks for leaks: SQL error messages, multi-frame stack traces, raw
  server source and `.env` files, OS files, cloud metadata, PEM private
  keys, high-entropy cloud credentials and database URIs with credentials
  (placeholders filtered, JWTs deliberately not reported). Secrets and
  personal data are redacted in the snippet (`prefix***[redacted]`).
  Card numbers (Luhn-checked) and Chinese national IDs (ISO 7064) only
  when enabled and anchored by context.
- Response headers: CRLF injection and version disclosure
  (`inspect_headers`).
- `ResponseScanner` reads a streamed body chunk by chunk in constant
  memory (a 384-byte overlap carried between chunks).
- With a trace of the request, it can confirm that an attack worked
  (SQL injection, LFI, command injection, SSRF, reflected XSS through an
  HTML context state machine run from the first byte).

In SecLang it is `@detectResponseLeak [low|medium|high] [pii] [max_bytes=N]`
on `RESPONSE_BODY` in phase 4 (`max_bytes` 256 KiB by default, at most
1 MiB; captures `TX.0` construct, `TX.1` category, `TX.2` tier, `TX.3`
snippet). No built-in rule file uses it.

The gateway runs the scanner itself over upstream responses where the
security policy sets `response_leaks`
([gateway.md](../gateway.md#deep-inspection-proxy-and-static-sites-and-routes)):
off by default, the first `response_leak_bytes` (64 KiB), Medium and High
findings, no personal data and no request trace (so no confirmation of an
attack).

## 8. Engineering rules, tests and fuzzing

- **Pure.** `wafi-semantic` does no I/O; its inputs are byte slices, so
  it works on any value the WAF extracts.
- **Bounded.** Lexers are linear; parsers are iterative or
  depth-limited, tested on a 2 MiB stack (tokio's) in release builds; every
  budget is reported (§3).
- **Cheap when benign.** The byte-profile guess and the WAF's per-value
  cache keep benign traffic cheap; changes are measured in instructions
  per request with callgrind before and after
  ([performance/practices.md](../performance/practices.md)).
- **General.** Grammars come from the languages' specifications and
  documented dialect quirks, never from one test set's payloads
  (AGENTS.md §2, "Generality"). The datasets measure; they do not define
  the rules.

Tests (`crates/wafi-semantic/tests`):

| File | Checks |
| --- | --- |
| `framework.rs` | per-language detection and benign rows, the engine's report and captures |
| `sql.rs` | the SQL analyser's contexts and grammar |
| `budget_and_exemption_invariants.rs` | rule 1 and rule 2 of §3: padding never yields a silent clean pass, forged headers and noise never drop a High finding |
| `robustness.rs` | budgets, exemptions, mutation retention, business-content benign rows |
| `reported_payload_rows.rs` | the payload rows of past security reviews at Medium with decoding, and the rules each design change must keep (`budgets_are_not_findings`, `shell_commands_must_be_runnable`, `business_context_rows_expected_tiers`, ...) |
| `linearity.rs` | every analyser, the decoder and `detect_request` grow linearly on pathological inputs (2 MiB stack); a 100 KiB random binary or text value stays cheap; encoded attacks in binary values are found in their segments |
| `response.rs` | the response scanner: chunk boundaries do not change findings, redaction, opt-in PII |
| `declarative.rs` | the declarative pilot (see its document) |

Fuzz targets (`fuzz/fuzz_targets`): `semantic_detect` (the engine with
the invariants above, with pathological seeds in
`fuzz/seeds/semantic_detect/`), `sql_detect`, `response_detect`, and the
declarative engine's `grammar_spec` and `grammar_match`. Run them with
`fuzz/run.sh` ([testing.md](../development/testing.md)).

## 9. Measuring it

The engine is measured on **wafi-datasets** (a separate repository of
normalised, leakage-free splits of public attack and benign traffic);
[evaluation.md](../benchmarks/evaluation.md), "Semantic engine evaluation", describes
the splits, the slices (`attacks_in_scope`, `benign_hard`, `benign_full`),
the report and the holdout rule. The current numbers are there, in
"Baseline on wafi-datasets (2026-12-30)": on the `val` split of snapshot
v2.1, engine at `8a74b78`, the engine detects 86.6% of in-scope attack
requests at Medium+ with 0.37% false positives on hard benign traffic
(0.21% without the dataset's own deliberately hard source,
`wafi_hard_benign`), and the shipped rule file refuses 88.3% of attacks
and 0.36% / 0.30% of `benign_hard` / `benign_full` requests (at `9ad67c6`,
before the shell analyser stopped reading a group after a word as a
subshell: 0.52%, and 0.51% / 0.38%). Quote the rule file's numbers for what a
deployment sees, and the engine's for the analysers.

Tools:

| Command | Measures |
| --- | --- |
| `scripts/waf/semantic-eval.sh --slices attacks_in_scope,benign_hard,benign_full` | the engine (`semantic_eval`) and the rule file on wafi-datasets, one report (`semantic_report.py`): recall per language with intervals, false-positive rate per traffic source, `detect_request`, mutation retention |
| `LOCAL=1 scripts/waf/semantic-ab.sh --profiles crs,semantic,crs+semantic --sets mix,cve,payloads,csic,blazehttp` | the rule file through `wafi-modsec`, A/B against the CRS, in process |
| `scripts/dev/machine run --class rig --results eval-results -- scripts/waf/semantic-ab.sh` | the same through the gateway on a benchmark rig ([machines.md](../development/machines.md)) |
| `python3 -I scripts/waf/semantic_ab.py diff <a.jsonl> <b.jsonl>` | per-class and per-rule verdict differences between two profiles |
| `python3 -I scripts/waf/semantic_ab.py export-ftw <verdicts.jsonl> --baseline <base.jsonl> --filter delta-catch --out /tmp/delta.yaml` | missed attacks, false positives or A/B differences as go-ftw v2 YAML (or Rust) regression tests |
| `cargo run --release -p wafi-modsec --example semantic_profile -- --eval <slice.jsonl.zst> --limit 20000` | the engine's CPU time per stage (profile, decoding, each analyser), single-threaded |

The A/B script writes its per-request verdicts under
`~/wafi-work/reports/semantic-ab/latest/verdicts/`.

## 10. Known gaps and next steps

- **The cost of a random value.** With decoding, a 100 KiB random binary
  value costs 49.5 to 49.7 M instructions per inspect (with a PNG, a gzip
  or no header), from 116 M on 2026-12-31 and under the 50 M target of
  issue #171; random printable text 153 M (2027-01-01, from 197 M: the
  path analyser jumps between the bytes it acts on, substring searches
  whose first byte is common compare two bytes of the needle at a time,
  template tokens borrow), of which the shell analyser is about a third,
  reading the value bare, after quotes and as command substitutions inside
  double quotes; the short values of an ordinary request 17 K each. Of the
  49.5 M: the shell analyser 24 M (lexing and parsing 13 M, judging the
  commands 6 M, substitutions inside double quotes 2 M), the decoder 5 M,
  `deser` 3.3 M, `sql` 3 M, `template`, `nosql` and `xss` 2.3 to 2.6 M
  each, the others under 1.2 M each. With `WAFI_SIMD=portable` the binary
  value costs 60 M and text 241 M. Text stays above the target: it has no
  control bytes, so its decoded near-copies are each read whole.
- **Coverage.** A hand-labelled sample of PayloadsAllTheThings misses
  (§11.7) points at the sensitive-file list (LFI), MSSQL
  `declare`/`exec`, `HAVING`, FreeMarker's square-bracket syntax and a few
  commands.
- **Short probes left alone** (issue #194). Not refused: a probe with more
  text after it (`&id=2`, a list line `id` followed by others), `; ps`,
  `| df |` with a space after the separator (table and CSS text), and words
  such as `set`, `who` or `history`. What is refused costs nothing on the
  evaluation's benign traffic: of 106,525 requests, 1,293 carry `&id=` and
  2,524 have a multi-line value, and no value there ends in a probe after
  `&` or a line break.
- **Random blobs with backticks.** A bot-sensor value of several KiB can
  hold a command in backticks by chance; an apostrophe before it no longer
  keeps it from being read as `echo` would read it. 2 of the 106,525 benign
  requests are refused for this.
- **`'-'` stays Low.** `'-'`, `'+'`, `'*'` close the application's string,
  apply an operator and reopen it; MySQL then casts both strings to
  numbers, which changes the query only together with more SQL. It is Low
  `sql.implicit_cast_fragment`: at Medium it would add about 16% to the
  hard-benign false positives (JavaScript in long values) for 0.4 points
  of recall (§11.6). A narrower Medium, when the fragment is the whole
  value, needs the SQL contexts to report where the fragment starts and
  ends.
- **Field context in the WAF.** The surface-aware `detect_field` and the
  request-level `detect_request` (§4) are measured but not wired into the
  operators; on the corpus, cross-field promotion and Medium HPP assembly
  were not net gains (§11.5).
- **No UGC, query-API or CMS benign corpus.** The false-positive rates are
  on web browsing and application traffic; fields carrying developer
  content, query documents or editor HTML need `kind=` or exclusions until
  such a corpus exists.
- **Declarative languages.** Describing languages as data rather than Rust
  is piloted for LDAP and XPath; it matches or beats their detection but
  is not yet as cheap
  ([waf/declarative-engine.md](declarative-engine.md)).

## 11. History: measurements on the retired Dev/Holdout corpus

Everything in this section was measured before 2026-12-30 on a corpus
that is no longer the reference. The current numbers are on wafi-datasets
`val` ([evaluation.md](../benchmarks/evaluation.md), "Baseline on wafi-datasets"). The
figures are kept because they explain why the engine is built as it is,
and so later changes can be compared with them; they are not comparable
with the wafi-datasets numbers (different data, different splits).

### 11.1 The corpus and the version names

The retired corpus merged five sources (`modsec30d`, `nuclei-cves`,
`waftester`, `wamm`, `openappsec-legit`) and split them into **Dev**, used
for tuning, and a locked **Holdout** that was not to be inspected. Its
slices were named as wafi-datasets' are now: `attacks_in_scope` (requests
attacking with one of the engine's languages), `benign_hard` (benign
requests with attack-like syntax), `benign_full` (all benign requests);
`strong_construct` marks attacks that carry a complete construct rather
than a minimal probe. Because the Holdout's numbers were reported for
every version, they count as a "seen" holdout.

"v1" to "v2.5" are the names the successive iterations of the engine were
given while it was built (2026-12-28 and 29); there is no released
version of that name. The other test sets are those of
[evaluation.md](../benchmarks/evaluation.md): BlazeHTTP (E7), PayloadsAllTheThings and
SecLists payloads in four positions (E9), CVE proof-of-concept requests
(E10), evasion variants (E5), the HttpParams dataset (E16) and CSIC 2010
benign traffic. "M+" is Medium and above, "H" High; "FPR" the share of
benign requests refused.

### 11.2 The iterations, v1 to v2.4

`semantic_eval` with bounded decoding, Dev and Holdout:

| Slice | Records | v1 (M / H) | v2 (M / H) | v2.2 (M / H) | v2.3 (M / H) | v2.4 (M / H) |
| --- | ---: | --- | --- | --- | --- | --- |
| Dev `strong_construct` recall | 155,625 | 82.48% / 68.42% | 92.72% / 83.89% | 93.01% / 84.18% | 95.24% / 86.76% | 95.38% / 86.91% |
| Dev `benign_hard` FPR (`openappsec-legit` only) | 272,340 (267,069) | 1.72% / 0.89% | 0.20% / 0.17% (0.18% / 0.15%) | 0.15% / 0.12% (0.13% / 0.10%) | 0.15% / 0.12% (0.13% / 0.10%) | 0.15% / 0.12% (0.13% / 0.10%) |
| Dev `benign_full` FPR (`openappsec-legit` only) | 876,585 (771,255) | 0.82% / 0.36% | 0.20% / 0.07% (0.08% / 0.06%) | 0.18% / 0.06% (0.07% / 0.04%) | 0.18% / 0.06% (0.06% / 0.04%) | 0.18% / 0.06% (0.06% / 0.04%) |
| Holdout `strong_construct` recall | 37,734 | 84.78% / 69.93% | 94.89% / 85.70% | 95.15% / 85.97% | 96.30% / 87.35% | 96.47% / 87.52% |
| Holdout `benign_hard` FPR (`openappsec`) | 75,110 (73,768) | 1.37% / 0.90% | 0.23% / 0.11% (0.21% / 0.10%) | 0.22% / 0.10% (0.20% / 0.08%) | 0.22% / 0.10% (0.20% / 0.08%) | 0.22% / 0.10% (0.20% / 0.08%) |
| Holdout `benign_full` FPR (`openappsec`) | 217,634 (192,753) | 0.64% / 0.33% | 0.19% / 0.05% (0.09% / 0.04%) | 0.18% / 0.05% (0.08% / 0.03%) | 0.18% / 0.05% (0.08% / 0.03%) | 0.18% / 0.05% (0.08% / 0.03%) |

What each iteration changed:

- **v1 to v2**: the analysers became compiler-style front ends (lexer,
  bounded parser, contexts) instead of token heuristics; exact recall
  (the right language) rose by the same ten points as any-language
  recall.
- **v2.1**: grammar gaps in XSS (Angular `ng-*` sinks, HTML-comment URI
  schemes, CDATA-split mXSS, NUL-smuggled JavaScript), templates (`{{=}}`,
  sink filters, Razor, Smarty, Pug), NoSQL (MongoDB update operators,
  Redis `SCRIPT LOAD`), shell, SSRF (OCI metadata, `jar:`), SQL
  (PostgreSQL `COPY`); linear lookahead budgets in the shell and template
  lexers.
- **v2.2**: the byte profile computed once and shared by decoding and
  every analyser (5.95 times faster single-threaded on `benign_hard`,
  322.80 to 54.26 µs a request); benign-context fixes (CSP headers in
  `ssrf`, stack-trace and prose guards in `shell`, `void(null)` in `xss`);
  containment-first attribution (`DETECT_ORDER`), opt-in OAST domains,
  ServiceNow Jelly templates.
- **v2.3**: false positives on BlazeHTTP from 0.280% to 0.072% (SQL
  `UNION SELECT` in prose, a NUL-safe binary guard, Redis arity); Unicode
  confusables in the decoder; HTML5 comment and `</script>` breakouts and
  standalone JavaScript sinks; script interpreters (`python -c`, ...) and
  Windows living-off-the-land binaries in `shell`; SSRF from 40.67% to
  97.00% on the Holdout (OAST domains, DNS-rebinding hosts, NUL
  truncation).
- **v2.4**: deeper grammars (PostgreSQL dollar quoting, MySQL version
  comments, more dangerous SQL functions per dialect, JavaScript template
  literals, bash brace expansion and process substitution, PowerShell
  `-enc`, more SVG sinks); LDAP filters, XPath and deserialization as
  detectors (inside `lookup`, `xml` and `nosql` then); request-level
  context and HPP (`detect_field`, `detect_request`).

Per language on the Holdout (`strong_construct` single-language attacks,
34,831): the micro average was 97.98% M / 88.31% H and the unweighted
9-language macro average 92.18% M / 85.99% H (v1 78.84% / 72.77%, v2
83.63% / 77.31%, v2.1 85.29% / 79.06%, v2.2 85.53% / 79.30%, v2.3 92.12% /
85.92%, v2.5 92.20% / 86.00%). The micro average is dominated by SQL
(69.3% of samples) and path (19.9%); `template` (87), `xml` (18), `nosql`
(16) and `lookup` (9) had wide 95% confidence intervals.

### 11.3 v2.5: the security review's fixes (2026-12-29)

A security review of v2.4 found CPU amplification, silent budget drops,
forgeable exemptions and coverage gaps; v2.5 fixed them:

1. **Quadratic loops removed.** Four scanners re-searched for a closing
   delimiter from every opening one (`<?php `, `<!--`, `<style>`,
   `union `, a Java serialization header). End to end through
   `semantic.conf` (`replay_raw`, 64 KiB values): 21.09 s to 7.1 ms
   (`<?php `), 5.68 s to 4.9 ms (`rO0ABQUJD`), 4.06 s to 7.2 ms
   (`<style>`), 1.24 s to 8.9 ms (`<!-- `), 0.61 s to 6.8 ms (`union `).
   The engine-wide `max_work_bytes` and `tests/it/linearity.rs` came with it.
2. **No silent budget, no forgeable exemption** (§3): `InspectionReport`
   and incomplete notices, head and tail windows, local noise checks,
   per-directive CSP checks, RFC transport-header checks.
3. **Coverage**: ten decoder gaps (Base64 inside `data=`, paths and
   tokens, MIME-wrapped and UTF-16LE Base64, depth 4, octal, spaced hex,
   full UTF-7, named entities); SQL JSON operators and more statements;
   `deser`, `ldap`, `xpath` and `code` as languages of their own (13 in
   all); the serialization formats and code-injection forms of §2.3;
   cloud and container secret paths.
4. **Evidence and the rule file**: deterministic `detect_request`,
   `kind=`, the `TX.0`–`TX.5` captures, and `semantic.conf` rewritten to
   use `@detectSemantic medium decode`.

| Corpus | `n` | v2.4 (M+ / H) | v2.5 (M+ / H) | FPR (M+ / H) |
| --- | ---: | ---: | ---: | ---: |
| BlazeHTTP, through `semantic.conf` | 33,877 (658 attacks / 33,219 benign) | 75.8% shipped rules / 86.02% engine | 91.03% (599/658) / 81.16% | 0.084% (28) / 0.066% (22) |
| E9 payloads, through `semantic.conf` | 5,548 | 60.67% (3,366) | 62.44% (3,464) | n/a |
| E10 CVE PoCs, through `semantic.conf` | 41 (35 attacks / 6 benign) | 85.71% (30/35) | 85.71% (30/35) / 82.86% | 0.000% (0/6) |
| E5 evasion, through `semantic.conf` | 198 (165 attacks / 33 benign) | 89.09% (147/165) | 90.91% (150/165), all 5 classes | 9.09% (3) / 6.06% (2) |
| Holdout (seen) attacks, `semantic_eval` | 40,692 | 90.544% / 82.127% | 90.811% / 82.434% | |
| Holdout (seen) `benign_hard`, `semantic_eval` | 75,110 | 0.218% / 0.099% | 0.237% / 0.113% (CRS PL1 application rules: 42.72%) | |
| Holdout (seen) `benign_full`, `semantic_eval` | 217,634 | 0.181% / 0.045% | 0.193% / 0.051% | |
| Dev attacks, `semantic_eval` | 176,660 | 85.303% / 77.728% | 85.821% / 78.289% | |
| Dev `benign_hard`, `semantic_eval` | 272,340 | 0.145% / 0.118% | 0.173% / 0.143% | |
| Nuclei CVE templates 2020–2026 (2,541 CVEs), blind | 3,327 requests | | 75.53% / 68.47% (CISA KEV, 256 CVEs: 64.07%) | |

The rows marked `semantic.conf` are the shipped rule file through
`wafi-modsec` (`replay_raw`); the `semantic_eval` rows are the engine on
the evaluator's own field extraction, which inspects fewer headers and
parses bodies differently (§11.4).

### 11.4 Reproducing the numbers (Dev, 2026-12-29)

`scripts/waf/semantic-eval.sh --slices attacks_in_scope,benign_hard,benign_full`
on the build VM (an Azure Xeon 8370C with 48 vCPUs used for builds and
measurements, [build-and-rigs.md](../development/build-and-rigs.md); 24 threads), engine
at `a20ac36`, decoding on. The evaluator's raw-body check of a parsed body
ran rule 210003's languages (`xml`, `xpath`, `nosql`, `deser`, `code`)
instead of `xml` and `nosql` only: 20 more attacks at M+ and 23 at H, no
more benign requests.

| Dev slice | `n` | engine (`semantic_eval`) M+ / H | rule file (`semantic.conf`), refused |
| --- | ---: | ---: | ---: |
| `attacks_in_scope` (recall) | 176,660 | 85.833% / 78.301% | 85.830% (151,627) |
| `benign_hard` (FPR) | 272,340 | 0.170% / 0.140% | 0.298% (813) |
| `benign_full` (FPR) | 876,585 | 0.192% / 0.065% | 0.285% (2,500) |

The rule file catches the same attacks as the engine but refuses more
benign traffic. Of the 1,368 `benign_hard` requests it refused before
2026-12-30, the engine passed 925:

- 877 sent a body as `text/plain` (592) or with no Content-Type (285),
  mostly bot-manager telemetry (`{"sensor_data":"..."}`) and CSP reports.
  `wafi-modsec` parsed a body of an unknown type as a form
  (`SecRequestBodyUnknownArgs On`, its default), so the JSON reached rule
  210002 cut at every `&` and `=` into fragments that no longer looked like
  telemetry. It now reads a body that is one JSON document as JSON
  (`RequestData::parse_unknown_body`), as the evaluator does: 1,368
  refused became 813, and `benign_full`'s 3,059 became 2,500, with two
  more attacks refused and none fewer. Of what is left, the 285 with no
  Content-Type are binary bodies, not JSON.
- 185 were rule 210003's `scan_bytes_truncated` (xml) on a large
  `REQUEST_BODY`, which then matched as Medium because the XML window was
  counted as a structural budget. It is a size limit, 0.068% of
  `benign_hard` through the rule file against a bar of 0.001%, and no
  longer structural.

Per language (strict single-language `strong_construct` attacks, engine):

| Language | `n` | M+ recall | 95% CI | H recall |
| --- | ---: | ---: | --- | ---: |
| `sql` | 108,665 | 98.49% | 98.41–98.56% | 91.98% |
| `path` | 28,814 | 97.48% | 97.29–97.65% | 77.16% |
| `ssrf` | 1,651 | 97.52% | 96.65–98.21% | 93.70% |
| `xss` | 747 | 70.01% | 66.59–73.28% | 68.01% |
| `shell` | 583 | 95.88% | 93.94–97.34% | 94.17% |
| `template` | 514 | 70.62% | 66.48–74.53% | 64.40% |
| `xml` | 106 | 97.17% | 91.95–99.41% | 97.17% |
| `lookup` | 80 | 100.00% | 95.49–100.00% | 100.00% |
| `nosql` | 60 | 100.00% | 94.04–100.00% | 98.33% |
| micro (141,220) | | 98.01% | 97.93–98.08% | 88.77% |
| macro (9 languages) | | 91.91% | | 87.21% |

### 11.5 Request-level analysis and mutation retention (Dev)

`detect_request` against the per-field verdict, requests at M+ / H, each
step added to the one before (`semantic_eval --detect-request`):

| Dev slice | per field | + field context | + HPP assembly | + cross-field promotion | CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| `attacks_in_scope` | 151,633 / 138,326 | +18 / +18 | +1 / +1 | +0 / +2 | +7.9% |
| `benign_hard` | 463 / 380 | +0 / +0 | +14 / +0 | +0 / +3 | +7.9% |
| `benign_full` | 1,686 / 570 | +1 / +1 | +25 / +0 | +0 / +3 | +6.5% |

- Field context (the key and `key=value` checks) is a gain: 18 attacks
  whose key carries the injection (`-1' OR 5*5` = `25`), one benign (a form
  key that is a whole JSON telemetry blob).
- HPP assembly gains one attack (at High) and adds 14 or 25 benign requests
  at Medium: Google Analytics 4 batches whose duplicate
  `ep.link_url=javascript:void(0)` is exempt alone but not once joined.
- Cross-field promotion gains 2 attacks and adds 3 benign at High
  (relative `../../assets/*.png` paths in several JSON fields).

Neither promotion nor a Medium HPP assembly is a net gain. The proposal
(`context.rs`): drop the promotion and report an HPP assembly only at
High; on Dev that keeps +19 / +19 attacks for +0 / +0 `benign_hard` and
+1 / +1 `benign_full`.

Mutation retention: of the attack requests detected at M+ before a
transform, the share still detected after it (`semantic_eval
--mutations`; the transforms are defined in evaluation.md):

| Transform | Class | Applies to | M+ retained | H retained |
| --- | --- | ---: | ---: | ---: |
| `arg_pct_all` | wire | 16,619 | 100.00% | 100.00% |
| `arg_plus_space` | wire | 6,573 | 100.00% | 100.00% |
| `json_unicode_escape` | wire | 435 | 100.00% | 100.00% |
| `query_to_form` | surface | 12,119 | 99.95% | 99.97% |
| `query_to_json` | surface | 12,089 | 99.88% | 99.88% |
| `sql_inline_comment` | language | 4,353 | 98.01% (81 lost) | 97.99% |
| `sql_keyword_case` | language | 4,284 | 100.00% | 100.00% |
| `xss_tag_case` | language | 397 | 100.00% | 100.00% |
| `path_dot_segment` | language | 728 | 100.00% | 100.00% |
| `shell_tab` | language | 310 | 100.00% | 100.00% |
| `arg_double_pct` | decode | 10,060 | 99.99% | 99.99% |
| all | | | 99.84% (62,955 / 63,057) | |

The SQL losses are payloads such as
`1-1);/**/waitfor/**/delay/**/'0:0:15'/**/--/**/`. The surface losses are
mostly `&`-smuggled commands (`q=&&id`), which only the evaluator's
raw-query check catches, and which a form or JSON body splits the same
way.

### 11.6 Design changes and what they did (2026-12-29 and 30)

Each change below was measured on Dev with `semantic_eval` (decoding on,
M+ per request) unless stated.

**Incomplete inspections in ordinary traffic.** Requests with at least
one notice: Dev `benign_hard` 1.40% (1.33% with no Medium finding;
0.016% of fields), `benign_full` 0.81% (0.78%; 0.015% of fields),
`attacks_in_scope` 5.85%. Per reason (requests with a notice of the
reason and no Medium finding):

| Reason | `benign_full` | `benign_hard` | `attacks_in_scope` |
| --- | ---: | ---: | ---: |
| `decode_budget` | 0.360% | 0.532% | 5.037% |
| `xpath` 16 KiB window | 0.383% | 0.532% | 0.003% |
| `ldap` 16 KiB window | 0.328% | 0.420% | 0.002% |
| `lookup:eval_budget` | 0.256% | 0.309% | 0 |
| `ssrf:bare_oast_window` | 0.218% | 0.281% | 0 |
| other 128 KiB windows (each) | 0.04–0.10% | 0.08–0.16% | 0 |
| `ssrf:url_probe_budget` | 0.035% | 0.096% | 0 |
| `xss:xss_or_js_budget` | 0.025% | 0.080% | 0 |
| `sql:embedded_probe_budget` | 0.007% | 0.020% | 0 |
| `xml` 256 KiB window (per field; 0.068% of `benign_hard` through rule 210003) | 0.0009% | 0.003% | 0 |
| `path:segment_budget` | 0.0008% | 0.003% | 0 |
| `shell:shell_budget` | 0.0006% | 0.0007% | 0 |
| `template:template_budget`, `sql:token_budget` | 0 | 0 | 0 (35 `token_budget`, all with a finding) |

The attack figure for `decode_budget` is not a signal: 9,108 of the 9,115
attack fields behind it are one browser `Referer` (a Google sign-in URL
nested five URL-encodings deep) that the WAMM source sends with its
attacks. The four structural budgets are those below 0.001%.

**A budget is a notice, not a finding (2026-12-30).** A hardening change
(commits 7bb815d, d1478b4) had turned budgets into Medium findings: the
XSS quote-breakout probe caps (32 unescaped quotes, 8 escaped) and the
`${` close search, and the shell and template lexers' lookahead budgets.
Dev `benign_hard` went from 0.17% to 6.30% Medium+ per request. Now:

- XSS: past a probe cap, a quote is probed only when the code after it,
  up to the next quote, has what an executable breakout is made of (`(`,
  a backtick, an assignment, `name[`, `new`; `may_execute` in `xss/js_breakout.rs`),
  up to 32 more; only when those run out is it Medium. An over-budget
  `${...}` is Medium only while the part parsed is JavaScript.
- The shell and template lookaheads report `shell_scan_budget` and
  `template_scan_budget`, size limits. A Medium `shell.over_budget` needs
  a pipe or subshell `sh` would run.
- Effect: `benign_hard` 6.303% / 0.128% to 0.382% / 0.128% (M+ / H);
  `attacks_in_scope` 87.056% / 78.336% to 87.047% / 78.329% (16 requests
  lost at Medium, attacks whose benign telemetry bodies hit a cap while the
  payload was in another field).

**The noise exemptions became structural checks.** Dropping the
telemetry-noise exemptions (rule 2 of §3) first raised `benign_hard` to
493 requests: Akamai `sensor_data` symbol soup. It is now told apart by
structure: an XPath union operand must be a well-formed location path; a
shell command whose input is redirected from no file (`id<YVw&`) or that
has a redirection with no target never starts; a `}` glued to a command
word does not end it. Against v2.5 (`01deda4`): `attacks_in_scope`
151,612 to 151,613; `benign_hard` 472 to 463; `benign_full` 1,697 to
1,686. CPU (callgrind, whole evaluator, 1 thread): `benign_hard` 2,000
requests −0.22%, `attacks_in_scope` 3,000 requests −0.45%.

**A shell command must be one `sh` would run.** v2.5 added command words
(`make`, `cc`, `vi`, `git`, `timeout`, ...) and removed the noise
exemptions, so the shell analyser's `benign_hard` findings went from 13
to 47: command words in bot telemetry (`|{id>i}~T`, `)cp>4iQ6sr}`). The
command parser reads `sh`, `cmd.exe` and PowerShell at once and splits
words at brackets anywhere, which finds obfuscated payloads and these
alike. They are now told apart by the shell grammar (`shell/posix.rs`):
bash and dash parse a whole line before running any of it and stop at a
syntax error (`echo a; )` prints nothing), so a POSIX command counts only
if it starts where `sh` starts a simple command and the rest of its line
parses. Not held against a command, because the value is one piece of a
larger command line or document: text before it (after a syntax error
the scan restarts there); anything left open at the end, which the
application's suffix may close; a `)` or `}` with no opener (the
application opened the group); empty commands; the text around a command
substitution (`` `id` `` and `$(id)` also run inside PHP, Ruby and Perl);
`() { :;};` at the start (Shellshock). A redirection to a sensitive file
needs only its line to parse. zsh's `{id}` group counts only when it
closes. cmd.exe and PowerShell are not checked this way (`;` separates
nothing there). Four more checks follow from how commands run: an output
redirection to a directory (`tr>.`) fails, an interpreter with no
arguments and no input reads nothing, a utility that needs operands
(`cp`, `tr`, `curl`) fails without them, `reg` needs a subcommand and
`make` an option. Against `a20ac36`: attacks unchanged (151,613; four High
became Medium, a PHP payload that is not shell); `benign_hard` 463 to 419
(shell 47 to 2); `benign_full` 1,686 to 1,631. Test:
`shell_commands_must_be_runnable`.

**LDAP wildcards.** A single injected assertion narrows an AND filter
unless its wildcard widens it, as a presence test (`=*`) or an open end
(`adm*`); stars only inside are not the evidence of an injection.
`benign_hard` and `benign_full` 4 requests fewer each, no attack lost.
Test: `ldap_wildcards_that_widen`.

**Framework directives and PHP complex syntax.** Alpine `x-init`, htmx
`hx-on:*`, Vue `v-on:*` and the `@event` shorthand run their value like
an `on*` handler, in a tag and as an attribute breakout; `@` needs a
well-formed script with a dangerous call or sink, since random text forms
`@name=` too (97 new `benign_hard` findings in a first try without that).
PHP's `{${expr}}` evaluates `expr`, so `{${sleep(20)}}` is High
`code.php_exec`; the call must close and the construct end with `}}`.
Attacks +92 (151,613 to 151,705), no new benign finding. Tests:
`framework_directive_rows`, `php_complex_syntax_call`.

**Against v2.4** (`300af96`), after the shell change and the three
before it: `benign_hard` 396 to 415, 23 new and 4 gone. 18 of the 23 are
values of exactly 65,536 bytes (page HTML captured by session-replay
scripts, cut at 64 KiB by the client) holding real `<script>` and
`javascript:` content, which v2.4 never read because its scans stopped
at budgets the no-silent-budget rule removed. A field that carries page
HTML is excluded or declared (`kind=richtext`).

**Business content (`kind=`).** The review's rows, in a form field:

| Value | `plain` | Declared kind |
| --- | --- | --- |
| ``Run `rm -rf node_modules && npm install` and try again.`` | Medium | `code`: Low |
| `What does ' OR 1=1 -- mean in SQL injection?` | High | `code`: Low |
| `cat /var/log/syslog \| grep error` | High: a pipeline reading a system log | `code`: Low; `richtext`: High |
| `x = 1; y = 2; echo $x` | Medium: `echo` with no redirection is a probe | `code`: Low |
| `/etc/nginx/nginx.conf is where the config lives` | Medium | `code`: Low |
| `{"filter":{"age":{"$gt":18}},...}` | High | `querydsl`: Low |
| `(&(objectClass=user)(cn=John))`, `//div[@class='item']/a[...]` | Medium (`*_standalone`) | `querydsl`: Low |
| `redirect_uri=http://127.0.0.1:8400/` | High: the bytes of an SSRF probe | `code`: Low; an OAuth endpoint excludes the field |
| `<a href=... onclick="track('x')">` | High | `richtext`: Low; with `fetch(...document.cookie)`: High |
| YouTube `<iframe>` | Medium | `richtext`: Low |

`echo` as a probe also gained 2,059 attack requests (`;echo <random>
<random>` canaries) that v2.5 did not detect at any tier. False positives
by traffic type (Dev `benign_hard`, M+): `openappsec-legit` web browsing
0.135% (361 of 267,069); WAMM application traffic 1.02% (54 of 5,271),
every one an attack payload under WAMM's benign label (`sleep(15)`,
`${304322+796623}`), so that rate measures WAMM's labels.

**`'-'` stays Low.** Records with `sql.implicit_cast_fragment` and no
Medium finding, that is what Medium would add:

| Slice | Would turn Medium+ | Of which the value is at most 8 / 64 bytes |
| --- | ---: | ---: |
| `attacks_in_scope` (176,660) | 747 (+0.42 points of recall) | 1 / 276 |
| `benign_hard` (272,340) | 68 (+16% on 419) | 0 / 0 |
| `benign_full` (876,585) | 119 (+7% on 1,631) | 3 / 3 |

**Binary values.** A 100 KiB random binary value cost 1.29 G
instructions per `Engine::inspect` with decoding: every analyser read it
raw and again on each of four decoded near-copies, and `deser` alone ran
about 40 case-insensitive window scans per pass at about 12 instructions
a byte. One case-insensitive search for the whole crate (`find_ci`)
replaced nine copies of that helper; same findings, request for request:

| Per inspect (callgrind) | Before | After |
| --- | ---: | ---: |
| 100 KiB random binary value | 1.29 G | 0.47 G |
| Dev `benign_hard`, 2,000 requests (whole evaluator) | 527.3 M | 476.8 M (−10%) |
| Dev `attacks_in_scope`, 3,000 requests (whole evaluator) | 686.1 M | 541.6 M (−21%) |

Tried and not kept: reading a binary value as text islands (runs of
text). Joined by `\n`, an unbalanced quote in one island captured the
next (`benign_hard` 463 to 697); one island at a time, short islands read
as SQL comments (1,051); keeping only High findings from islands fixed
that, but the binary-or-text decision then moved with padding, and
fuzzing found an attack that padding turned into a silent clean pass.

**Exact scans (2026-12-30).** Byte-at-a-time anchor scans jump to the
next candidate byte with exact SWAR finders (`find_byte`, `find_byte2`,
`find_any`, `find`); needle lists sharing a lead byte are one pass
(`find_each_ci`); the Base64 pre-check stops once its rejection is
certain. Verdicts identical (per-value fingerprints on 250,000 Dev
`benign_hard` and 84,283 Dev attack values; reports identical on the
three slices):

| Callgrind | `a20ac36` | After |
| --- | ---: | ---: |
| 100 KiB random value, per `inspect` with decoding | 469 M | 247 M |
| the same, raw value only | | 45 M |
| Dev `benign_hard`, engine only, first 5,000 requests | 3.73 G | 2.94 G |
| Dev `benign_full`, engine only, first 5,000 requests | 645 M | 521 M |

v2.4 (`300af96`) on the same runs: `benign_hard` 2.89 G, `benign_full`
664 M; what remains of the gap is v2.5's deeper decoder (depth 4, 16
variants, Base64 sub-runs).

**Breakout probes and binary variants (2026-12-31, issue #171).** Two
changes, measured with callgrind per `Engine::inspect` of a 100 KiB value
with decoding:

- The XSS analyser's JavaScript quote-breakout probes (and the NoSQL
  analyser's) parse the code after a quote strictly: an invalid token, or
  an unterminated string before the last token, rejects it. The lexer
  read the whole 16 KiB / 1,024-token budget first; it now stops at the
  first such token, and a budget counts only when lexing reached it.
- Decoded variants of binary values are read around their changes, a
  segment between control bytes at a time, only High findings counting
  (§2.1).

| Value | `05f5cd78` | Strict probes | Variants in segments |
| --- | ---: | ---: | ---: |
| random bytes with a PNG header | 418 M | 289 M | 92 M |
| random bytes, no header | 544 M | | 111 M |
| random printable text | 630 M | 293 M | 290 M |

Verdicts, per field of every `val` slice of wafi-datasets (as
`semantic_eval` extracts them, `Engine::inspect` with decoding): the
attack slices identical; three `benign_full` requests lost an
`xss.over_budget` Medium (a token budget the lexer had reached after the
probe was already rejected); otherwise notices only. Reading segments
with every tier counted would have added seven `benign_full` false
positives (SQL comment truncations at a segment's start), hence High
only. The `variant_segments` notice is new on 0.7% of `benign_full`
requests (mostly binary raw bodies) and on 59 attack fields. A first
version read a variant whole when its parts covered half of it; fuzzing
found that padding then moved the choice (a sample read whole when short
was read in parts, and silently missed, when padded), so the choice no
longer depends on any share of the value, and reading in parts is
always reported.

**GraphQL and gRPC values through the WAF.** Cost (callgrind, 1 thread,
400 requests over four GraphQL fixtures, guard plus WAF with engine.conf
and semantic.conf, `api::protocols::tests::graphql_request_cost`): 307.0 K
instructions a request with the guard's own engine pass, 306.8 K with the
values going to the WAF instead (measured at `7bb815d`, before later
GraphQL parser changes).

### 11.7 PayloadsAllTheThings misses, labelled

E9 (`semantic_ab.py ab --profiles semantic-decode --sets payloads`, 5,548
requests: 1,387 payloads in four positions) after the changes of §11.6:
3,468 detected (62.51%), against 3,464 before and 3,366 in v2.4. Payloads
missed in every position, 15 sampled per class (seed 7), labelled by hand:

| Class | Missed payloads | Of the sample: real misses | Not an attack alone, or not this class |
| --- | ---: | --- | --- |
| LDAP | 19 of 32 | 0 | 15 one-token wordlist entries (`(`, `*`, `!`, `//*`, `admin*`) |
| LFI | 117 of 300 | 8: absolute files outside the sensitive list (`/etc/vsftpd/vsftpd.conf`, `/var/adm/sulog`, `/proc/net/dev`, `c:\apache\logs\error.log`) | 4 `..2f` with no `%`, 3 application files (`pass.dat`, `../_config.php`) |
| RCE | 141 of 300 | 1: `& sysinfo` (not in the command dictionary) | 11 punctuation and entity fragments (`&& `, `%0a`, `&#X003C`), `&id`, a printf format string, a NUL path |
| SQLi | 52 of 300 | 5: MSSQL `declare @s ... exec(@s)` (2), `HAVING 1=1#`, `or isNULL(1/0) /*`, `"a"" or 3=3--"` | 6 fragments (`order by`, `'*'`), 4 malformed sqlmap output (`UNION ALL SELECTCHAR(`) |
| SSTI | 2 of 105 | 1: FreeMarker square-bracket syntax (`[#assign ex=...?new()]`) | `{{ request }}` (a probe) |
| NoSQL | 3 of 26 | 2: a JavaScript busy-wait, `$comment` | `{"&exists":false}` (not an operator) |
| XSS | 124 of 300 | 2: `<<scr\0ipt/src=...>`, a `<script>` inside an `href` query | 11 bare event names (`onerror`), an IE-only `<XML SRC>` island |
| XXE | 29 (body only) | 0 | 9 XML with no DTD, 3 entity references without a declaration, 3 XSS inside XML |

About 19 of the 109 sampled misses (17%) are attacks the engine should
see; the rest are wordlist fragments, malformed output or another class.

### 11.8 Earlier baselines

**The first SQL analyser (2026-12-28).** `@detectSQLi2` at Medium in
log-only rules beside CRS 4.32 PL1 (also on User-Agent and Referer), one
request at a time through `replay_raw`; a request counts when any rule
matches:

| Set | CRS PL1 | `@detectSQLi2` | Either |
| --- | ---: | ---: | ---: |
| BlazeHTTP benign refused (33,219) | 5,015 (15.10%) | 17 (0.05%) | 5,019 (15.11%) |
| BlazeHTTP attacks, all classes (658) | 78.72% | 17.63% | 79.33% |
| HttpParams SQLi (10,852) | 99.87% | 97.83% | 99.94% |
| HttpParams benign (19,304) | 0 | 0 | 0 |
| E9 SQLi (1,198) | 60.18% | 65.11% | 74.12% |
| openappsec SQLi (916), held out | 85.37% | 82.75% | 94.10% |
| CSIC 2010 benign (3,000) | 4.83% | 0 | 4.83% |

On the 1,040,242 legitimate requests of
[openappsec's WAF comparison](https://github.com/openappsec/waf-comparison-project)
(1,775,171 distinct query, cookie, form and JSON values) the analyser
alone had 7 findings. Cost: about 15 µs of CPU a request for the rule
against about 830 µs for CRS PL1 (BlazeHTTP benign, single-threaded).

A **confirmation mode** (CRS SQL rules 942 score only when the analyser
also has a Medium finding) was estimated on the same runs and not built:
it would have freed 153 of BlazeHTTP's 5,015 refused benign requests (its
false positives are mostly protocol rules, 920420 and 921150) and lost 9
attacks there, 227 on HttpParams and 118 on E9. The layered default of
§6.4 replaced the idea.

**Quality tuning v0 to v1 (76,534 requests, `replay_raw`).** `param_dec`
inspects decoded parameters, `full` the whole request:

| Dataset / class | Requests | v0 (`param_dec` / `full`) | v1 (`param_dec` / `full`) | Notes |
| --- | ---: | ---: | ---: | --- |
| BlazeHTTP benign FP | 33,220 | 312 (0.94%) / 338 (1.02%) | 35 (0.11%) / 30 (0.09%) | 11.3 times fewer; `path`, `lookup`, `template`, `nosql`, `xml` at 0 |
| BlazeHTTP attack | 658 | 534 (81.16%) / 490 (74.47%) | 528 (80.24%) / 483 (73.40%) | the 7 lost were accidental `over_budget` hits on values over 8 KiB |
| HttpParams benign FP | 19,304 | 0 | 0 | |
| HttpParams SQLi / XSS / CMDi / Path | 11,763 | 98.97% / 66% / 64% / 37% | 98.97% / 74.81% / 74.16% / 44.48% | |
| E9 NoSQL / SSTI / XSS / LFI / RCE | 4,120 | 56% / 88% / 46% / 40% / 38% | 94.23% / 98.10% / 57.89% / 52.00% / 44.79% | |
| E10 CVEs (23 CVEs + 6 benign) | 41 | 0/6 benign FP | 30/35 attacks, 0/6 benign FP | Log4Shell 10/10, Text4Shell 3/3, Spring4Shell 2/2, Confluence OGNL 3/3 |
| CSIC 2010 benign FP | 3,000 | 0 | 0 | |

**Held out: openappsec's malicious set (73,924 requests), v1.** Not
looked at during tuning; `replay_raw` on 8 cores:

| Class | Requests | `wafi-semantic` (`full`, 0.51 s) | libinjection (0.23 s) | CRS PL1 (1.80 s) |
| --- | ---: | ---: | ---: | ---: |
| `xss` | 41,888 | 98.0% | 95.3% | 100.0% |
| `xxe` | 70 | 97.1% | 100.0% | 100.0% |
| `log4shell` | 220 | 95.5% | 0.0% | 100.0% |
| `cmdexe` | 2,468 | 91.9% | 11.8% | 96.4% |
| `sqli` | 916 | 83.4% | 69.4% | 85.4% |
| `shellshock` | 48 | 62.5% | 0.0% | 100.0% |
| `traversal` | 28,314 | 41.4% | 0.0% | 82.8% |
| total | 73,924 | 75.9% | 55.3% | 93.1% |

**v2.4 against CRS 4.32 PL1 on the Holdout (`crs_vs_semantic`).** The
same 258,326 requests (40,692 attacks, 217,634 benign). "CRS App" loads
the CRS's application-attack rules (901, 905, 930–944, 949 and the body
processors); "CRS Full" all `REQUEST-*.conf`:

| Slice | `n` | semantic M | semantic H | CRS PL1 App | CRS PL1 Full | App or semantic M | App and semantic M |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| attacks `strong_construct` | 37,734 | 96.47% | 87.52% | 48.20% | 48.78% | 98.21% | 46.46% |
| attacks `payload_unique` | 16,590 | 93.17% | 76.70% | 61.75% | 62.56% | 97.78% | 57.15% |
| `sql` | 26,153 | 98.59% | 91.87% | 33.36% | 33.52% | 99.69% | 32.27% |
| `path` | 7,495 | 96.49% | 75.50% | 98.72% | 98.75% | 99.80% | 95.41% |
| `shell` | 3,188 | 81.87% | 81.68% | 46.71% | 50.78% | 84.10% | 44.48% |
| `ssrf` | 300 | 97.00% | 90.33% | 44.67% | 48.33% | 97.33% | 44.33% |
| `xss` | 241 | 85.06% | 83.82% | 92.53% | 95.44% | 94.19% | 83.40% |
| `template` | 87 | 79.31% | 71.26% | 47.13% | 62.07% | 83.91% | 42.53% |
| `xml` | 18 | 100.00% | 94.44% | 22.22% | 22.22% | 100.00% | 22.22% |
| `nosql` | 16 | 75.00% | 75.00% | 68.75% | 68.75% | 75.00% | 68.75% |
| `lookup` | 9 | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |
| benign `benign_hard` FPR | 75,110 | 0.22% | 0.10% | 42.72% | 59.27% | 42.81% | 0.13% |
| benign `benign_full` FPR | 217,634 | 0.18% | 0.05% | 17.78% | 27.59% | 17.82% | 0.14% |
| `openappsec-legit` FPR | 192,753 | 0.08% | 0.03% | 19.87% | 30.62% | 19.90% | 0.04% |
| CPU µs a request (attacks / `benign_hard` / `benign_full`) | | 29.5 / 405.0 / 239.9 | | 133.3 / 1021.0 / 620.6 | 159.9 / 1093.7 / 678.6 | | |

The CRS's false positives on browsing traffic came mostly from 942550,
932270, 932330, 942100, 932130 and 941100. The semantic engine was ahead
on SQL in the URL path (the CRS's 942 rules do not read
`REQUEST_FILENAME`), XML, SSRF, templates, shell and NoSQL; the CRS on
regex-heavy XSS, LFI probes and minimal probes, at a high false-positive
cost.

**v2.4 against SafeLine and open-appsec** (the same 40-core machine,
45,673 requests over six corpora, `@detectSemantic <tier> decode`, the
engine at Medium on the full request): BlazeHTTP 86.02% recall at 0.075%
FPR (SafeLine CE 9.4.7 Strict 80.85% at 0.099%); E9 payloads 60.67%
(SafeLine Strict 43.81%, CRS PL1 57.58%); E10 CVE PoCs 30/35 with no false
positive (SafeLine Strict 11/35, open-appsec 1.1.38 26/35 with 2); E5
evasions 89.09% (SafeLine Strict 63.03%); a stratified sample of Holdout
attacks 90.37% (open-appsec 83.00%, CRS PL1 62.23%, SafeLine Strict
57.99%); Holdout hard benign 0.651% M / 0.338% H (SafeLine Strict 0.729%,
Default 0.416%). How those WAFs work and were set up:
[waf/beyond-crs.md](beyond-crs.md) and [evaluation.md](../benchmarks/evaluation.md),
"WAFs without the CRS".
