# Semantic attack analysis

This document describes how WaFi judges whether a value from a request is an
attack by **parsing it as code**, instead of only matching keywords. It
covers `wafi-semantic` (the analysers), how the WAF turns their findings into
a verdict, and `wafi-grammar` (an experimental engine that reads a language
from a data file).

The WAF engine that calls all of this is described in
[waf-engine.md](waf-engine.md). The long-form design record, with each
analyser's rules and the measurements behind them, is
[semantic-engine.md](../waf/semantic-engine.md).

**Terms.**

| Term | Meaning |
| --- | --- |
| value | one string the WAF inspects: a parameter, header, cookie, JSON field or raw body |
| language | one of 13 attack languages the engine parses |
| context | where the application might paste the value, for example inside a quoted SQL string |
| finding | an analyser's verdict: a tier, a construct name such as `sql.union_select`, and the bytes that matched |
| tier | **Low** (suspicious tokens only), **Medium** (a valid injection fragment), **High** (a complete, dangerous construct) |
| decoded variant | the value after one or more decodings (URL, Base64, ...) |
| incomplete inspection | a notice that a size or work limit was reached, so part of the value was not read |

## 1. What it does and for whom

A pattern such as `union.*select` also matches ordinary sentences, and can be
avoided by spellings its author did not think of. The semantic analysis asks
a narrower question:

> If the application put this value into its own SQL statement, HTML page,
> shell command or file path, would the value break out of its place and
> form working code?

`' OR 1=1 --` closes a quote and continues as a condition that is always
true; `O'Brien` closes a quote and builds nothing. It is for operators of the
gateway: the semantic rules are on by default, and decide injection attacks
when they run beside the OWASP CRS.

**Out of scope.** It does not learn from traffic and uses no machine-learning
model. It does not judge business logic, authorisation or bots. Prompt
injection against language models is a separate classifier. It is not a
replacement for the CRS: some attack classes (scanners, file inclusion,
multipart tricks, Java) are still refused by CRS rules.

## 2. Where the code is

| Path | What |
| --- | --- |
| `crates/wafi-semantic/src/lib.rs` | the engine: pipeline, language set, report |
| `crates/wafi-semantic/src/decode.rs` | bounded decoder |
| `crates/wafi-semantic/src/profile.rs` | byte-class profile, search helpers, scan windows |
| `crates/wafi-semantic/src/sql/`, `shell/`, `xss/`, `js/`, `path.rs`, `ssrf.rs`, `template/`, `nosql/`, `xml/`, `lookup.rs`, `deser.rs`, `ldap.rs`, `xpath.rs`, `code.rs` | the analysers |
| `crates/wafi-semantic/src/cve.rs` | a few product-specific payload detectors |
| `crates/wafi-semantic/src/context.rs` | field kinds and request-level analysis |
| `crates/wafi-semantic/src/response.rs`, `response/` | scanner for leaks in responses |
| `crates/wafi-semantic/src/declarative.rs`, `specs/`, `crates/wafi-grammar/` | the data-driven grammar pilot |
| `crates/wafi-modsec/src/operators/detection.rs` | the SecLang operators |
| `crates/wafi-core/waf/semantic.conf`, `crs-semantic.conf`, `modes-semantic.conf` | the built-in rules |

The analysis crate does no input or output and forbids `unsafe` code.

## 3. Architecture

```mermaid
flowchart TB
    RULE["WAF rule with a semantic operator"] --> OPE["Operator in wafi-modsec"]
    OPE --> PROF["Byte profile of the value"]
    PROF --> DEC["Bounded decoder"]
    DEC --> VARS["Raw value and decoded variants"]
    VARS --> GUESS{"Which languages are plausible?"}
    GUESS --> AN["13 analysers"]
    AN --> REP["Report: best finding, findings, incomplete notices"]
    REP --> POL["Operator policy: minimum tier, incomplete handling"]
    POL --> CAP["Captures in TX variables"]
    CAP --> VER["Verdict rules 210004 and 210005"]
    VER --> OUT["Refuse, record or pass"]
```

## 4. Key flows

### 4.1 Judging one value

```mermaid
sequenceDiagram
    participant W as WAF rule
    participant E as Semantic engine
    participant D as Decoder
    participant A as Analyser
    W->>E: inspect value
    E->>E: compute byte profile
    E->>A: run each plausible language on the raw value
    A-->>E: finding and incomplete notice, if any
    opt rule asks for decode
        E->>D: decode within budgets
        D-->>E: variants with their decode path
        E->>A: run plausible languages on each variant
        A-->>E: findings
    end
    E-->>W: best finding or incomplete reason
    W->>W: store TX variables
```

A language that already has a High finding is not run again.

### 4.2 From finding to verdict

The inspection rules in `semantic.conf` only record. Each reads one group of
values and, on a match, stores the construct in `TX` under the finding's
tier. A separate rule at the end of each phase refuses when something was
stored.

```mermaid
flowchart TB
    I1["Phase 1: path and headers, rule 210001"] --> TXS["TX: semantic_high, semantic_medium"]
    I2["Phase 2: parameters, cookies, names, bodies"] --> TXS
    TXS --> M{"Scope mode"}
    M -- "block" --> B["Rules 210004 and 210005 refuse with 403"]
    M -- "detect" --> R["Rules 210101 and 210102 record only"]
    TXS --> H{"block_at is high?"}
    H -- yes --> MED["Medium findings recorded, not refused"]
    INC["Incomplete inspection, no finding"] --> SC["Rule 210006: log and add 3 to the CRS score"]
```

Rules and what they read:

| Rule | Reads | Note |
| --- | --- | --- |
| 210001 | path, headers except `Cookie` | phase 1 |
| 210002 | parameters, XML text, GraphQL and gRPC values | accepts harmless commands in Markdown code spans |
| 210012 | cookies, parameter names, XML attributes | |
| 210003 | raw `REQUEST_BODY`, only for XML, XPath, NoSQL, deserialisation, code | container formats |
| 210017 | JSON and XML bodies as text, for XML and deserialisation | structures flattening would lose |
| 210019 | a body no processor understood | |
| 210011 | the raw body when it could not be parsed | all languages |
| 210018 | MongoDB operators in parameter names | a plain regular expression |
| 210014 | uploads named as web server configuration files | a plain regular expression |
| 210030 to 210033 | requests shaped like specific product vulnerabilities | plain regular expressions |

Under the CRS, `crs-semantic.conf` sets the CRS anomaly threshold out of
reach and lets a short list of CRS rules block alone; see
[waf-engine.md, section 5.6](waf-engine.md#56-anomaly-scoring-and-the-decision).

## 5. Important algorithms and data structures

### 5.1 Byte profile: ruling languages out cheaply

The value is read once into a 32-bit mask of the byte classes it holds
(quotes, brackets, `<`, `$`, `%`, control bytes, non-ASCII, ...). Each
analyser states which classes it needs, so most ordinary values leave most
analysers after a few bit operations.

### 5.2 The decoder

A breadth-first, non-recursive search over five decodings: URL, HTML
entities, Unicode escapes (including UTF-7, UTF-16 runs and look-alike
characters), Base64 and hex.

```mermaid
flowchart TB
    RAW["Raw value"] --> S1["Try each of the 5 decodings once"]
    S1 --> S2["Follow repeats of the same decoding, such as URL inside URL"]
    S2 --> S3["Then mix decodings, breadth first"]
    S3 --> LIM{"Budget reached?"}
    LIM -- yes --> N["Add a decode_budget notice"]
    LIM -- no --> OUT["Variants, deduplicated, each with its path"]
    N --> OUT
```

Limits: 4 decodings deep, 16 variants, 32 KiB plus 4 times the value length
of output, 128 KiB plus 16 times the length of input read, and a Base64 or
hex run must be at least 16 bytes. Repeated decodings are followed first, so
that a decoy layer cannot use up the budget before the real payload.

A finding in a decoded variant is mapped back to the bytes of the original
value, by replaying its decode path. Binary values (random bytes) produce
near-copies when decoded, so a variant with control bytes is read only in the
segments around what changed; there only High findings count, and a
`variant_segments` notice records that the read was partial.

### 5.3 The analysers

Each has its own lexer and a bounded parser, tries the value in every context
it could land in, and reports only when the value breaks out and what follows
works. SQL, for example:

```mermaid
flowchart TB
    V["Value"] --> C1["bare"]
    V --> C2["inside single, double or backtick quotes"]
    V --> C3["after a number or an existing value"]
    V --> C4["after a closing parenthesis inside longer text"]
    C1 --> W["Walk the grammar from the breakout point"]
    C2 --> W
    C3 --> W
    C4 --> W
    W --> J["Judge: union, tautology, stacked statement, dangerous function, ..."]
    J --> BEST["Keep the most severe context"]
```

| Language | What counts as an attack |
| --- | --- |
| SQL | breaking out of a string or value and changing the query (MySQL, MSSQL, PostgreSQL, Oracle, SQLite dialects) |
| XSS | HTML that runs script; the script part is parsed as JavaScript |
| Shell | a command after a separator or substitution in `sh`, `cmd.exe` or PowerShell |
| Path | escaping the root, sensitive files, PHP stream wrappers |
| SSRF | URLs pointing at loopback, private or cloud metadata addresses in any spelling |
| Template | server-side template expressions that reach code execution |
| NoSQL | MongoDB operators where data is expected, Redis commands |
| XML | external entities, XInclude, entity expansion |
| Lookup | Log4j `${...}` and Java expression languages |
| Deserialisation | serialised objects with known gadgets, prototype pollution |
| LDAP, XPath | breaking out of a filter or predicate |
| Code | PHP, Python, Node.js, Java and Ruby execution sinks |

When two languages find something at the same tier, the outer container wins
(a `file://` URL inside an XML entity is reported as XML). The report also
names the other languages.

### 5.4 Bounded work and incomplete inspection

Every analyser and decoder is linear in its input and uses no unbounded
recursion. A limit must never let padding hide an attack silently, so each
limit either still reads the rest or adds a notice.

```mermaid
flowchart TB
    X["A limit is reached"] --> K{"What kind?"}
    K -- "size or scan window" --> N["Notice only: logged, scores 3"]
    K -- "far more structure than normal input" --> M["Counts as a Medium finding"]
    K -- "analyser or engine work budget on real syntax" --> O["over_budget Medium finding, refused"]
```

- Long values are read as a head and a tail window (3 quarters and 1
  quarter of it), so a payload cannot hide behind padding at the front. The
  windows are 16 KiB (LDAP, XPath), 256 KiB (XML) and 128 KiB (others).
- The **engine** also has a budget of 64 MiB of analysed bytes per value
  across all languages and variants.
- There are four **structural** reasons: SQL tokens, path segments, shell
  structure and template structure. Ordinary traffic practically never
  reaches them; the other limits only produce notices.
- `fail_open_budget` (an operator option) drops the over-budget findings.

A second rule: an exemption for benign-looking noise (telemetry, CSP reports)
may lower a finding but never removes a High one, because an attacker writes
every byte an exemption looks at.

### 5.5 Context: field kinds

Some values are an attack in one field and normal in another. A rule can say
what a field holds with `kind=`: `url`, `richtext`, `code` (findings at most
Low) or `querydsl` (query operators are allowed). When a site has an API
contract, the gateway reads the kinds from its schema and generates these
rules itself
([api-contract.md](../security/api-contract.md#field-kinds-from-the-contract)).

The library also has request-level analysis (the field's surface, joining
duplicate parameters such as `a=UNION&a=SELECT`). The WAF rules do not use
it; on the evaluation data it did not give a net gain.

### 5.6 Response leaks

The response scanner is separate from the request analysers. It looks for
database errors, stack traces, source and `.env` files, system files, cloud
metadata, private keys and credentials, and reads a body chunk by chunk with
a fixed overlap between chunks. It skips binary, media and event-stream
types. Where a scope sets `response_leaks`:

```mermaid
stateDiagram-v2
    [*] --> Held : block mode or compressed body
    [*] --> Streaming : detect mode
    Held --> Refused : leak found in block mode
    Held --> Streaming : nothing found, or detect mode
    Streaming --> Cut : later leak in block mode
    Streaming --> Done : window read or body ends
    Refused --> [*]
    Cut --> [*]
    Done --> [*]
```

In block mode the first bytes are held for at most 50 ms (a compressed
response is held until its start can be decoded); a leak found later cuts the
response before the chunk that holds it. The window is
`response_leak_bytes` (64 KiB by default). Personal data is not looked for by
the gateway.

### 5.7 The grammar engine (experimental)

`wafi-grammar` reads a language from a specification file: lexer tokens, the
contexts a value can land in, and rules over the token stream. It compiles
them to automata that run in linear time, with a derived prefilter.

```mermaid
flowchart LR
    SPEC["Spec file such as ldap.wsg"] --> COMP["Compile once"]
    COMP --> DFA["Lexer automata"]
    COMP --> PAT["One pattern automaton"]
    COMP --> PRE["Prefilter: byte classes and strings"]
    V["Value"] --> PRE
    PRE --> DFA --> PAT --> F["Finding or notice"]
```

LDAP and XPath are described this way. The gateway does not use them: in
measurement they flagged more benign values (XPath) and cost more per value
than the hand-written analysers, so the pilot is frozen
([declarative-engine.md](../waf/declarative-engine.md)).

### 5.8 Other callers

The API protection's gRPC and GraphQL guards run `@detectSemantic` on the
text values they extract, the API shape learning uses the engine to suggest
field kinds, and the LLM guard reuses the decoder for encoded prompts.

## 6. Configuration

The operators, usable in any rule file:

| Operator | Use |
| --- | --- |
| `@detectSemantic` | all 13 languages |
| `@detectSQLi2`, `@detectXSS2`, `@detectRCE`, `@detectPath`, `@detectSSRF`, ... | one language, no decoding |
| `@detectResponseLeak` | responses, phase 4 |

Arguments of `@detectSemantic` (all optional): `low`/`medium`/`high` (default
`medium`), `decode`, `markdown`, `kind=...`, `langs=sql,xss,!deser`,
`incomplete=pass|structural|match`, `fail_open_budget`, `oast=domains`.
Captures: `TX.0` construct, `TX.1` language, `TX.2` tier, `TX.3` decode path,
`TX.4` snippet (at most 128 bytes), `TX.5` other languages.

Gateway settings (details in [gateway.md](../gateway.md#waf)):

| Setting | Default |
| --- | --- |
| `[waf] semantic` | `true` |
| `waf.mode` per scope | `detect` (set `block` to refuse) |
| `waf.semantic.mode` | `block`, within `waf.mode` |
| `waf.semantic.block_at` | `medium` |
| `response_leaks` | `off` |

To stop a false positive, use an exclusion for the attack class
(`tags = ["attack-xss"]`, which leaves the XSS analyser alone out), the
semantic rule (`rules = ["210002"]`) or the tag `wafi-semantic`, with the
parameter, on the route that needs it (docs/gateway.md, "Attack classes";
`src/engine/finding_classes.rs` in wafi-modsec).

## 7. Observability

- A WAF verdict logs the rule ids, and security events and rule statistics
  record them.
- The semantic rules' messages carry the construct, language, tier, decode
  path and snippet. Callers of the engine can read them, and ModSecurity's
  audit log records them; the gateway's own logs and events keep only the
  rule ids. To see the construct for a suspect request, run it through the
  engine CLI, `wafi-modsec test -r crates/wafi-core/waf/semantic.conf`, whose
  output includes the refusal message.
- `wafi_gateway_waf_rule_matches_total{rule}` counts refusals and records by
  rule, so `210004`, `210005` and `210101` to `210104` show the semantic
  verdicts.
- `wafi_gateway_response_leak_scans_total` counts responses scanned or not
  decodable.

## 8. Testing

| What | Where |
| --- | --- |
| per-language detection and benign rows | `crates/wafi-semantic/tests/it/framework.rs`, `sql.rs` |
| padding never gives a silent pass; exemptions never drop High | `tests/it/budget_and_exemption_invariants.rs` |
| linear growth on pathological input, on a 2 MiB stack | `tests/it/linearity.rs` |
| response scanner | `tests/it/response.rs` |
| rules through the gateway | `crates/wafi-gateway/tests/it/`, `crates/wafi-core/src/waf.rs` |
| fuzzing | `fuzz/fuzz_targets`: `semantic_detect`, `sql_detect`, `sql_lex`, `response_detect`, `grammar_spec`, `grammar_match` |
| detection and false positives on wafi-datasets | `scripts/waf/semantic-eval.sh`, `scripts/waf/regression.sh` |
| CPU cost per stage | `crates/wafi-modsec/examples/semantic_profile.rs` |

The published numbers (validation split, engine alone) are 86.6% of in-scope
attacks detected with 0.37% false positives on the hard benign slice; see [evaluation.md](../benchmarks/evaluation.md).

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| tokenise and recognise | libinjection tokenises SQL and XSS and matches fingerprints; ModSecurity, Coraza and many WAFs use it | 13 languages with contexts and parsers; libinjection is still available as `@detectSQLi` |
| grammar or semantic analysis | Chaitin SafeLine and Wallarm describe grammar-based detection for injection classes; Fastly's Next-Gen WAF describes lexical analysis instead of regex | same idea, deterministic and open in this repository |
| regex signatures | OWASP CRS and most commercial signature sets | kept beside the semantic rules for classes not parsed |
| machine learning | Cloudflare attack score, open-appsec and others score requests with models | none (deferred) |
| decoding | most WAFs run configured transformations | bounded search over combinations, with the path reported |
| explainability | signature ids; ML scores are harder to explain | the engine reports construct, context, decode path and bytes; the gateway logs rule ids |
| limits | body inspection limits, often with an oversize policy | per-value notices; structural limits fail closed |

## 10. Not done yet and known limitations

- **No field context in the WAF rules** beyond `kind=`: the surface-aware and
  request-level analysis is not wired in.
- **Large random text is comparatively expensive** to analyse, much of it in
  the shell analyser; ordinary short values take microseconds.
- **Short probes** (`id`, `ps`, `ls` and the like) are refused only in
  specific shapes, such as right after a separator at the end of a value, to
  avoid false positives on ordinary multi-line or piped text.
- **Some coverage gaps** found by hand: parts of the sensitive-file list,
  some MSSQL statements, FreeMarker's square-bracket syntax.
- **Classes without an analyser** (mail header and spreadsheet formula
  injection) were left out: no attacks of either appear in the evaluation
  data. Header injection in a query parameter is refused by a CRS rule.
- **False-positive numbers** come from web browsing and application traffic;
  sites whose fields hold code, documents or query languages need `kind=` or
  exclusions.
- **The grammar pilot** is frozen; no further languages are planned.
