# The WAF engine

WaFi's web application firewall (WAF) engine reads rules written in SecLang,
the rule language of ModSecurity, and runs them against every request, and
optionally every response, that passes through the gateway. This document
explains how it is built: how rules are loaded, how a request is evaluated,
what keeps it fast, what bounds it, and how it compares with other WAFs.

The companion document [semantic.md](semantic.md) describes the semantic
attack analysis, which the WAF calls as one family of rule operators.

**Terms.**

| Term | Meaning |
| --- | --- |
| rule | one `SecRule`: **variables** (which parts of the request to read), an **operator** (the test), **transformations** applied to each value first, and **actions** (what a match does) |
| CRS | the OWASP Core Rule Set, the standard open-source SecLang rule set |
| phase | one of five steps: 1 request headers, 2 request body, 3 response headers, 4 response body, 5 logging |
| collection | a named set of values, such as `ARGS` (query and body parameters) or `TX` (variables the rules write themselves) |
| transaction | the engine's state for one request and its response |
| intervention | a rule's decision to stop the request (deny, redirect, drop) |
| anomaly score | the CRS's way of deciding: detection rules add points, one final rule refuses when the total reaches a threshold |
| paranoia level | CRS setting 1 to 4: higher runs more rules and catches more, with more false positives |
| preset | the variant of the rule set that one site or route's settings produce |

## 1. What it does and for whom

- It protects the sites and routes an operator puts behind the gateway,
  using the CRS, WaFi's semantic rules and the operator's own rule files.
- It is meant to run existing ModSecurity rule sets unchanged, with
  ModSecurity v3 as the reference behaviour. Deliberate differences are
  listed in
  [v3-compatibility.md](../../crates/wafi-modsec/docs/v3-compatibility.md)
  and [feature-parity.md](../waf/feature-parity.md).
- The same engine library can be used alone: `wafi-modsec check|test|dump`
  (`crates/wafi-modsec/src/main.rs`).

**Out of scope** (handled by other parts of the gateway or not at all):
API contract validation, bot detection, rate limits and IP lists (the
security policy), prompt-injection detection for LLM traffic, malware
scanning (ClamAV), and Lua scripts or rules fetched from a URL
(`SecRuleScript`, `SecRemoteRules`), which are not supported.

## 2. Where the code is

| Path | What |
| --- | --- |
| `crates/wafi-modsec/src/parser/` | SecLang lexer and parser, `Include`, `SecDefaultAction` |
| `crates/wafi-modsec/src/engine/ruleset.rs`, `ruleset/` | compiles directives into a `CompiledRuleset` |
| `crates/wafi-modsec/src/engine/transaction.rs`, `transaction/` | the per-request state, the phase loop, actions, audit records |
| `crates/wafi-modsec/src/engine/plan.rs`, `literals.rs`, `values.rs`, `cross.rs` | the speed-ups (section 5.5) |
| `crates/wafi-modsec/src/engine/control.rs` | per-request `ctl:` overrides |
| `crates/wafi-modsec/src/engine/persistent.rs`, `persistent/sharing.rs` | `IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE` collections |
| `crates/wafi-modsec/src/engine/audit.rs` | ModSecurity-format audit log |
| `crates/wafi-modsec/src/variables/` | variable resolution, `TX`, XPath subset |
| `crates/wafi-modsec/src/operators/`, `transformations/`, `actions/` | operators, `t:` transformations, actions |
| `crates/wafi-modsec/src/libinjection/` | Rust port of libinjection (`@detectSQLi`, `@detectXSS`) |
| `crates/wafi-modsec/src/line_regex.rs`, `pcre.rs` | the linear-time and the backtracking regex matchers |
| `crates/wafi-inspect/src/model/`, `xml.rs`, `bytes.rs` | the request model and body parsers (multipart, JSON, XML, forms) |
| `crates/wafi-core/src/waf.rs` | the gateway's WAF: rule assembly, phases, verdicts |
| `crates/wafi-core/waf/*.conf` | the built-in rule files |
| `crates/wafi-core/src/security/waf_tuning.rs` | turns the security policy into engine presets |
| `crates/wafi-core/src/edge_guard.rs`, `edge_guard/verdict.rs`, `site_proxy.rs`, `site_proxy/response.rs`, `site_proxy/websocket/inspect.rs` | where the gateway calls the WAF |
| `crates/wafi-core/src/security/collections.rs` | shares persistent collections through Redis |
| `crates/wafi-core/src/crs.rs` | `wafi-gateway waf update-crs` and `rollback` |

## 3. Architecture

```mermaid
flowchart TB
    subgraph LOAD["Load: at start and at reload"]
        SRC["SecLang text: built-in rules, CRS, policy presets, operator files"]
        PAR["Parser"]
        COMP["Compiler: rules per phase, chains, plans, literal automata, prepared TX state"]
        SRC --> PAR --> COMP
    end
    subgraph RUN["Run: one transaction per request"]
        REQ["Request line, headers, body"]
        BODY["Body processors in wafi-inspect"]
        TX["Transaction: collections and TX variables"]
        EVAL["Phase evaluator"]
        OUT["Intervention or verdict"]
        REQ --> TX
        REQ --> BODY --> TX
        TX --> EVAL --> OUT
    end
    COMP -- "shared read-only" --> EVAL
    SEM["wafi-semantic: semantic operators"] --- EVAL
    PERS["Persistent collection store"] <--> EVAL
    PERS -. "optional sharing" .-> REDIS[("Redis")]
    OUT --> GW["Gateway: refuse, challenge or record"]
```

Everything expensive (parsing, building operators, checking patterns,
planning) happens at load. The compiled rule set is immutable and shared by
all threads; a transaction holds only per-request state.

## 4. Key flows

### 4.1 Loading and reloading rules

`Waf::load` (`crates/wafi-core/src/waf.rs`) assembles one SecLang text in a
fixed order, so that operators cannot get the order wrong:

1. built-in engine settings (`engine.conf`) and `SecRequestBodyLimit`, set
   to the largest `max_body_bytes` of any site or route;
2. the CRS `crs-setup.conf.example`;
3. what the security policy generates: the presets, rules for the field
   kinds an API contract declares, response-inspection directives and virtual
   patches (emergency rules pushed at run time);
4. the operator's `before_crs` files;
5. with the semantic rules, `crs-semantic.conf` (how the two decide
   together);
6. the CRS rules, with `semantic.conf` inserted before the CRS blocking
   evaluation (file `REQUEST-949`);
7. the rules that record what a capability in `detect` would have blocked
   (`modes-*.conf`);
8. the operator's `rules` files;
9. built-in `limits.conf`, which refuses a request whose regex search ended
   without an answer (rules 200015 and 200005).

```mermaid
sequenceDiagram
    participant P as Security policy
    participant W as Gateway WAF
    participant E as Engine
    P->>W: policy compiled, tuning text generated
    W->>W: assemble the SecLang text
    W->>E: load from string
    E->>E: parse, compile, plan, prepare TX state per preset
    E-->>W: compiled rule set
    W->>E: attach the process-wide collection store and DNS cache
    W->>E: warm up with sample requests
    W-->>P: swap in the new WAF
    Note over W,P: a load error leaves the old WAF serving
```

The security policy and virtual patches are reloaded in place and the new
WAF is swapped in atomically (`security/mod.rs`). Requests already running
finish on the rule set they started with; a request whose headers were
checked by the old rules and whose body arrives after the swap has its
headers checked again. Changes to `gateway.toml` (the CRS directory, rule
files) take effect when the gateway reloads as a new process.

Each thread keeps the rule set it last used until it reads the current one, so
a replaced rule set is freed some time after the swap, by its last holder. Its
memory goes back to the system then: a second and again 15 seconds after the
drop (`ext::ReleaseOnDrop`, the allocator's `mi_collect`).

### 4.2 A request through the gateway

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant W as WAF
    participant U as Upstream
    C->>G: request line and headers
    G->>W: phase 1 for the route's preset
    alt phase 1 refuses
        G-->>C: refusal
    else continue
        C->>G: body
        G->>G: buffer and decompress, within limits
        G->>W: phase 2 with the whole body
        alt refuse
            G-->>C: refusal
        else allow
            G->>U: request as the client sent it
            U-->>G: response
            opt inspect_responses is on
                G->>W: phases 3 and 4
            end
            G-->>C: response or refusal
        end
    end
```

Details worth knowing:

- The body is **buffered completely** before phase 2, up to the route's
  (else the site's) `max_body_bytes` (1 MiB by default; larger bodies get 413
  and a `body_limit` event). Compressed
  bodies are inspected decompressed.
- A body of `edge.waf_offload_bytes` (16 KiB) or more is inspected on a
  separate compute thread pool, so a long inspection does not stall other
  connections on the same core (a full pool: section 5.10).
- A transaction made in phase 1 is kept and reused for phase 2, and again
  for phases 3 and 4, so nothing is parsed twice.
- WebSocket text messages (when `websocket.waf` is on) are judged as a JSON
  body sent to the upgrade URL (`message_verdict`).
- Mirrored traffic (`tap` sites) is judged but never refused, and uses its
  own collection store so it cannot affect live counters.

## 5. Important algorithms and data structures

### 5.1 Parsing

The lexer splits SecLang into tokens, joining lines continued with `\`. The
parser dispatches on the directive name, resolves `Include` (relative to the
working directory, then to the including file, with globs, at most 100
levels, cycles rejected) and merges each phase's `SecDefaultAction` into its
rules. A syntax error fails the load. A directive the parser does not know is
logged with a warning and skipped. A file holding a pattern that is not a
valid regular expression still loads: the error is logged and that rule never
matches (a documented difference from ModSecurity).

### 5.2 Compilation

`CompiledRuleset::compile` (`engine/ruleset.rs`) turns directives into rules:

```mermaid
flowchart TB
    D["Directives in file order"] --> R["Drop removed rules: SecRuleRemoveById, ByTag, ByMsg"]
    R --> O["Build operators, compiling regexes and phrase files on several threads"]
    O --> G["Group by phase, link chains, record markers"]
    G --> U["Apply SecRuleUpdateTargetBy and UpdateActionById"]
    U --> N["Number transformation chains so equal chains share results"]
    N --> PS["Assign presets from rule tags"]
    PS --> I["Run the leading TX-only rules of phase 1 once per preset"]
    I --> PL["Plan each rule: what can rule it out without reading values"]
    PL --> L["Build one string automaton per phase"]
```

Two ideas matter here:

- **Presets.** Each distinct effective WAF profile in the security policy is
  one preset, marked on its rules with the tag `wafi-preset/<name>`. A
  transaction runs the rules of its preset plus the untagged rules. The
  gateway picks the preset from the site and route the router resolved,
  never from the `Host` header again.
- **Prepared initial state.** The CRS begins phase 1 with dozens of rules
  that only set `TX` defaults. They give the same result for every request,
  so they run once at load (`transaction/initial.rs`) and each transaction
  takes the result over.

### 5.3 Phases and the evaluation loop

```mermaid
stateDiagram-v2
    [*] --> Phase1
    Phase1 --> Phase2 : headers pass
    Phase1 --> Stopped : deny, drop or redirect
    Phase2 --> Phase3 : body passes
    Phase2 --> Stopped : deny, drop or redirect
    Phase3 --> Phase4
    Phase3 --> Stopped
    Phase4 --> Logging
    Phase4 --> Stopped
    Stopped --> Logging
    Logging --> [*]
```

The engine implements all five phases; the gateway drives phases 1 to 4.

Within a phase, the rules run in file order:

```mermaid
flowchart TB
    S["Next rule"] --> K{"Skipped, removed by ctl, or another preset?"}
    K -- yes --> S
    K -- no --> G{"Can any target matter? Presence, length and string checks"}
    G -- no --> S
    G -- yes --> V["For each value of each target"]
    V --> T["Apply transformations, cached"]
    T --> F{"Value could match?"}
    F -- no --> V
    F -- yes --> OP["Run the operator"]
    OP -- "match" --> A["Capture, setvar, record"]
    A --> V
    V --> C{"Rule matched, and whole chain if chained?"}
    C -- no --> S
    C -- yes --> D["Actions: log, deny, skip, skipAfter, allow, ctl"]
    D --> S
```

- A **chain** is a rule whose `chain` action links it to the next one. The
  first rule's disruptive and logging actions run only when every link
  matched.
- A variable that resolves to nothing does not run the operator, so a negated
  operator never matches merely because something is absent.
- `skip` and `skipAfter` only jump forwards. `allow` ends the phase and, by
  default, the later request and response phases.
- `ctl:` actions (remove a rule or a target, change body processing, engine
  mode) change only the current transaction, never the shared rule set.
- WaFi adds `ctl:wafiRuleAction...`, which replaces what a rule does: `log`
  (record only, add no score), `challenge` (require the browser challenge)
  or `block` (refuse at once).

### 5.4 Variables, transformations, operators

- **Variables** come from the request, the response, the body processors,
  `TX`, the persistent collections and a few WaFi additions (`GQL_ARGS`,
  `GQL_VARS`, `GRPC_FIELDS`: values the gateway's GraphQL and gRPC guards
  extracted). Selections (`ARGS:name`, `ARGS:/regex/`), exclusions (`!`),
  counts (`&`) and a bounded XPath subset for `XML:` are supported.
- **Transformations** (`t:urlDecodeUni`, `t:lowercase`, `t:cmdLine`, ...)
  run in the order written. With `multiMatch` the operator runs on the value
  after every step that changed it.
- **Operators:**

| Family | Operators |
| --- | --- |
| regex | `@rx`, `@rxGlobal` |
| strings and phrases | `@contains`, `@beginsWith`, `@streq`, `@within`, `@pm`, `@pmFromFile` and others |
| numbers | `@eq`, `@gt`, `@ge`, `@lt`, `@le` |
| network | `@ipMatch`, `@rbl`, `@geoLookup` |
| validation | `@validateByteRange`, `@validateUtf8Encoding`, `@validateDTD`, `@validateSchema` (JSON Schema), `@verifyCC` and similar |
| attack detection | `@detectSQLi`, `@detectXSS` (libinjection), `@detectSemantic` and the per-language semantic operators, `@detectResponseLeak` |

Operator arguments may contain macros such as `%{tx.threshold}`, expanded per
request.

**Two regex engines.** Patterns run on a linear-time automaton (no
backtracking), so no input can cause a regex denial of service there.
Patterns that only PCRE's backtracking supports (look-around, back-references,
atomic groups and similar) run on a separate, step-limited matcher (`pcre.rs`,
`SecPcreMatchLimit`). The CRS never needs this matcher.

### 5.5 Making hundreds of rules cheap

The CRS runs many regexes over the same values. Each of these layers skips
work only when it can prove the rule could not match; none may change a
verdict.

| Layer | What it skips | Bounds |
| --- | --- | --- |
| lazy compilation | a regex is built the first time a value reaches it | warm-up requests at load build the common ones |
| rule gates (`plan.rs`) | a whole rule or target, when its collection is empty or every value is too short, or made only of letters, digits or `-./:_` where the pattern needs more | 7 request collections, measured once per phase |
| per-value requirements (`operators/requirements.rs`) | a regex whose shortest match is longer than the value, or which needs a byte the value lacks | read from the pattern's syntax at load |
| phase string automaton (`literals.rs`) | regexes whose required strings (for example `union`) are absent; one scan of a value marks every rule of the phase | values over 16 KiB count as holding everything |
| transformed-value cache (`values.rs`) | running the same transformation chain on the same value again | per phase: 16,384 values, 16 MiB of text; past that, values are recomputed |
| cross-request verdict cache (`cross.rs`) | a rule already shown not to match this exact value, for rules whose answer depends on the bytes alone | per thread: values up to 4 KiB, 4,096 values or 1 MiB before it is emptied, four rule sets; dropped, with the regex search caches, once a rule set is dropped |

```mermaid
flowchart TB
    VAL["Value of a target"] --> X{"Rule already missed this value in an earlier request?"}
    X -- yes --> NM["No match"]
    X -- no --> CH["Transformed text from the cache, or compute it"]
    CH --> W{"Long and rich enough for the pattern?"}
    W -- no --> NM
    W -- yes --> LIT{"Holds one of the pattern's required strings?"}
    LIT -- no --> NM
    LIT -- yes --> OPR["Run the operator"]
```

The cross-request cache stores only "did not match", keyed by the full value
bytes, and belongs to one compiled rule set, so a reload starts it afresh.
Tests compare verdicts with and without the gates and caches.

### 5.6 Anomaly scoring and the decision

The engine itself has no scoring: the CRS's rules add to `TX` variables with
`setvar`, and rule 949110 refuses when the inbound score reaches
`tx.inbound_anomaly_score_threshold` (959100 does the same for responses).

With both the CRS and the semantic rules on (the gateway default),
`crs-semantic.conf` changes who decides:

- The **semantic rules** refuse injection attacks (SQL, XSS, shell, code and
  so on) with their own rules.
- A few CRS rules for classes the semantic engine does not parse (scanners,
  file inclusion, multipart attacks, Java, the access policy and others)
  **block alone**.
- Other CRS rules only **score and log**: the threshold is set out of reach
  unless the operator sets one.

The list of rule ids and the reasons are in
[gateway.md](../gateway.md#waf). A capability set to `detect` keeps its
detection rules but loses its blocking ones, and rules numbered 210101 to
210114 record what would have been refused.

The gateway turns the transaction into a **verdict**: refused (the
intervention's status, at least 400), challenged, recorded only (detect), or
nothing. It reports the ids of the attack rules that matched and the
variables their log data names.

### 5.7 Request bodies

The processor is chosen by `ctl:requestBodyProcessor`, else by
`Content-Type`: multipart, XML, JSON, form. A body of any other type (or
none) is parsed as one JSON document if it is one, otherwise as a form, so an
attack sent under an unexpected type is still read.

- A body a processor cannot parse sets `REQBODY_ERROR`, which the built-in
  rule 200002 refuses with 400. Ambiguous `Content-Type` headers do the
  same. Multipart strictness rules (200003, 200004, 200016) refuse bodies
  that backends may read differently.
- A JSON or XML body may produce at most max(8 times the body size, 64 KiB)
  bytes of argument names and values, because long parent keys are repeated
  in every child name. JSON and XML nesting are limited to 64 levels.
- A malformed body still yields whatever fields can be read, so that
  detection rules see them even if an operator turns rule 200002 off.

More detail: [request-bodies.md](../waf/request-bodies.md).

### 5.8 Persistent collections

`IP`, `SESSION`, `USER`, `GLOBAL` and `RESOURCE` keep variables across
requests (`initcol`, `setsid`, `setuid`, `setvar`, `expirevar`). Requests
choose the keys, so the store is bounded: 100,000 records, least recently
used removed first; a record expires one hour (or `SecCollectionTimeout`)
after its last write and holds at most 256 variables of 64 KiB.

With Redis configured, every gateway's changes are merged:

```mermaid
sequenceDiagram
    participant T as Transaction
    participant S as Local store
    participant B as Background sync
    participant R as Redis
    T->>S: read and write the local record
    Note over T: requests never wait for Redis
    B->>S: every collections_sync_ms, take the changes
    B->>R: apply changes atomically, read the record back
    R-->>B: current values
    B->>S: update the local record
```

Gateways agree within about one sync interval (100 ms by default). Each batch
is numbered so a resent batch counts once. While Redis is down each gateway
counts alone and sends its changes later.

### 5.9 Response inspection

Off unless a scope sets `inspect_responses`. The gateway buffers the response
up to `response_limit_bytes` (1 MiB) of the listed content types and runs
phases 3 and 4 (the CRS data-leakage and web-shell rules); beyond the limit
only the first part is inspected. A separate, cheaper scanner for leaked
errors and secrets (`response_leaks`) is described in
[semantic.md](semantic.md).

### 5.10 Failure behaviour

| Situation | Behaviour |
| --- | --- |
| the engine cannot evaluate a request | refused (fail closed), unless the scope is in `detect` |
| the engine cannot evaluate a response | passed and logged (the request was already served) |
| malformed or ambiguous body | `REQBODY_ERROR`, refused by rule 200002 |
| body over the size limit | 413 before the WAF |
| compute pool full | 503 in `block` mode; in `detect` mode the body passes uninspected, with a warning and a counter |
| rule load fails at reload | the old rules keep serving |

## 6. Configuration

Which rules are loaded is set in `gateway.toml`:

```toml
[waf]
crs = "/usr/share/wafi/coreruleset"   # omit to run without the CRS
semantic = true                        # default
before_crs = ["/etc/wafi/waf/setup.conf"]
rules = ["/etc/wafi/waf/local.conf"]
```

How they act per site and route is set in the security policy
([profiles](../gateway.md#profiles-how-each-site-and-route-is-protected)).
The main keys and defaults:

| Key | Default | Meaning |
| --- | --- | --- |
| `waf.mode` | `detect` | `off`, `detect` (record only) or `block` |
| `waf.crs.mode`, `waf.semantic.mode` | `block` | per capability |
| `waf.semantic.block_at` | `medium` | or `high` |
| `waf.paranoia`, `waf.anomaly_threshold` | CRS's | paranoia level, threshold |
| `waf.disable_rules`, `waf.exclusions`, `waf.rule_actions` | none | tuning |
| `waf.allowed_methods`, `waf.allowed_content_types` | per handler kind | access policy |

Note that nothing is refused until `waf.mode = "block"` is set. The semantic
rules that read values carry the tag `wafi-semantic` (rules 210001 to
210003, 210011, 210012, 210017 and 210019), so an exclusion meant for them
names that tag or those rule ids.

Engine settings fixed by `engine.conf`: request body inspection on, over-limit
bodies rejected, response inspection off (turned on per scope),
`SecRequestBodyVariable Processor`, and ModSecurity v2 style JSON argument
names (`a.b`).

CRS plugins, which the CRS uses for application-specific exclusions, are not
picked up automatically; list their files in `before_crs` (configuration and
"before" files) and `rules` ("after" files).

## 7. Observability

- Logs: one `WAF match` warning per verdict with the client address, site,
  mode, rule ids, path and request id.
- Metrics: `wafi_gateway_waf_matches_total{mode}` and
  `wafi_gateway_waf_rule_matches_total{rule}`.
- Security events (audit log, SIEM export, admin event search) carry the
  rule ids, the semantic findings, site, route and profile.
- `GET /admin/v1/security/rules/stats`: hits per rule.
- `wafi-gateway waf test`: every rule a supplied request matches on its site
  and route, and the verdict (`crates/wafi-core/src/waf/trace.rs`).
- `GET /admin/v1/security/waf/suggestions`: exclusions that would silence
  hits, if they are false positives, for rules whose log data names the
  variable (the CRS rules do) and for semantic findings (by attack class).
- `GET/POST /admin/v1/security/patches` (with `.../promote`): virtual
  patches, started in `detect` and promoted to `block`.
- `wafi_gateway_bulkhead_rejected_total` counts bodies the compute pool had
  no room for (label `waf_pool`).
- The engine writes ModSecurity's audit log (`SecAuditEngine` and related
  directives, with `sanitise*` actions to mask values) in the logging phase,
  which the gateway runs when each request's transaction ends, if there is an
  audit log or a phase-5 rule that writes a persistent collection
  (`CompiledRuleset::logging_has_effect`, `crates/wafi-core/src/waf/logging.rs`).
  A stream's message (`Waf::check_message`) is logged only where a rule
  matched it (`Transaction::process_message_logging`).
  The log file is opened again when its path no longer names it (rotation).
  The debug log (`SecDebugLog`) is not implemented.
- `wafi-gateway check` loads the whole configuration and reports the
  presets and every rule that can never match
  (`CompiledRuleset::dead_rules`, `--strict` fails on one); `check --explain
  <host> <path>` shows which settings apply there. A directive no ModSecurity
  engine has fails the load; the ones of other engines that are not
  implemented are skipped with a warning (`IGNORED_DIRECTIVES` in
  `src/parser/mod.rs`).

## 8. Testing

| What | Where |
| --- | --- |
| CRS regression corpus; the pass count is an exact ratchet | `crates/wafi-modsec/tests/crs_conformance.rs`, `scripts/test/crs-conformance.sh` |
| ModSecurity v3 regression and unit suites, Coraza engine profiles, with known-failure ratchets | `crates/wafi-modsec/tests/ext_*.rs`, `tests/data/*.known` |
| engine behaviour | `crates/wafi-modsec/tests/it/` |
| body parsers | `crates/wafi-inspect/tests/`, gateway tests in `crates/wafi-gateway/tests/it/` |
| the same payload in another encoding is judged the same | `crates/wafi-gateway/tests/it/waf_reencode.rs`, fuzz target `waf_reencode` |
| fuzzing | `fuzz/fuzz_targets`: `waf_request`, `waf_transformations`, `waf_reencode`, `xml`, `inspect_ir` |
| detection and false positives on a public dataset | `scripts/waf/regression.sh` against `scripts/waf/baseline.json` |
| speed against libmodsecurity and Coraza | `scripts/perf/waf-engine/run.sh`, [benchmarks/waf-engine.md](../benchmarks/waf-engine.md) |
| micro benchmarks and comparison with other libraries | `crates/wafi-modsec/benches/`, `tools/compare` (`benches/modsec.rs`, `tests/modsec.rs`) |

## 9. Industry comparison

ModSecurity (libmodsecurity v3, C++) is the reference engine; Coraza is a
widely used Go implementation of SecLang. Cloud WAFs (Cloudflare, AWS WAF,
Azure WAF) and commercial appliances (F5, Imperva) are managed products with
their own rule languages or managed rule sets.

| Capability | Industry | WaFi |
| --- | --- | --- |
| SecLang and CRS | ModSecurity and Coraza natively; Azure WAF offers CRS-based managed sets | yes, CRS regression corpus passes in CI |
| regex safety | ModSecurity: PCRE with match limits; Coraza: Go's linear-time regexp | linear-time by default, limited backtracking only for PCRE-only patterns |
| multi-pattern prefiltering | commercial engines and Hyperscan or Vectorscan users match many patterns at once | one automaton over each phase's required strings, plus value and rule gates; regexes are still run one by one |
| reuse of verdicts across requests | not offered by ModSecurity or Coraza | per-thread cache of non-matches |
| scoring and decision | CRS anomaly score; cloud WAFs combine managed rules, scores and ML | CRS score layered with semantic verdicts |
| per-rule actions (log, block, challenge) | Cloudflare, AWS and Azure offer overrides and challenges | yes, per rule or tag per scope |
| learning and automatic exclusions | F5 and Imperva learn traffic and propose policy | suggestions from matched rules only, no learning |
| machine-learning scoring | Cloudflare attack score and several vendors | not built (deferred until there is a concrete need) |
| large bodies | cloud WAFs inspect a bounded prefix of a large body, with a setting for what to do with the rest | the whole body is buffered and inspected, or refused; `raw_body` scopes skip inspection of file bytes |
| rule set updates | managed, continuous | `wafi-gateway waf update-crs` downloads, verifies, tests and switches CRS releases, with rollback |
| shared counters | cloud WAFs count at the edge globally; ModSecurity per host | optional Redis merge, eventually consistent |
| debugging a block | ModSecurity and Coraza debug logs; cloud trace and sampled-request tools | rule ids and variables in logs, security events and admin endpoints; no rule-level trace |

## 10. Not done yet and known limitations

- **Not supported by design:** Lua (`exec`, `SecRuleScript`), remote rules,
  XML external entities, legacy GeoIP databases, and the directives and
  operators ModSecurity itself marks unsupported (`append`, `prepend`,
  `@gsbLookup`, `@rsub`, `@validateHash`).
- **Gaps:** XML Schema validation (`@validateSchema` with an `.xsd` never
  matches, with a warning), the debug log, XPath beyond the supported axes
  and functions, and a handful of Coraza profile differences
  ([feature-parity.md](../waf/feature-parity.md)).
- **Buffered bodies.** Phase 2 needs the whole body, so inspecting large
  uploads costs memory up to the route's `max_body_bytes` per request; raise
  it on the upload route alone.
- **Bounded collections** can drop a counter under a flood of new keys.
- **Redis sharing is eventual**: a threshold can be exceeded by what arrives
  within one sync interval.
- **Audit-log replay** of past requests was decided against, because the log
  keeps only redacted requests; tap sites try a policy on mirrored traffic
  instead.
- A unified rule language beside SecLang, ML scoring and a shadow lane for
  candidate rule sets are deferred until there is a user
  ([decisions.md](../development/decisions.md)).
