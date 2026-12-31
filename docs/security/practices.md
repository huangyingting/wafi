# Security practices: the rules for security work on WaFi

This document is for anyone changing or reviewing code that reads
untrusted input or makes a security decision: a parser, a protocol driver,
a codec, an audit-log redactor, a policy check. It states the rules WaFi
is built and reviewed by, each with the defect it came from and the test
that now guards it, then a review checklist (§7) and the catalog of
security test suites (§8).

The rules come from the project's adversarial security reviews (several
dozen rounds between 2026-12-23 and 2026-12-30, each reviewing one area of
the code for one class of attack), from the WAFFLED evaluation of parser
discrepancies (malformed or unusual JSON, multipart and XML bodies that
real web frameworks read differently from a WAF), from the official
conformance suites, from differential tests against the crates WaFi
replaced, and from fuzzing.

Companion documents:
- [security/model.md](model.md): the gateway's threat model and
  where each protection sits on a request's path.
- [security/findings.md](findings.md): every finding, how it was
  found, its fix and its regression test, and the log of review rounds.
- [engineering-lessons.md](../development/engineering-lessons.md): lessons on workflow,
  differential testing and shared branches.
- [performance/practices.md](../performance/practices.md): the speed
  counterpart to this page.
- [testing.md](../development/testing.md): conformance suites, fuzzing and the gates a
  change must pass.

Terms used below: **fail closed** means that when the code cannot decide
safely (malformed input, a limit reached), it refuses or flags rather than
passes. **Salvage** means extracting what can still be read from a body
the strict parser rejected, so the WAF's rules can inspect it.
`REQBODY_ERROR` is the WAF variable set when a request body could not be
parsed; rule 200002 refuses such bodies.

## 1. Core security invariants

1. **Fix the whole bug class, not one call site (AGENTS.md §2).**
   When a bug appears in one parser, protocol or redactor, look for the
   same pattern in every sibling path and fix them together:
   - HTTP/1.1, HTTP/2 and HTTP/3 together (they share
     `crates/wafi-http/src/semantics.rs` and `limits.rs`;
     `crates/wafi-http/tests/it/cross_version.rs` sends each case through all
     three);
   - raw, decoded, UTF-16 LE/BE and salvage paths in the body processors
     and audit-log redactors (`wafi-inspect`, `wafi-modsec`);
   - request and response, buffered and streaming, input and output paths
     (`wafi-llm`, `wafi-core`).
2. **One canonical implementation across every security boundary.**
   Routing, the WAF's per-site settings, HTTP framing and audit redaction
   must never each parse the host, authority, path or media type their own
   way: an attacker aims at the difference.
   - A request's site and route are resolved once, by the edge guard before
     WAF phase 1 (`Site::resolve` in `crates/wafi-core/src/sites.rs`, the
     path normalized as upstreams get it). The request carries the result,
     its *scope* (site name and route path, `ScopeKey` in
     `crates/wafi-core/src/scope.rs`, and the matched route, `RouteMatch`),
     to the WAF, API protection, authentication, the LLM guard, the handler
     and the upstream, none of which matches the host or path again. So a
     malformed port (`host:`, `host:x`), an encoded or dotted path, or a
     path parameter cannot route to one site or route while applying
     another's policy. Review rounds had found the host side of this twice
     (the WAF's per-site preset taken from a Host header parsed differently
     from the router's, fixed in `3b1be9b` and `6626167`) before the scope
     design removed the second parse altogether. `crates/wafi-gateway/tests/it/scopes.rs` asserts that the
     scope equals the serving route for `..;`, `%2e%2e`, `%2f`, letter
     case, a trailing slash, `//`, `/./`, `;` parameters, overlong UTF-8
     and prefix boundaries, and that a route's WAF profile, exclusion, API
     contract and LLM guard hold for every spelling the route serves
     ([security/model.md](model.md), **Scopes**).
   - `crates/wafi-http/src/semantics.rs` and `limits.rs` are shared by the
     HTTP/1.1, HTTP/2 and HTTP/3 servers (`server/{h1,h2,h3}.rs`), so every
     HTTP version accepts and refuses the same requests.
   - Compare a request path with a site's configured paths through the
     site's letter-case rule (`PathCase` in `crates/wafi-core/src/paths.rs`,
     `path_case` in gateway.toml). Where upstreams ignore case, a
     comparison that does not fold case lets `/Admin/` reach `/admin/`
     under weaker protection; this applies to route prefixes,
     rewrites and redirects, policy `path` conditions, rate-limit keys by
     path and behaviour detectors. Lists that exempt paths from protection
     stay exact: a spelling they miss only gets more protection.
   - Match media types by their essence (type/subtype), case-insensitively,
     the same way everywhere (`media_type_essence`), never by exact string
     equality on `Content-Type`: an exact match on
     `application/x-www-form-urlencoded` once let
     `...; charset=utf-8` past a limit ([engineering-lessons.md](../development/engineering-lessons.md) §1.4).
3. **Fail closed without discarding security context.**
   - A malformed `MULTIPART`, `JSON`, `XML` or `URLENCODED` request body
     must set `REQBODY_ERROR` (or `URLENCODED_ERROR`). The salvage the body
     processors already do (added for the WAFFLED evaluation, issue #126)
     stays as it is, a frozen baseline; **do not** add new salvage state
     machines or emulate a backend's parser quirks. Malformed bodies are
     handled at the policy layer: rule 200002 refuses a body with
     `REQBODY_ERROR`, and rule 210011 runs the semantic engine over the raw
     `REQUEST_BODY` in every language when `REQBODY_ERROR` is set, so an
     attack in an unparseable body is still judged where an operator has
     turned 200002 off.
   - An overloaded prompt-injection classifier throttles rather than
     passing prompts unchecked: a flood from one API key once pushed other
     keys' prompts through as "overloaded" (finding E5, fixed with a
     per-key fair share in which a throttled prompt never passes).
     `forward_auth` errors return 503.
   - A fail-closed engine backstop runs **after** the operator's rules, so
     a rule such as 200002 keeps control of the status code: a backstop that
     refused over-limit bodies before phase 2 turned 200002's 400 into a
     403 and broke ModSecurity's suite cases (finding E1,
     [engineering-lessons.md](../development/engineering-lessons.md) §3.9).
4. **The direction of a parser difference matters.**
   On the untrusted request path, accepting what the reference
   implementation or the RFC refuses is a security bug and must be fixed.
   Refusing what the reference accepts (a fail-closed tightening) is kept
   only with a written reason in `tools/compare/README.md` or a `.known`
   ratchet file (`crates/wafi-modsec/tests/data/*.known`: known failure
   counts that may only go down). Operator-written rule files keep
   ModSecurity v3 compatibility, while virtual patches submitted through
   the admin API stay strict ([engineering-lessons.md](../development/engineering-lessons.md) §1.2–§1.3).
5. **Weigh security return against complexity and industry practice (AGENTS.md §2).**
   Focus reviews on code on the live request path and on realistic
   threats. When emulating several incompatible downstream parsers stops
   converging, or inflates per-request code or memory, keep a small,
   strict, bounded parser and fail closed (flag or block structurally
   ambiguous input at the policy layer) instead of chasing synthetic
   polyglot edge cases. The ZIP/DEFLATE decoder is the cautionary example:
   17 review rounds in one day grew it from 670 to 17,703 lines without converging,
   on code no live request reached ([engineering-lessons.md](../development/engineering-lessons.md) §4,
   issue #172).
6. **Trust-boundary tiering and a complexity budget (AGENTS.md §2).**
   - *Trust boundaries:* adversarial reviews target live untrusted network
     input, authentication, object-level authorization and tenant
     boundaries, and denial-of-service surfaces. Parsers of trusted
     operator configuration (the SecLang rule-file parser,
     `crates/wafi-modsec/src/parser/`) fail fast on malformed syntax rather
     than adding error recovery or heuristics against "smuggled" directives.
     Code that no live path calls is out of scope.
   - *No second parsers in redactors:* audit-log redaction
     (`crates/wafi-modsec/src/engine/transaction/audit.rs`) must never grow
     its own protocol parsers. It masks the spans the body processors
     parsed on clean bodies and fails closed (whole-body `[REDACTED]` or
     truncation) on malformed or ambiguous bodies (§4).
   - *Complexity budget:* if a production source file exceeds **2,000
     lines**, or a single security fix adds **more than 300 production
     lines** (tests excluded), stop patching and review the architecture
     first: replace emulation with a policy rule that fails closed, or
     simplify the module, before adding logic. Cap automated review-and-fix
     loops at **2 rounds** per module. The budget exists because review
     rounds that patched salvage and recovery code grew single modules to
     5,000–10,000 lines without converging; slimming them back removed
     about 18,000 lines while every conformance suite still passed
     ([decisions.md](../development/decisions.md), 2026-12-30).

## 2. HTTP and protocol boundaries (`wafi-http`, `wafi-http-types`, `wafi-core`)

1. **Validate URI syntax strictly at the type layer and at every server entry.**
   `wafi-http-types` enforces stricter RFC 3986 rules than the `http` 1.x
   crate it replaced, so routers, WAF rules and outbound proxies cannot
   disagree on the target (fixed in `6626167`):
   - **Scheme (§3.1):** non-empty, starting with an ASCII letter, in both
     `Scheme::parse_exact` and the fast path `Scheme::other_prefix`
     (refuses `://h/`, `1://h/`, `+://h/`).
   - **Authority (§3.2):** at most one `@` (never inside or after `[...]`),
     `[` only at the start of the host (index 0 or right after `@`), a
     non-empty `[...]` followed only by the end of the authority or `:port`
     (refuses `[::1]evil`, `a[b]`, `[]`, `a@b@c`).
   - **Port (§3.2.3):** ASCII digits only, in `0..=65535` (refuses `+80`,
     `abc`, `65536`).
   - **Header names:** NUL and non-token bytes refused everywhere, including
     the `const fn` constructors `HeaderName::from_static` and
     `from_static_any_case`.
   - **HTTP/1.0 and `CONNECT` without `Host`:** `server/h1.rs` still
     enforces `semantics::is_valid_scheme` and
     `semantics::is_valid_authority` (no `userinfo@`, no port `0`, no
     empty `host:`) when `Host` is absent.
2. **Keep `:authority` on `OPTIONS *` across HTTP/2 and HTTP/3.**
   An asterisk-form target (`*`) has no authority component. Copy
   `:authority` into `Host` when `Host` is absent
   (`semantics.rs::request_from_fields`), so site routing and per-site WAF
   policies do not silently fall back to the default site.
3. **Never block request dispatch on body bytes.**
   The HTTP/3 server checks for the end of a stream without waiting
   (`try_peek_eof` in `server/h3.rs`) and runs the router at once, so
   phase-1 refusals (WAF, authentication, rate limit, 404) and full-duplex
   streaming POSTs cannot be stalled by a client that holds back its first
   `DATA` frame.
4. **Meter every control-plane and stream-reset path.**
   - Rate-limit stream resets (CVE-2023-44487 Rapid Reset, MadeYouReset),
     unknown and GREASE frames on the control stream, `PING`, `SETTINGS`,
     `PRIORITY`, and tiny or empty `DATA` frames, on HTTP/2 and HTTP/3
     alike, closing with `ENHANCE_YOUR_CALM` / `H3_EXCESSIVE_LOAD`
     (`abdc949`, `6626167`).
   - Cancel in-flight handlers at once on `RST_STREAM` or QUIC
     `STOP_SENDING`, so a client cannot pile up orphaned backend work.
   - Bound the HTTP/3 server's opening of its control streams
     (`conn.open_uni()`) with `header_read_timeout`, so a peer advertising
     no unidirectional stream credit cannot pin a task forever.
   - Set explicit QUIC flow-control windows (`receive_window`,
     `stream_receive_window`, `send_window`), disable unused QUIC
     datagrams, disable 0-RTT (`max_early_data_size = 0`), and require
     address validation (retry) under load
     (`crates/wafi-core/src/http3.rs`).
5. **Prevent smuggling, credential leaks and SSRF.**
   - Refuse conflicting `Content-Length`, obs-fold, bare CR or LF, NUL, and
     the connection-specific headers HTTP/2 and HTTP/3 forbid
     (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`,
     `upgrade`, `TE` other than `trailers`).
   - Keep the client's `Connection` header visible to the WAF and strip
     hop-by-hop headers only for the upstream: `Connection: close` once hid
     the header from the WAF (finding E4).
   - Strip identity headers a client could forge (`X-Forwarded-*` from
     untrusted peers, `forward_auth` headers, RFC 9440 client-certificate
     headers) and credentials the gateway validated; mark credentials the
     gateway injects for upstreams with `HeaderValue::set_sensitive(true)`
     (kept out of HTTP/2 header compression tables); never follow
     redirects on outbound requests that carry credentials.
   - The database protocol inspectors (PostgreSQL, MySQL, Redis, SSH,
     `crates/wafi-core/src/l4_protocols.rs`) must enforce message
     synchronization barriers (no pipelined frame slips past a check) and
     normalize character sets and UTF-8 before lexing SQL; most of their
     findings were of these two kinds ([security/findings.md](findings.md) §3).

## 3. WAF body parsing, salvage, and parser differentials (`wafi-inspect`, `wafi-modsec`)

> **Policy (2026-12-30):** the salvage paths below, added for the WAFFLED
> evaluation, are a **frozen baseline**. Do **not** add new emulation of
> backend quirks or recovery parsers for malformed syntax (such as
> salvaging a template injection out of broken JSON); new malformed-body
> gaps are closed at the policy layer through `REQBODY_ERROR` (rule
> 200002) and the semantic engine over the raw body (rule 210011).

1. **Keep existing salvage strictly bounded.**
   Real frameworks (PHP, Go's `mime/multipart`, Python's `email` and
   Werkzeug, Tomcat, libxml2, tolerant JSON decoders) parse inputs that
   strict RFC parsers reject. When WaFi's strict parser records
   `REQBODY_ERROR` / `URLENCODED_ERROR`, it still extracts candidate
   arguments, files and XML nodes, within one body-wide argument budget
   (names plus values at most `max(8 × body, 64 KiB)` bytes,
   `crates/wafi-inspect/src/model/budget.rs`, finding T4) and
   `SecArgumentsLimit` (shared across all lines of an NDJSON body too).
2. **Account for backend parser differences explicitly.**
   - **Multipart (`crates/wafi-inspect/src/model/multipart.rs`):**
     - `filename` takes precedence over `filename*` for upload rules: the
       reverse once hid `shell.php` behind `filename*=utf-8''safe.jpg`
       (finding T3);
     - a trailing part left unterminated by a missing closing
       `--boundary--` is still inspected, as PHP and Go read it (finding E2);
     - RFC 2231 continuations of the boundary parameter (`boundary*0`,
       `boundary*1`, `boundary*=utf-8''...`) are assembled and tried, and
       candidate boundaries are kept in separate buckets (first, last,
       lower-case, RFC 2231, other) of at most 32 each, so a flood of decoy
       parameters cannot evict the real boundary;
     - bare CR or LF line endings, RFC 2045 comments, quoted and unquoted
       boundaries, and self-overlapping boundaries are handled.
   - **XML (`crates/wafi-inspect/src/xml.rs`, `model/request/body.rs`, `wide.rs` and `xml_salvage.rs` there):**
     - UTF-16 LE/BE bodies (with or without a byte-order mark), XML 1.1,
       leading-zero numeric entities and DTD internal subsets
       (`<!DOCTYPE ... [...]>`) set `REQBODY_ERROR` but their text is still
       read; reading stops at once on tokens invalid in an XML 1.0 DTD
       (W3C XML 1.0 §2.8, such as a bare `<element>` inside `[...]`), so an
       attack cannot hide inside a malformed declaration;
     - `>` inside processing-instruction data is refused, so HTML5 "bogus
       comments" (`<?x><q>...</q>?>`) set `REQBODY_ERROR` and go to the
       salvage path;
     - unclosed comments (`<!--`), processing instructions (`<?`) and deep
       bracket nesting are bounded, so an unclosed delimiter cannot starve
       the real elements after it.
   - **JSON and NDJSON (`crates/wafi-inspect/src/model/json.rs`, `model/request/body.rs`):**
     - salvage continues past NUL bytes, broken quotes and truncation while
       keeping literal types (`true`, `false`, `null`, numbers) and valid
       `\uXXXX` and surrogate-pair decoding;
     - one argument budget, `SecArgumentsLimit`,
       `SecRequestBodyNoFilesLimit` and the UTF-8 check are shared by all
       the lines of an NDJSON body (`parse_ndjson_body`).
3. **Keep raw-byte fidelity across internal encodings (findings T2, T9).**
   The engine keeps request bytes in an internal string form in which
   bytes `>= 0x80` that are not UTF-8 are "stand-in" code points. Run
   `@detectSQLi` / `@detectXSS` and binary transformations on the raw
   request bytes, and keep the stand-in mapping one-to-one, so no byte is
   lost or confused with another: running libinjection over the stand-ins
   let `1%a0OR%a01%3d1` pass CRS rule 942100 (verified by
   `crates/wafi-modsec/tests/it/standin_bijection.rs`).
4. **Keep the SecLang rule-file parser strict and fail-fast.**
   `crates/wafi-modsec/src/parser/` parses the operator's own rule files,
   not hostile traffic. It tracks where top-level directives begin and end
   (`Lexer::next_top_level_token`), so a stray `\` and newline between two
   directives is ignored as ModSecurity v3 ignores it (issue #128), without
   recovery for malformed quotes or heuristics against smuggled
   directives. Malformed quotes and syntax errors fail the load, also under
   `SecIgnoreRuleCompilationErrors` (test
   `fail_closed_malformed_quotes_under_ignore_errors`), while virtual
   patches submitted through the API get strict inline validation
   (`parser/inline.rs`).

## 4. Audit-log redaction invariants (`sanitiseArg`, `sanitiseMatched`)

ModSecurity's `sanitise*` actions mask chosen arguments, headers or matched
values in the audit log. Audit redaction
(`crates/wafi-modsec/src/engine/transaction/audit.rs`, `audit/redact.rs`,
`audit/structured.rs`) must **never leak a targeted secret into the audit
log**, enforced by failing closed, without keeping a second fault-tolerant
protocol parser inside the redactor.

1. **Clean bodies: mask parsed spans or strict structures in `O(N)`.**
   - Clean, unambiguous `MULTIPART` bodies reuse the value spans the
     multipart processor already parsed (`multipart_value_spans`).
   - Clean `JSON`, `XML` and `URLENCODED` request and response bodies use
     strict, bounded (`MAX_REDACT_DEPTH = 128`), length-preserving maskers
     over the raw bytes (`audit/structured.rs`).
2. **Malformed or ambiguous bodies fail closed to a whole-body `[REDACTED]`.**
   Whenever `sanitise*` targets body arguments or matched values and the
   body has `REQBODY_ERROR != 0`, a strict-parser error, duplicate or
   ambiguous `Content-Type` headers, a syntax error or a depth overflow,
   the request and response body parts of the audit record (and
   `REQUEST_BODY` / `RESPONSE_BODY` match excerpts) are replaced whole with
   `[REDACTED]`. Never add salvage parsers for malformed bodies to
   `audit/`: rounds of review that patched such parsers grew `audit.rs` to
   10,482 lines and kept finding new bypasses.
3. **Mask headers, cookies and matched values consistently.**
   Request and response headers, cookies and `sanitiseMatched` spans (with
   their `(keep_head, keep_tail)` bounds) are masked the same way in the
   native and the JSON audit-log formats.
4. **Harden log storage and serialization.**
   Escape index entries, write valid UTF-8, open log files with
   `O_NOFOLLOW` against symlink attacks, and prevent forged part headers
   and boundaries in the native format
   (`audit_index_escaping_json_utf8_sanitise_and_symlink_hardening`,
   `sanitise_covers_every_field_and_native_record_blocks_injection` in
   `crates/wafi-modsec/tests/it/audit_log.rs`).

## 5. Algorithmic complexity, stack safety, and resource bounds

Every input an attacker can size must stay **`O(N)` or `O(N log N)`** in
CPU, bounded in heap, and safe on a **2 MiB thread stack** (tokio's
default; [engineering-lessons.md](../development/engineering-lessons.md) §1.5–§1.6).

| Anti-pattern that caused a denial of service | Fix pattern used | Where, and the finding |
| --- | --- | --- |
| Malformed XML declarations or 500 comma-folded headers made audit redaction rescan its salvage `O(N^2)` | Fail closed to a whole-body `[REDACTED]` in `O(1)` on malformed or ambiguous bodies under an active `sanitise*`, instead of keeping a second salvage parser | `audit/redact.rs` |
| Semantic lexers backtracking, unclosed delimiters, XML entity expansion | Strictly increasing cursor progress in every loop iteration; bounded entity and encoding expansion | `wafi-semantic` (`surgical_dos_and_xxe_regressions`) |
| Recursion on hostile nesting (`((((...`) overflowing a 2 MiB stack | Explicit depth caps (e.g. 256) and iterative stacks, tested on a spawned 2 MiB thread | the ECMA-262 regex checker (finding T1: about 10,000 `(` aborted the process), `ecma_regex.rs`, `schema_recursion.rs` |
| JSON or XML argument names repeating a long parent key (a 54 KB body cost 9.0 s of CPU) | Charge names plus values to the argument budget (`max(8 × body, 64 KiB)`) | finding T4 (`b8e8f65`) |
| Quadratic Punycode decoding, duplicate-attribute checks, Aho-Corasick output lists | A length cap before decoding (finding T5); hashed or sorted duplicate checks; dictionary-suffix links for the multi-literal matcher's outputs | T5, `361eed4` |
| A gzip or deflate bomb decoded on the event loop | `edge.max_decompression_ratio` (by default 64 times the compressed size past 1 MiB), decoded on the compute pool | finding E3 (`2ca33ec`, `464955e`) |
| DEFLATE streams of empty blocks (megabytes of input, no output) and ZIP directory entries aliasing one data offset | A per-entry cap on input that produces no output (16 KiB, `ZERO_OUT_IN_CAP`), a global input cap, deduplication by `(data offset, method)` | `crates/wafi-inspect/src/decode.rs`, [engineering-lessons.md](../development/engineering-lessons.md) §4 |
| A per-request acceleration cache in the ZIP decoder grew to 26–52 MiB | Keep per-request decoder scratch memory at kilobyte scale; fail closed on ambiguous archives instead of emulating several unzip engines | [engineering-lessons.md](../development/engineering-lessons.md) §4, `8456822` |
| A MaxMind database whose tree nodes share children enumerated 2^32 paths | Bound the walk at 64 steps per node | finding T12 (`mmdb_crafted.rs`) |
| Slicing a `&str` at a byte offset (`&s[i..]`) inside a multi-byte character panics | Work on `&[u8]`, or use `str::get` / `is_char_boundary`, with checked or saturating arithmetic | all parsers and redactors |

## 6. LLM guardrails, semantic and API boundaries, auth, Wasm, and crypto/ACME

1. **LLM guardrails (`wafi-llm`):**
   - Normalize Unicode (NFKC and UTS #39 confusable skeletons) before
     scanning, so look-alike letters and fullwidth forms cannot hide a
     keyword.
   - Scan **across** SSE stream chunks and JSON segments with overlap
     buffers, and flush and finalize on `[DONE]` or end of stream, so a
     secret or an injection split across chunks cannot slip through.
   - Inspect the whole structured tree, including tool-call JSON arguments
     and tool results.
   - Schedule the classifier's queue with a fair share per API key, so one
     flooding key cannot starve other tenants or make the classifier fail
     open (finding E5).
2. **Authentication and JWT (`wafi-auth`):**
   - Bind each JSON Web Key to its own algorithm; always refuse
     `alg: none` and confusion between symmetric and asymmetric
     algorithms.
   - Require `exp` (bounded clock skew), `iss`, and `aud` or `scope`.
   - Compare secrets in constant time (`wafi_common::ct_eq`), count
     lockouts and rate limits per IPv6 `/64`, and strip validated
     credentials before proxying upstream.
3. **WebAssembly plugins (`wafi-wasm`):**
   - No host filesystem, environment or raw sockets; HTTP callouts only to
     upstreams the configuration names, on normalized paths that cannot
     override the authority; memory and per-callback execution caps;
     optional SHA-256 pinning of the module.
4. **TLS, mutual TLS and ACME (`wafi-core`):**
   - Always verify upstream TLS certificates; keep connections of sites
     that ask for client certificates apart (421 on an HTTP/2 connection
     reused for another host name).
   - On-demand TLS and ACME (`acme.rs`, `acme_client.rs`): domain
     allow-lists or an `ask` check on issuance and renewal, per-minute
     issuance caps, bounded caches of refusals, one-time JWS nonces (retry
     on `badNonce`), and strict checking of HTTP-01 key authorizations.
5. **Semantic and grammar engines (`wafi-semantic`, `wafi-grammar`):**
   - *A limit reports an incomplete inspection, never a finding:* hitting a
     lexer, decoder, depth or scan-window cap must surface
     `IncompleteInspection`. It must never pass silently (as
     `Engine::detect` once did for padded values) and never be reported as
     an attack. The policy layer scores and enforces it uniformly (rule
     210006 logs it and adds to the anomaly score; test file
     `crates/wafi-semantic/tests/it/budget_and_exemption_invariants.rs`;
     [engineering-lessons.md](../development/engineering-lessons.md) §5.1).
   - *Test every false-positive guard adversarially:* exemptions for
     prose or for known-benign prefixes are a primary bypass surface; each
     one ships with a regression test that puts a real attack after benign
     prose or a benign prefix (`exemption_prefixes_never_drop_a_high_finding`,
     `telemetry_soup_is_rejected_by_structure`).
   - *Single-pass lexers and bounded expansion:* the cursor advances in
     every iteration, and entity and encoding expansion is capped
     (`surgical_dos_and_xxe_regressions`).
   - *A policy fallback over per-language salvage:* malformed request
     bodies are handled by `REQBODY_ERROR != 0` → the semantic engine over
     the raw `REQUEST_BODY` (rule 210011), not by fault-tolerant recovery
     in each language's parser.
6. **API security, object-level authorization and scoped rules (`crates/wafi-core/src/api/`, `waf.rs`):**
   - *Scope every rule and exemption:* never exempt paths across all
     sites. The LLM API's relaxed CRS settings once matched
     `/v1/chat/completions` on every site, so a proxied site serving that
     path lost the injection rules on its JSON bodies (finding E11); they
     now apply only to the scopes whose handler is the LLM API
     ([engineering-lessons.md](../development/engineering-lessons.md) §5.2). Likewise,
     inspect transports that are dangerous by default, such as WebSocket
     binary messages (finding E9: an attack sent with the binary opcode
     reached the upstream unjudged).
   - *Key BOLA and rate-limit state on the scope and the verified
     principal:* never key an ownership check on unverified client headers
     or unnormalized paths
     (`unverified_principal_verdict_does_not_depend_on_the_query`). Never
     let a deviation in `detect` mode end evaluation before the checks in
     `block` mode run: appending `?extra=1` once skipped every check after
     the query validation ([engineering-lessons.md](../development/engineering-lessons.md) §1.7).
     Cap the names and values projected out of GraphQL and gRPC requests
     for the WAF (`max(8 × request, 64 KiB)`; finding E10).

## 7. Security review checklist for new code

Run through this checklist before merging any change to a parser, protocol
driver, codec, redactor or policy engine:

- [ ] **Trust boundary and fail-closed:** Is this live untrusted input
      (not operator configuration or unwired code)? Could a strict refusal,
      a policy rule (`REQBODY_ERROR` / rule 210011) or whole-body redaction
      solve it instead of new salvage or emulation of a backend's parser?
- [ ] **Complexity budget:** Does the production file stay at or under
      2,000 lines, and does the fix add at most 300 production lines (tests
      excluded)? If not, stop for an architecture review before patching.
- [ ] **Scoped by default, and tests for false-positive guards:** Are new
      rules and exemptions scoped to the resolved site or route (never
      global path allow-lists)? Does every false-positive guard or prose
      exemption have a test that wraps an attack in benign text?
- [ ] **Incomplete inspections propagate:** Do budget, depth and window
      caps report `IncompleteInspection` to the policy layer (neither a
      silent clean nor a made-up finding)?
- [ ] **Bug-class sweep:** Did you check every sibling protocol (HTTP/1.1,
      /2, /3), encoding (UTF-8, UTF-16, percent, RFC 2231, entities) and
      path (strict, salvage, audit redaction, streaming)?
- [ ] **One canonical parse:** Do routing, the WAF's per-scope settings,
      HTTP validation and audit redaction call the same helper?
- [ ] **Boundary tests:** Did you test `limit - 1`, `limit` and
      `limit + 1` for sizes, counts, depth, timeouts and token buckets?
- [ ] **Linear complexity:** Does twice the hostile input (e.g. 500 folded
      headers, 10,000 unclosed delimiters) take about twice the time
      (`O(N)`, under 2 s in a debug build)?
- [ ] **Stack safety:** Did you test the maximum nesting on a 2 MiB thread?
- [ ] **Fail-closed and error ordering:** Does the refusal happen cleanly,
      without panics or out-of-bounds slices, and without overriding the
      operator's rules before phase 2?
- [ ] **No detection regression:** Does the OWASP CRS corpus pass
      **5463/5463**, do the ModSecurity `ext_*` suites stay within their
      `.known` ratchets, and does `scripts/test/security-audit-tests.sh` pass?
- [ ] **Regression test shipped:** Is there a focused test that fails
      without the fix and covers its adversarial edge cases?

## 8. Security test suites and test-case catalog

All security-invariant, adversarial-matrix, differential and conformance
tests run from the repository root:

```bash
# 1. The cross-crate security audit suite (11 crate groups)
./scripts/security-audit-tests.sh

# 2. The same plus every pinned external conformance suite
scripts/test/testdata/fetch.sh
WAFI_TEST_DATA=~/wafi-work/testdata ./scripts/security-audit-tests.sh --with-ext

# 3. The OWASP CRS 4.32.0 regression corpus (exact 5463/5463 gate)
./scripts/crs-conformance.sh

# 4. Differential tests against the replaced crates (http, hyper, ...)
(cd tools/compare && cargo test --release)

# 5. The portable (no run-time SIMD) path, and cargo-fuzz
WAFI_SIMD=portable cargo test --profile gate -p <crate>
fuzz/run.sh 60
```

### Test-case catalog by security domain

| Domain | Crate | Test target(s) | Key invariants and regression cases |
| --- | --- | --- | --- |
| HTTP types and RFC 3986 validation | `wafi-http-types` | `uri_differential`, `header_diff`, `msg_differential` | 250k+ differential cases against `http` 1.x; strict scheme, authority and port refusals (`[::1]evil`, `1://h/`, `host:+80`, `host:65536`); NUL refused by `HeaderName::from_static` |
| HTTP/1.1, /2, /3 framing and denial of service | `wafi-http` | `h1_security`, `h2_server_security`, `h2_client`, `h3_server`, `cross_version`, `router_security`, `client`, `h2_data_queues`, `router_catch_all`, `h1_response_framing`, `h3_response_framing`, `h2_response_framing` (wafi-gateway) | Request smuggling; `Host` equal to `:authority`; HTTP/1.0 and `CONNECT` target validation (`rejects_malformed_http10_absolute_form_and_connect_targets`); `OPTIONS *` keeping its authority (`options_asterisk_preserves_authority_in_host`); HTTP/2 and HTTP/3 Rapid Reset and control floods (`rapid_reset_and_control_flood_close_with_excessive_load`); DATA queued for a handler that does not read capped per stream and per connection (`h2_data_queues`); responses that break their own framing (a body longer or shorter than its Content-Length, a failing body) cut or reset, never desynchronising the connection, with connection-specific fields and framing trailers dropped (`h1_response_framing`, `h2_response_framing`, `h3_response_framing`); catch-all routes refusing every spelling of `..`, encoded separators, NUL and broken percent-encoding (`router_catch_all`); `STOP_SENDING` cancellation (`stop_sending_cancels_inflight_handler`); the HTTP/3 control-stream open timeout (`control_stream_open_timeout_closes_stalled_client`); non-blocking HTTP/3 streaming POST (`streaming_post_dispatches_without_blocking_on_first_chunk`); path traversal |
| WAF body parsing, SecLang and malformed-body salvage | `wafi-modsec`, `wafi-inspect` | `ir`, `graphql_lexer` (wafi-inspect), `crs_request_bodies`, `hostile_bodies`, `security_invariants`, `wafi_extensions`, `persistent_collections` | The frozen WAFFLED salvage (`waffled_malformed_bodies_are_refused_and_salvaged_for_crs`, `malformed_body_salvage_is_linear_and_stack_safe`); the raw-body semantic fallback (rule 210011); the strict fail-fast SecLang parser (`strict_lexer_variable_xpath_regex_and_comment_invariants`, `fail_closed_malformed_quotes_under_ignore_errors`, `lexer_and_parser_linear_dos_bounds`); stray backslashes between directives as v3 reads them (`stray_backslashes_are_ignored`); the stand-in bijection; every spelling of a GraphQL string (escapes, block strings, nested values) projected decoded for the WAF |
| Audit-log redaction and denial of service | `wafi-modsec` | `audit_log`, `audit_response_redaction` | Masking of clean multipart, JSON, XML and URL-encoded bodies; fail-closed whole-body `[REDACTED]` on malformed or Content-Type-ambiguous bodies (`audit/redact.rs`); linear-time adversarial cases (`redaction_keeps_offsets_with_empty_args_and_doctype_subsets_linearly`); `O_NOFOLLOW` and native-format injection; the response side: matched values in every body type and `\u`-escaped, sanitised response headers, and whole-body redaction of malformed or ambiguous response bodies |
| Semantic and grammar detection | `wafi-semantic`, `wafi-grammar` | `budget_and_exemption_invariants`, `robustness`, `linearity`, `response`, `declarative` (wafi-semantic), `engine` (wafi-grammar) | No silent clean from padding (`padding_never_turns_a_finding_into_a_silent_clean`); false-positive guards that cannot drop an attack (`exemption_prefixes_never_drop_a_high_finding`); linear lexers and XXE bounds (`surgical_dos_and_xxe_regressions`); response leak scanning; invariants of the declarative lexer automata |
| Core proxy, API and BOLA, routing, SSRF, protocols | `wafi-core` | `security_invariants`, `api_security`, `dns_validation`, `json_limits`, `mmdb_crafted`, `redis_limits`, `schema_recursion`, `operational_hardening`, `mysql_policy`, `postgres_policy`, `redis_policy`, `http_redirect`, `zstd_frames`, `api_auth_schemes`, `api_contract_responses`, unit tests in `sites`, `waf`, `waf_tuning`, `acme` | WAF presets chosen by scope (`waf::tests::scope_presets_keep_crs_initialization_prepared`, `llm_relaxation_acts_on_llm_scopes_alone`); BOLA, mass assignment, OpenAPI contract and principal binding (`api_security.rs`); every security scheme type and their AND/OR combinations against wrong-kind, empty and look-alike credentials (`api_auth_schemes.rs`); response status, Content-Type and `writeOnly` leaks in JSON and NDJSON, array parameters in every style, and the learned contract exporting names, never values (`api_contract_responses.rs`); the decompression ratio cap; hand-made zstd frames (legacy formats, truncated or overlong headers, oversized blocks, floods of empty blocks, tiny or skippable frames) refused quickly (`zstd_frames`); SQL, PostgreSQL, MySQL and Redis protocol barriers against evasion (MySQL: unsafe character sets, native TLS upgrades, database switches, pipelining before login, administrative opcodes, blocked statements in other spellings; PostgreSQL: startup parameters that turn protections off, read-write statements in other spellings, the extended-query protocol; Redis: blocked commands in other cases, inline with quotes and `\x` escapes, split or queued in a transaction, malformed RESP, writes and scripts under `read_only`, and scripts and code loading refused when `blocked_commands` is set unless `allow_scripts`); SSRF and DNS validation; the HTTP-to-HTTPS redirect taking only a plain host name from `Host` (`http_redirect`); X.509 fuzzing; the MMDB walk cap; ACME JWS and HTTP-01 issuance (`acme::issuance_tests`) |
| Common codecs, Unicode, regex, archives | `wafi-common` | `security_invariants`, `limits`, unit tests in `ecma_regex` | Recursion on a 2 MiB stack (`deep_nesting_is_refused_not_a_stack_overflow`); tar/PAX path traversal; linear Punycode and IDNA; S3-FIFO cache bounds; YAML, regex and codec limits |
| Auth and credential hygiene | `wafi-auth` | `security_invariants`, `oauth_tokens`, `credentials`, `admin_signin`, `module` | JWT algorithm and claim enforcement; malformed, forged and algorithm-confused tokens against a fake identity provider; `exp`/`nbf` skew boundaries; at most one key fetch per cooldown for unknown key IDs; discovery documents that cannot redirect key lookups; strict introspection answers; a differential matrix of `strip_credentials`; per-/64 lockout; the keys file's reload (a broken file keeps the keys, a deleted one revokes them); the console sign-in against forged, stale or cross-purpose cookies and ID tokens without a role; the `keys` command and the reload route; SSRF and configuration validation |
| LLM guardrails and classifier | `wafi-llm`, `wafi-classifier` | `guard_invariants`, `request_limits`, `sse_stream`, `request_guard_positions`, `response_guard_shapes`, `node_table` (wafi-llm), `safetensors_crafted`, `tokenizer_limits` (wafi-classifier) | Cross-chunk SSE and NFKC/UTS #39 split-payload detection; tool-call JSON scanning; a secret, personal data or an injection in every place of a request or a completion (keys, values, split, escaped); per-key fair-share throttling; node tables with an unsafe backend refused whole; request bounds at `limit - 1`, `limit`, `limit + 1`; quotas where refused requests use none; stream output independent of chunking and linear in time; crafted safetensors files and tokenizer resource caps |
| Proxy-Wasm sandbox | `wafi-wasm` | `plugins` | Filesystem, environment and socket isolation; named-upstream path confinement; memory and fuel caps; recovery from traps |
| End-to-end gateway | `wafi-gateway` | `security`, `scopes`, `edge_security`, `admin_auth`, `upstream_auth`, `crs_update`, `llm_guard`, `api_response_inspection`, `grpc_framing`, `admin_contract`, `websocket_hostile`, `admin_xdp_feeds` | Edge limits through the full stack; API response inspection that refuses what it cannot read (oversized, compressed, corrupt, malformed or cut-short bodies) instead of passing personal data on; hostile gRPC framing refused before the upstream, also as messages stream; compressed WebSocket messages (attacks, bombs, corrupt or non-UTF-8 data) refused with their close codes and the extension never offered upstream; the XDP guard's admin feeds (`ip_sets`, `geo_networks`) for the admin only; OpenAPI contracts uploaded through the admin API (oversized, alias bombs, deep nesting, not OpenAPI) refused with the contract in force kept; scope and route agreement for every path spelling (`scopes.rs`); authentication; mutual TLS; CRS hot update; upstream token injection; LLM guardrails |

`scripts/test/security-audit-tests.sh` runs twelve groups of these targets,
one per crate (the semantic and grammar engines share one; each group's
targets are listed in the script), among them `wafi-inspect`'s `ir` suite
(the body processors' salvage, budgets and decoding), which the table
counts under WAF body parsing. The semantic and grammar suites run
optimised (the `gate` profile), because their linearity checks bound time. The unit tests
named in the table run with their crate's tests
(`cargo test --profile gate -p <crate>`).
