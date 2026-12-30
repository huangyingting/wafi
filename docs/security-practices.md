# Security practices: rules and test invariants from WaFi's security audits

The security rules WaFi is built and reviewed by, each tied to the defect
class and regression test that taught it. They come from 35 iterative
security-review passes, the WAFFLED parsing-discrepancy evaluation (#126),
official conformance suites, differential testing, and fuzzing.

Companion documents:
- [security-model.md](security-model.md): gateway threat model and active controls.
- [security-findings.md](security-findings.md): full findings register and
  audit-pass log.
- [engineering-lessons.md](engineering-lessons.md): workflow, differential
  testing, and multi-machine branch rules.
- [performance-practices.md](performance-practices.md): speed counterpart to
  this page.
- [testing.md](testing.md): conformance suites, fuzzing, and verification
  gates.

## 1. Core security invariants

1. **Fix the whole bug class, not one call site (AGENTS.md §2).**
   When a bug appears in one parser, protocol, or redactor, sweep every
   sibling path before closing the fix:
   - HTTP/1.1, HTTP/2, and HTTP/3 together (`wafi-http/src/semantics.rs`,
     `limits.rs`, `tests/cross_version.rs`);
   - raw, decoded, wide UTF-16 LE/BE, and error-salvage paths in body
     processors and audit redactors (`wafi-modsec`);
   - request and response, buffered and streaming, input and output paths
     (`wafi-llm`, `wafi-core`).
2. **One canonical implementation across every security boundary.**
   Routing, WAF site presets, HTTP framing, and audit redaction must never
   re-implement host, authority, or media-type parsing independently.
   - Per-site and per-route protection is chosen by the `ScopeKey` the
     router resolved (`wafi-core/src/scope.rs`, #175): the WAF's presets,
     modes, deep inspection and LLM protection never match the host or path
     again, so a malformed port (`host:`, `host:x`), an encoded or dotted
     path, or a path parameter cannot route to one site or route while
     applying another's policy (Pass-29, Pass-35; earlier the WAF's presets
     shared `sites.rs::strip_authority_host_port_bytes` with routing).
   - `wafi-http/src/semantics.rs` and `wafi-http/src/limits.rs` are shared by
     `server/{h1,h2,h3}.rs` so every HTTP version accepts and refuses the same
     requests.
   - A request's site and route are resolved once, by the edge guard before
     WAF phase 1 (`Site::resolve`, the path normalized as upstreams get it);
     the request carries the result (`ScopeKey`, `RouteMatch`) to the WAF,
     API protection, authentication, the handler and the upstream, which
     never match the path again (#175). `wafi-gateway/tests/scopes.rs`
     asserts the scope equals the serving route for `..;`, `%2e%2e`, `%2f`,
     case, trailing slash, `//`, `/./`, `;params`, overlong UTF-8 and prefix
     boundaries, and that a route's WAF profile, exclusion, API contract and
     LLM guard hold for every spelling the route serves.
   - Compare a request path with a site's configured paths through the
     site's `PathCase` (`wafi-core/src/paths.rs`, `path_case` in
     gateway.toml): where upstreams ignore case, a comparison that does not
     fold case lets `/Admin/` reach `/admin/` under weaker protection (route
     prefixes, rewrites/redirects, policy `path` conditions, rate-limit keys
     by path, behaviour detectors). Allow-lists that exempt paths from
     protection stay exact: their misses only ask for more.
   - Match media types by prefix/essence case-insensitively everywhere
     (`media_type_essence`), never exact string equality on `Content-Type`
     (`engineering-lessons.md` §1.4).
3. **Fail closed without discarding security context.**
   - A malformed `MULTIPART`, `JSON`, `XML`, or `URLENCODED` request body must
     set `REQBODY_ERROR` / `URLENCODED_ERROR`. Existing #126 WAFFLED salvage
     stays as a frozen baseline; **do not** add new salvage state machines or
     emulate backend parser quirks—handle malformed bodies at the policy layer
     via rule `200002` (reject on `REQBODY_ERROR`) and rule `210011` (inspect
     raw `REQUEST_BODY` across all semantic languages when `REQBODY_ERROR != 0`).
   - An overloaded prompt-injection classifier throttles rather than passing
     prompts unchecked (`E5`), and `forward_auth` errors return 503.
   - A fail-closed engine backstop runs **after** operator rules so rules like
     `200002` retain control over the status code (`E1`,
     `engineering-lessons.md` §3.9).
4. **The direction of a parser difference matters.**
   On the untrusted request path, accepting what the reference or RFC refuses
   is a security bug and must be fixed. Refusing what the reference accepts
   (fail-closed tightening) is kept only with a written reason in
   `tools/compare/README.md` or a `.known` ratchet. Operator-authored rule
   files keep ModSecurity v3 compatibility while API-submitted virtual patches
   stay strict (`engineering-lessons.md` §1.2–§1.3).
5. **Weigh security return against complexity and industry practice (`AGENTS.md` §2).**
   Focus reviews on live request-path code and realistic threat models. When
   emulating multiple incompatible downstream parsers stops converging or
   inflates per-request code/memory (`engineering-lessons.md` §4, #172), keep
   a small, strict, bounded parser and fail closed (flag or block structurally
   ambiguous input at the policy layer) instead of chasing synthetic polyglot
   micro-edges.
6. **Trust-boundary tiering and complexity budget (`AGENTS.md` §2).**
   - *Trust boundaries:* adversarial audits target live untrusted network
     inputs, auth/BOLA/tenant boundaries, and DoS surfaces. Trusted operator
     config parsers (`wafi-modsec/src/parser/`) fail fast on malformed syntax
     rather than adding error-recovery or "lexer smuggling" heuristics;
     offline/unwired code is out of scope.
   - *No second parsers in redactors:* audit redaction (`audit.rs`) must never
     add independent protocol parsers. Mask parsed spans on clean bodies, and
     fail closed (whole-body `[REDACTED]` or truncation) on malformed or
     ambiguous bodies.
   - *Complexity budget:* if a production source file exceeds **2,000 lines**,
     or a single security fix adds **> +300 production lines** (excluding
     tests), stop patching and perform an architecture review first—replace
     emulation with a policy/fail-closed rule or simplify the module before
     adding logic. Cap automated audit→fix loops at **2 rounds** per module.

## 2. HTTP and protocol boundaries (`wafi-http`, `wafi-http-types`, `wafi-core`)

1. **Validate URI syntax strictly at the type layer and at every server entry.**
   `wafi-http-types` enforces stricter RFC 3986 rules than `http 1.x` so
   downstream routers, WAF rules, and outbound proxies cannot disagree on the
   target (Pass-35 Alerts #12–#13):
   - **Scheme (§3.1):** non-empty, leading ASCII `ALPHA` in both
     `Scheme::parse_exact` and the fast-path `Scheme::other_prefix` (rejects
     `://h/`, `1://h/`, `+://h/`).
   - **Authority (§3.2):** at most one `@` (never inside or after `[...]`),
     `[` only at host start (index 0 or immediately after `@`), non-empty
     `[...]` followed only by end-of-authority or `:port` (rejects
     `[::1]evil`, `a[b]`, `[]`, `a@b@c`).
   - **Port (§3.2.3):** ASCII digits only in `0..=65535` (rejects `+80`,
     `abc`, `65536`).
   - **Header names:** reject NUL and non-token bytes everywhere, including
     `const fn HeaderName::from_static` and `from_static_any_case`.
   - **HTTP/1.0 and `CONNECT` without `Host`:** `server/h1.rs` must still
     enforce `semantics::is_valid_scheme` and `semantics::is_valid_authority`
     (forbidding `userinfo@`, port `0`, and empty `host:`) even when `Host` is
     absent.
2. **Preserve `:authority` on `OPTIONS *` across HTTP/2 and HTTP/3.**
   An asterisk-form `Uri` (`*`) cannot hold an authority component. Copy
   `:authority` into `Host` when `Host` is absent
   (`wafi-http/src/semantics.rs::request_from_fields`, Pass-35 Alert #11) so
   site routing and per-site WAF policies do not silently fall back to the
   default site.
3. **Never block request dispatch on body bytes.**
   HTTP/3 request handlers must check stream EOF non-blockingly
   (`Reader::try_peek_eof`) and invoke the router immediately so phase-1
   rejections (WAF, auth, rate-limit, 404) and full-duplex streaming POSTs
   cannot be stalled by a client holding back the first `DATA` frame (Pass-35
   Alert #10).
4. **Meter every control-plane and stream-reset path.**
   - Apply token-bucket rate limits on stream resets (CVE-2023-44487 Rapid
     Reset / MadeYouReset), control-stream unknown/GREASE frames, `PING`,
     `SETTINGS`, `PRIORITY`, and tiny/empty `DATA` frames across HTTP/2 and
     HTTP/3, closing with `ENHANCE_YOUR_CALM` / `H3_EXCESSIVE_LOAD`
     (`abdc949`, Pass-35 Alert #9).
   - Cancel in-flight handlers immediately on `RST_STREAM` or QUIC
     `STOP_SENDING` so a client cannot pile up orphaned backend work (Pass-35
     Alert #9).
   - Bound startup control-stream opens (`conn.open_uni()` in HTTP/3) with
     `header_read_timeout` so a peer advertising 0 unidirectional stream
     credit cannot pin tasks forever (Pass-35 Alert #7).
   - Set explicit QUIC flow-control windows (`receive_window`,
     `stream_receive_window`, `send_window`), disable unused QUIC datagrams,
     disable 0-RTT (`max_early_data_size = 0`), and enforce address retry
     under load (`crates/wafi-core/src/http3.rs`, Pass-35 Alert #8).
5. **Prevent smuggling, credential leaks, and SSRF.**
   - Reject conflicting `Content-Length`, obs-fold, bare CR/LF, NUL, and H2/H3
     connection-specific headers (`connection`, `keep-alive`,
     `proxy-connection`, `transfer-encoding`, `upgrade`, `TE != trailers`).
   - Preserve the client's `Connection` header for the WAF before stripping
     hop-by-hop headers for the upstream (`E4`).
   - Strip client identity headers (`X-Forwarded-*` from untrusted peers,
     `forward_auth` headers, RFC 9440 mTLS headers) and validated auth
     credentials; mark injected upstream credentials with
     `HeaderValue::set_sensitive(true)`; never follow redirects on
     credential-bearing outbound requests.
   - L4.5 protocol inspectors (PostgreSQL, MySQL, Redis, SSH) must enforce
     message sync barriers and normalize charsets/UTF-8 before SQL lexing
     (Pass-2..14).

## 3. WAF body parsing, salvage, and parser differentials (`wafi-inspect`, `wafi-modsec`)

> **Policy update (2026-12-30):** The #126 WAFFLED salvage paths below are a
> **frozen baseline**. Do **not** add new backend-quirk emulation or
> malformed-syntax recovery parsers (such as template-in-JSON salvage); new
> malformed-body gaps are handled fail-closed at the policy layer via
> `REQBODY_ERROR` (`200002`) and full-language raw-body semantic inspection
> (`210011`).

1. **Keep existing salvage strictly bounded (#126 WAFFLED).**
   Real frameworks (PHP, Go `mime/multipart`, Python `email`/Werkzeug, Tomcat,
   libxml2, tolerant JSON decoders) parse inputs that strict RFC parsers
   reject. When WaFi's strict parser records `REQBODY_ERROR` /
   `URLENCODED_ERROR`, it must still extract candidate arguments/files/XML
   nodes within a body-wide `ArgumentBudget` (`max(8 * body, 64 KiB)`, `T4`)
   and `SecArgumentsLimit` (shared across all lines in `NDJSON` too).
2. **Account for backend parser differentials explicitly.**
   - **Multipart (`wafi-inspect/src/model/multipart.rs`):**
     - `filename` takes precedence over `filename*` for upload rules (`T3`);
     - inspect unterminated trailing parts when the closing `--boundary--` is
       missing (`E2`);
     - salvage RFC 2231 continuations (`boundary*0`, `boundary*1`,
       `boundary*=utf-8''...`) and prioritize RFC 2231 assembly **ahead** of
       per-header decoy slots under `MAX_PROBES = 64` so 20+ decoy headers
       cannot evict the real boundary (Pass-35 Alert #5);
     - support bare CR/LF line endings, CFWS comments, quoted/unquoted
       boundaries, and self-overlapping boundaries (Pass-25..33).
   - **XML (`wafi-inspect/src/xml.rs`, `wafi-inspect/src/model/request.rs`):**
     - handle UTF-16 LE/BE wide bodies (with or without BOM), XML 1.1,
       leading-zero numeric entities, and DTD internal subsets (`<!DOCTYPE ...
       [...]>`), while bailing out immediately when invalid W3C XML 1.0 §2.8
       tokens (e.g., bare `<element>` inside `[...]`) appear so attacks cannot
       hide inside a malformed declaration (Pass-30..35 Alerts #1–#3);
     - refuse `>` inside PI data so HTML5 bogus comments (`<?x><q>...</q>?>`)
       set `REQBODY_ERROR` and route to lenient salvage (#139, Pass-35);
     - bound malformed comments (`<!--`), PIs (`<?`), and deep bracket nesting
       so unclosed delimiters cannot starve subsequent real elements.
   - **JSON & NDJSON (`wafi-inspect/src/model/json.rs`, `model/request.rs`):**
     - salvage past NUL bytes, broken quotes, and trailing truncation while
       preserving literal types (`true`, `false`, `null`, numbers) and valid
       `\uXXXX` / surrogate decoding (Pass-34..35 Alert #6);
     - enforce one shared `ArgumentBudget`, `SecArgumentsLimit`,
       `SecRequestBodyNoFilesLimit`, and UTF-8 charset check across all NDJSON
       lines (`parse_ndjson_body`).
3. **Keep raw-byte fidelity across internal encodings (`T2`, `T9`).**
   Run `@detectSQLi` / `@detectXSS` and binary transformations directly on the
   raw request bytes, and maintain a strict 1-to-1 bijection for stand-in
   code points so bytes `>= 0x80` are never lost or conflated (verified by
   `standin_bijection.rs`).
4. **Keep SecLang parsing strict and fail-fast on operator configs (#128).**
   `wafi-modsec/src/parser/` parses trusted operator rule files, not hostile
   network traffic: track top-level directive boundaries
   (`Lexer::next_top_level_token`) so stray `\` + newline between top-level
   directives keeps ModSecurity v3 compatibility (#128) without adding
   malformed-quote recovery or smuggling heuristics. Malformed quotes and
   syntax errors fail fast (including under `ignore_errors`,
   `fail_closed_malformed_quotes_under_ignore_errors`), while API-submitted
   virtual patches enforce strict inline validation (`parser/inline.rs`).

## 4. Audit-log redaction invariants (`sanitiseArg`, `sanitiseMatched`)

Audit redaction (`crates/wafi-modsec/src/engine/transaction/audit.rs`,
`audit/redact.rs`, `audit/structured.rs`) must **never leak a targeted secret
into the audit log**—enforced **fail-closed**, without maintaining a second
fault-tolerant protocol parser inside `audit.rs`.

1. **Clean bodies mask parsed spans or strict structures in `O(N)`.**
   - Clean, unambiguous `MULTIPART` bodies reuse `RequestData`'s already-parsed
     `multipart_value_spans`.
   - Clean `JSON`, `XML`, and `URLENCODED` request/response bodies use strict,
     bounded (`MAX_REDACT_DEPTH = 128`), length-preserving raw-byte maskers
     (`audit/structured.rs`).
2. **Malformed or ambiguous bodies fail closed to whole-body `[REDACTED]`.**
   Whenever `sanitise*` targets body arguments or matched values and the body
   has `REQBODY_ERROR != 0`, strict-parser errors, duplicate/ambiguous
   `Content-Type` headers, syntax errors, or depth overflow, Part C / Part E
   (and `REQUEST_BODY` / `RESPONSE_BODY` match excerpts) are replaced whole
   with `[REDACTED]`. Never add malformed-body salvage parsers to `audit/`.
3. **Consistent header, cookie, and matched-value masking.**
   Request/response headers, cookies, and `sanitiseMatched` spans (with
   `(keep_head, keep_tail)` bounds) are masked consistently across both native
   and JSON audit-log formats.
4. **Harden log storage and serialization.**
   Escape index entries, validate UTF-8, open log files with `O_NOFOLLOW`
   against symlink attacks, and prevent native audit-log boundary/part-header
   injection (`audit_index_escaping_json_utf8_sanitise_and_symlink_hardening`,
   `audit_pass2_sanitise_completeness_and_native_injection_hardening`).

## 5. Algorithmic complexity, stack safety, and resource bounds

Every input an attacker can size must stay strictly **`O(N)` or
`O(N log N)`** in CPU, bounded in heap, and safe on a **2 MiB tokio thread
stack** (`engineering-lessons.md` §1.5–§1.6).

| Anti-pattern that caused a DoS | Fix pattern used in WaFi | Reference |
| --- | --- | --- |
| Malformed XML declarations or 500-way comma-folded headers triggering `O(N^2)` salvage rescans in audit redaction | Fail closed to whole-body `[REDACTED]` in `O(1)` on malformed/ambiguous bodies under active `sanitise*` instead of maintaining a second salvage parser | `audit/redact.rs` (`P7-10`, P1) |
| Semantic lexer backtracking, unclosed delimiters, or XML/XXE entity expansion blowup | Strictly monotonic cursor progress per loop iteration plus bounded entity/encoding expansion caps | `wafi-semantic` (`surgical_dos_and_xxe_regressions`) |
| Nested recursion on hostile syntax (`((((...`) overflowing a 2 MiB stack | Explicit depth caps (e.g., 256) and iterative stacks, tested on a 2 MiB spawned thread | `T1`, `ecma_regex.rs`, `schema_recursion.rs` |
| Repeated key/path expansion in JSON/XML (`54 KB` -> 9.0 s CPU) | Charge names + values to `ArgumentBudget` (`max(8 * body, 64 KiB)`) | `T4` (`b8e8f65`) |
| Quadratic Punycode / duplicate-attribute / Aho-Corasick output blowup | Upfront length cap before decode (`T5`), hashed/sorted duplicate checks, dictionary-suffix links (`361eed4`) | `T5`, `361eed4` |
| Gzip/deflate decompression bomb on the event loop | `edge.max_decompression_ratio` (default 64× past 1 MiB) decoded on the WAF worker pool | `E3` (`2ca33ec`, `464955e`) |
| Zero-output DEFLATE bomb (empty stored/fixed/dynamic blocks) and aliased ZIP CD entries | Per-entry `ZERO_OUT_IN_CAP` (16 KiB) + global input cap + `(data_at, method)` deduplication + dynamic water-fill fair share | `wafi-inspect/src/decode.rs`, `engineering-lessons.md` §4 (#172) |
| Per-request heuristic jump-table/skip-map cache growing to 26–52 MiB (`LfhZ64Cache`) | Keep per-request decoder scratch memory at KB scale; fail closed on ambiguous polyglot archives instead of multi-engine emulation | `engineering-lessons.md` §4, `8456822` (#172) |
| Cyclic/DAG MMDB node graph enumerating `2^32` paths | Bound per-node walk depth (64 steps) | `T12` (`mmdb_crafted.rs`) |
| Unvalidated UTF-8 slicing (`&s[i..]`) on untrusted bytes | Operate on `&[u8]` or use `str::get` / `is_char_boundary` + checked/saturating arithmetic | All parsers & redactors |

## 6. LLM guardrails, semantic/API boundaries, auth, Wasm, and crypto/ACME

1. **LLM guardrails (`wafi-llm`):**
   - Normalize Unicode (NFKC + UTS #39 confusable skeletons) before scanning.
   - Scan **across** SSE stream chunks and JSON segments with overlap buffers
     and flush/finalize on `[DONE]` or EOF so secrets/injections split across
     chunk boundaries cannot leak (Pass-8..22).
   - Inspect the full structured tree, including tool-call JSON arguments and
     tool results.
   - Enforce per-key fair-share scheduling on the classifier queue so one
     flooding key cannot starve or fail-open other tenants (`E5`).
2. **Authentication & JWT (`wafi-auth`):**
   - Bind each JWK to its explicit algorithm; unconditionally refuse `alg:
     none` and symmetric/asymmetric algorithm confusion.
   - Require `exp` (bounded skew), `iss`, and `aud` or `scope`.
   - Compare secrets in constant time (`wafi_common::ct_eq`), count lockouts
     and rate limits per IPv6 `/64`, and strip validated credentials before
     proxying upstream.
3. **WebAssembly plugins (`wafi-wasm`):**
   - Zero host filesystem, environment, or raw-socket capabilities; HTTP
     callout targets restricted to configured named upstreams with normalized
     paths preventing authority override; enforce memory and per-callback
     execution caps and optional SHA-256 module pinning.
4. **TLS, mTLS, and ACME (`wafi-core`):**
   - Always verify upstream TLS certificates; isolate per-site mTLS client-CA
     connections (return 421 on coalesced connections for other hostnames).
   - On-demand TLS / ACME (`acme.rs`, `acme_client.rs`): enforce domain
     allow-lists / `ask` checks on issuance and renewal, per-minute issuance
     caps, bounded refusal caches, one-time JWS nonces (`badNonce` retry),
     and strict HTTP-01 key-authorization verification.
5. **Semantic & grammar engines (`wafi-semantic`, `wafi-grammar`):**
   - *Limits report `IncompleteInspection`, never findings:* hitting a lexer,
     decoder, depth, or scan-window cap must surface `IncompleteInspection`
     (never silently pass via `Engine::detect`, and never fabricate an attack
     finding); score and enforce uniformly at the policy layer (e.g., rule
     `210006`, `p0_invariants.rs`, #158, `engineering-lessons.md` §5.1).
   - *Adversarially test every FP guard:* prose/prefix exemptions are a
     primary bypass surface; every FP guard must ship with a regression test
     embedding a real attack payload after benign prose/prefixes
     (`exemption_prefixes_never_drop_a_high_finding`,
     `telemetry_soup_is_rejected_by_structure`, #159).
   - *Single-pass lexers & bounded expansion:* guarantee strictly monotonic
     cursor advancement and cap entity/encoding expansion (`surgical_dos_and_xxe_regressions`).
   - *Policy fallback over per-language salvage:* handle malformed request
     bodies through `REQBODY_ERROR != 0` → raw `REQUEST_BODY @detectSemantic`
     (rule `210011`) rather than fault-tolerant recovery in each language parser.
6. **API security, BOLA & scoped-by-default rules (`wafi-core/src/api/`, `waf.rs`):**
   - *Scope every rule and exemption by default:* never exempt paths globally
     across sites (LLM `/v1/chat/completions` exclusions apply only to LLM
     sites, `E11`, `engineering-lessons.md` §5.2), and inspect
     default-dangerous transports such as WebSocket binary frames (`E9`).
   - *Bind BOLA & rate-limit state to canonical `(scope, verified principal)`:*
     never key ownership checks on unverified client headers or unnormalized
     paths (`unverified_principal_verdict_does_not_depend_on_the_query`),
     never short-circuit downstream `block` checks on `detect`-only deviations
     (`engineering-lessons.md` §1.7), and cap projected GraphQL/gRPC names and
     values (`max(8 * request, 64 KiB)`, `E10`).

## 7. Security review checklist for new code

Run through this checklist before merging any change to a parser, protocol
driver, codec, redactor, or policy engine:

- [ ] **Trust boundary & fail-closed:** Is this live untrusted input (not an
      operator config or unwired code)? Can a strict rejection, policy rule
      (`REQBODY_ERROR` / `210011`), or whole-body redaction solve it instead
      of adding salvage or backend-parser emulation?
- [ ] **Complexity budget:** Does the target production file stay ≤ 2,000
      lines and this fix add ≤ +300 production lines (excluding tests)? If
      not, stop for an architecture review before patching.
- [ ] **Scoped-by-default & FP-guard tests:** Are new rules/exemptions scoped
      to the resolved site/route (never global path allow-lists), and does
      every FP guard / prose exemption have a test wrapping an attack payload
      behind benign text?
- [ ] **IncompleteInspection propagation:** Do budget/depth/window caps report
      `IncompleteInspection` to the policy layer (neither silent clean nor
      synthetic attack findings)?
- [ ] **Bug-class sweep:** checked every sibling protocol (H1/H2/H3),
      encoding (UTF-8 / UTF-16 / percent / RFC 2231 / entity), and path
      (strict / salvage / audit redaction / streaming)?
- [ ] **Canonicalization parity:** do routing, WAF presets, HTTP validation,
      and audit redaction call the same helper?
- [ ] **Boundary tests:** tested `limit - 1`, `limit`, and `limit + 1` for
      sizes, counts, depth, timeouts, and token buckets?
- [ ] **Linear complexity:** tested `2x` hostile input (e.g., 500 folded
      headers, 10k unclosed delimiters) stays `O(N)` (`< 2 s` in debug)?
- [ ] **Stack safety:** tested maximum nesting on a 2 MiB stack thread?
- [ ] **Fail-closed & error ordering:** does refusal happen cleanly without
      panics, OOB slices, or overriding operator rules before phase 2?
- [ ] **No detection regression:** OWASP CRS corpus passes **5463/5463**,
      ModSecurity `ext_*` suites respect `.known` ratchets, and
      `scripts/security-audit-tests.sh` passes 100%?
- [ ] **Regression test shipped:** added a focused test that fails without
      the fix and covers its adversarial edge cases?

## 8. Security test suites and test-case catalog

All systematic security-invariant, adversarial-matrix, differential, and
conformance tests can be run from the repository root:

```bash
# 1. Full cross-crate security audit suite (10 crate groups)
./scripts/security-audit-tests.sh

# 2. Same suite plus all pinned external conformance suites
scripts/testdata/fetch.sh
WAFI_TEST_DATA=~/wafi-work/testdata ./scripts/security-audit-tests.sh --with-ext

# 3. OWASP CRS 4.32.0 regression corpus (exact 5463/5463 gate)
./scripts/crs-conformance.sh

# 4. Differential tests against replaced crates (http, hyper, etc.)
(cd tools/compare && cargo test --release)

# 5. Portable (no-SIMD) parity and nightly cargo-fuzz
WAFI_SIMD=portable cargo test --release -p <crate>
fuzz/run.sh 60
```

### Test-case catalog by security domain

| Domain | Crate | Test target(s) | Key security invariants & regression cases |
| --- | --- | --- | --- |
| HTTP types & RFC 3986 validation | `wafi-http-types` | `uri_differential`, `header_diff`, `msg_differential` | 250k+ differential cases against `http 1.x`; strict scheme/authority/port rejection (`[::1]evil`, `1://h/`, `host:+80`, `host:65536`); `HeaderName::from_static` NUL rejection |
| HTTP/1.1, /2, /3 framing & DoS | `wafi-http` | `h1_security`, `h2_server_security`, `h2_client`, `h3_server`, `cross_version`, `router_security`, `client` | Request smuggling, `Host`==`:authority`, HTTP/1.0 & `CONNECT` validation (`pass35_rejects_malformed_http10_absolute_form_and_connect_targets`), `OPTIONS *` authority preservation (`pass35_alert11_*`), H2/H3 Rapid Reset & control floods (`pass35_alert9_*`), `STOP_SENDING` cancellation, H3 `open_uni()` timeout (`pass35_alert7_*`), non-blocking H3 streaming POST (`pass35_alert10_*`), path traversal |
| WAF body parsing, SecLang & WAFFLED salvage | `wafi-modsec` | `crs_request_bodies`, `hostile_bodies`, `security_invariants`, `wafi_extensions`, `persistent_collections` | WAFFLED #126 frozen salvage (`waffled_malformed_bodies_are_refused_and_salvaged_for_crs`, `issue126_malformed_body_salvage_is_linear_and_stack_safe`), malformed-body semantic fallback (`210011`), strict fail-fast SecLang parser (`strict_lexer_variable_xpath_regex_and_comment_invariants`, `fail_closed_malformed_quotes_under_ignore_errors`, `lexer_and_parser_linear_dos_bounds`), #128 stray-backslash parity, stand-in bijection |
| Audit-log redaction & DoS | `wafi-modsec` | `audit_log` | 39 suites covering clean span/JSON/XML/URL-encoded masking, fail-closed whole-body `[REDACTED]` on malformed or Content-Type-ambiguous bodies (`audit/redact.rs`), `O(N)` adversarial DoS suite (`pass7_audit_redaction_and_dos_invariants` `P7-10`), symlink `O_NOFOLLOW` & native log injection |
| Semantic & grammar detection | `wafi-semantic`, `wafi-grammar` | `p0_invariants`, `robustness`, `linearity`, `response`, `declarative`, `engine` | No silent-clean padding (`padding_never_turns_a_finding_into_a_silent_clean`, #158), FP-guard bypass tests (`exemption_prefixes_never_drop_a_high_finding`, #159), `O(N)` lexer & XXE bounds (`surgical_dos_and_xxe_regressions`), response leak scanning, declarative DFA/token-automata invariants |
| Core proxy, API/BOLA, routing, SSRF, protocols | `wafi-core` | `security_invariants`, `api_security`, `dns_validation`, `json_limits`, `mmdb_crafted`, `redis_limits`, `schema_recursion`, `operational_hardening`, lib `sites`/`waf`/`acme` | Scoped WAF presets (`waf::tests::scope_presets_keep_crs_initialization_prepared`, `llm_settings_act_on_llm_sites_alone`), BOLA/BOPLA/OpenAPI contract & principal binding (`api_security.rs`), gzip bomb ratio cap (`E3`), SQL/PG/MySQL/Redis protocol barriers, SSRF/DNS validation, X.509 fuzzing, MMDB cycle cap (`T12`), ACME JWS/HTTP-01 issuance (`acme::issuance_tests`) |
| Common codecs, Unicode, regex, archives | `wafi-common` | `security_invariants`, `limits`, lib `ecma_regex` | 2 MiB stack recursion (`deep_nesting_is_refused_not_a_stack_overflow`), tar/PAX traversal, Punycode/IDNA linear bounds (`T5`), S3-FIFO cache bounds, YAML/regex/codec limits |
| Auth & credential hygiene | `wafi-auth` | `security_invariants` | JWT algorithm/claim enforcement, `strip_credentials` differential matrix, per-/64 lockout, SSRF/config validation |
| LLM guardrails & classifier | `wafi-llm`, `wafi-classifier` | `guard_invariants`, `safetensors_crafted`, `tokenizer_limits` | Cross-chunk SSE & Unicode NFKC/UTS #39 split-payload detection, tool-call JSON scanning, per-key fair-share throttling (`E5`), crafted safetensors & tokenizer resource caps |
| Proxy-Wasm sandbox | `wafi-wasm` | `plugins` | Filesystem/env/socket isolation, named-upstream path confinement, memory/fuel caps, trap recovery |
| End-to-end gateway integration | `wafi-gateway` | `security`, `scopes`, `edge_security`, `admin_auth`, `upstream_auth`, `crs_update`, `llm_guard` | Full-stack edge limits, scope/route parity (`scopes.rs`), auth, mTLS, CRS hot-update, upstream token injection, LLM guardrails |
