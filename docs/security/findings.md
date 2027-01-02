# Security findings register

This is the record of every security finding in WaFi so far: what the
problem was, how it was found, how it was fixed, the test that now guards
it, and its status. It is for reviewers who want to know what has already
gone wrong (and so what to look for in similar code), and for anyone
checking whether an issue is known.

The rules distilled from these findings, the review checklist and the
catalog of security test suites are in
[security/practices.md](practices.md); lessons about process and
differential testing are in [engineering-lessons.md](../development/engineering-lessons.md);
the threats and controls are in [security/model.md](model.md).

**How to read it.**

- **Ids.** `T` findings were found by testing (external conformance suites,
  limits tests, fuzzing, differential tests); `E` findings by the
  evaluation (the comparison with other WAFs and gateways in
  [evaluation.md](../benchmarks/evaluation.md)) and by integration reviews. The ids are
  this register's row keys; other documents describe a finding in words
  and may give its id for reference.
- **Severity.** High: a crash or a wrong security decision reachable from a
  request. Medium: CPU or memory exhaustion, or wrong data. Low: a rare
  conformance gap or a hardening item.
- **Fix** gives the commit(s); `git show <commit>` has the details.
- **How found** names the evaluation scenario where there was one, with its
  id in [evaluation.md](../benchmarks/evaluation.md) in parentheses.

**Status (2027-01-02):** every finding below is **fixed**, but for one
low-severity ModSecurity conformance gap listed under [Open](#4-open).

## Contents

1. [Found by testing](#1-found-by-testing-external-suites-limits-fuzzing-differential-tests)
2. [Found by the evaluation and integration reviews](#2-found-by-the-evaluation-and-integration-reviews)
3. [Security review rounds](#3-security-review-rounds)
4. [Open](#4-open)
5. [Third-party defects seen](#5-third-party-defects-seen-not-ours)

## 1. Found by testing (external suites, limits, fuzzing, differential tests)

| # | Severity | Finding | How found | Fix | Regression test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| T1 | High | The ECMA-262 regex checker (used for JSON Schema `format: regex`) recursed without limit: about 10,000 `(` overflowed a 2 MiB stack and aborted the process | a limits test on a 2 MiB-stack thread | `7fbdb3d` (nesting limited to 256) | `deep_nesting_is_refused_not_a_stack_overflow` | fixed |
| T2 | High | `@detectSQLi` / `@detectXSS` ran libinjection over the engine's internal "stand-in" encoding of non-UTF-8 bytes instead of the request bytes: `GET /?q=1%a0OR%a01%3d1` passed CRS paranoia level 1 (rule 942100) | the ModSecurity v3.0.19 regression suite, with a C build of libinjection 4.0.2 as oracle | `f347b7d` (byte entry points) | `crs_raw_bytes.rs` (403 through the gateway's CRS) | fixed |
| T3 | High | In multipart uploads `filename*` took precedence over `filename`: `filename="shell.php"` with `filename*=utf-8''safe.jpg` hid the `.php` name from rule 933110, a full bypass of the CRS's upload rules at paranoia level 1 | the ModSecurity v3.0.19 regression suite (`variable-MULTIPART_FILENAME.json`, `variable-FILES.json`) | `5fbb631` | `crs_request_bodies.rs` | fixed |
| T4 | Medium-high | JSON argument names repeat the parent key, with no byte budget: a 54 KB body (a 30 KB key with 4,096 children) cost 9.0 s of CPU under the CRS at paranoia level 1 | the ModSecurity v3.0.19 regression suite (`request-body-parser-argument-budget.json`) | `b8e8f65` (names plus values at most max(8 × body, 64 KiB), JSON and XML; the reproducer is refused in 17 M instructions) | `exceeding_the_argument_budget_is_reported_as_an_error`, `the_limit_is_eight_times_the_body_and_at_least_64_kib` | fixed |
| T5 | Medium | Punycode decoding was quadratic before any length check: 3.1 s for a 50 KB A-label, about 50 s for 200 KB (JSON Schema `format: idn-hostname`) | a limits test timing long labels | `d1df19a` | four 200 KB names bounded at 10 ms | fixed |
| T6 | Medium | libinjection 4.0.2's XSS bypass GHSA-r97g-xfh2-h3jj (`ja&Tab;vascript:`) | libinjection's data against our port and the C library 4.0.3 | `f347b7d` (4.0.3 ported; 0 differences on 253,872 inputs) | the oracle corpus | fixed |
| T7 | Medium | `t:base64Decode` was strict where ModSecurity v3 is forgiving (`PHNjcmlwdD4`, unpadded): a bypass of rules 934100/934101 | ModSecurity's unit tests | `eae0d6a`, `c0bef70` | unit suite | fixed |
| T8 | Medium | `t:htmlEntityDecode` decoded only `;`-terminated references (`javascript&#58alert(1)`), weakening 35 XSS rules | ModSecurity's unit tests | `eae0d6a` (v3.0.19's algorithm) | unit suite | fixed |
| T9 | Medium | `t:utf8toUnicode` leaked stand-in code points and did not decode overlong forms (`\xc0\xbcscript` became `%uf7c0…` where v3 gives `%u003cscript`), weakening 33 rules. Same class: `t:md5,t:hexEncode` dropped bytes about once in 7,000 values | ModSecurity's unit tests; an audit of the stand-in encoding | `4f22f79` (stand-ins map one to one) | `standin_bijection.rs` (`digests_hex_encode_in_full`), `utf8_to_unicode_reads_the_request_bytes_as_v3_does` | fixed |
| T10 | Medium | Multipart nested parts (GHSA-f2wv), duplicate Content-Disposition and parameter syntax not flagged as v3 flags them | the ModSecurity v3.0.19 regression suite | `b8e8f65` (v3.0.19's multipart processor ported whole) | regression suite | fixed (some strictness flags differ on purpose: [Open](#4-open)) |
| T11 | Medium | `SecRequestBodyNoFilesLimit` was not enforced for urlencoded, JSON and XML bodies | the ModSecurity v3.0.19 regression suite | `4f22f79`; `c3baacf` (refused when no rule decided) | `bodies_over_the_no_files_limit_are_refused_or_inspected_in_part` | fixed |
| T12 | Medium | The MaxMind database reader's `networks()`: a tree whose nodes share children enumerated 2^32 paths and aborted on memory (operators' files, feed downloads) | crafted-file tests | `b509e5f` (walk bounded at 64 steps a node) | `mmdb_crafted.rs` | fixed |
| T13 | Low | `t:cssDecode` line continuations; `t:hexDecode` with odd lengths; `t:base64DecodeExt` with `=` in the middle | ModSecurity's unit tests | `eae0d6a` | unit suite | fixed |
| T14 | Low | `@ipMatch`: IPv4-mapped addresses under `::ffff:0:0/96`; a NUL after the address could bypass a negated allow-list | ModSecurity's unit tests | `eae0d6a` (a negated `@ipMatch` fails closed on a NUL) | `a_nul_byte_ends_the_address_unless_the_rule_is_negated` | fixed |
| T15 | Low–medium | `@pm` phrases with bytes ≥ 0x80 never matched; `@pmFromFile` could not read non-UTF-8 files | ModSecurity's unit tests | `4f22f79` | unit tests in `operators/pattern.rs` | fixed |
| T16 | Low | `@verifyCC` / `@verifyCPF` / `@verifySSN` re-applied anchors at each rescan offset | ModSecurity's unit tests | `4f22f79` | `rescans_keep_anchors_and_take_the_first_valid_number` | fixed |
| T17 | Low | `t:replaceComments`, `t:escapeSeqDecode`, `t:sqlHexDecode`, `t:removeComments` edge cases; the `parity*7bit` transformations were stubs; `t:normalisePath` with `name..`; XML internal subsets (DTD); `SERVER_NAME` taken from `Host` | ModSecurity's unit and regression suites | `4f22f79`, `4b72d51`, `b8e8f65` | unit and regression suites | fixed |
| T18 | Low | Punycode whose only delimiter was the first character; `xn---b1ac0a` rewritten as `xn--b1ac0a` (two names normalised to one) | differential tests against the `idna` crate 1.1 | `71e4294` | `encode(decode(x)) == x` on 100,000 bodies | fixed |
| T19 | Low | Redis protocol (RESP) negative lengths other than -1 accepted; DNS names not capped at 255 octets; MaxMind metadata with repeated keys, and records pointing into the metadata | hiredis's test cases, MaxMind-DB's bad-data files | `0e6ab2b` | `names_are_at_most_255_octets` and the reader tests | fixed |
| T20 | Low | A MaxMind tree record pointing into the 16-byte data separator underflowed | while writing the fuzz target | `1a9de9f` | crafted-bytes test | fixed |
| T21 | Medium | The Redis client was not cancel-safe in `select!`: a cancelled read lost a reply and desynchronised the connection | code review | `9945b04` | cancel tests (issue #89) | fixed |
| T22 | Low (regression) | A hardening of the SecLang rule-file lexer (made so that a malformed directive could not smuggle a state-changing `SecAction` across a stray backslash and newline, `7bfa289`) also refused a stray backslash between two complete directives, which ModSecurity v3 ignores (issue #128) | wafi-modsec's own test `stray_backslashes_are_ignored` failing | `9aabcac` (a new top-level directive is recognised only between completed directives, `Lexer::next_top_level_token`) | `stray_backslashes_are_ignored` (`crates/wafi-modsec/tests/it/lexer_whitespace_and_backslash.rs`); the recovery heuristics the hardening guarded were removed later, when the parser became strict and fail-fast | fixed |

## 2. Found by the evaluation and integration reviews

| # | Severity | Finding | How found | Fix | Regression test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| E1 | Medium | A urlencoded, JSON or XML body over `SecRequestBodyNoFilesLimit` passed uninspected when no rule decided (ModSecurity v3 leaves it to a rule on `REQBODY_ERROR`) | accuracy runs on body limits (2026-12-27) | `c3baacf` (refused or inspected in part once phase 2's rules have run and none decided) | `bodies_over_the_no_files_limit_are_refused_or_inspected_in_part`, `a_body_error_rule_decides_before_the_no_files_backstop` | fixed |
| E2 | Medium | A multipart part cut short by a missing final boundary was dropped, though PHP and Go read it | accuracy runs on multipart bodies | `1e6b733` | `a_part_left_unterminated_is_inspected` | fixed |
| E3 | Medium | Decompression bomb: a gzip request body was decoded up to the body limit whatever its compressed size, on the event loop (stalling every connection of that core) | the WAF CPU-exhaustion scenario with gzip bombs (R4) | `2ca33ec`, `464955e` (`edge.max_decompression_ratio`, by default 64 times the compressed size past 1 MiB; decoded on the compute pool) | `a_decompression_bomb_is_refused_early`, `a_body_decodes_to_at_most_a_bounded_multiple_of_its_size` | fixed |
| E4 | Medium | `Connection: close` hid the Connection header from the WAF (the header was stripped as hop-by-hop before the WAF saw it) | request-smuggling and HTTP/1.1 edge-case probes (C2, C3) | `48bc33c` | `waf_sees_the_connection_header_the_client_sent` | fixed |
| E5 | Medium | The prompt-injection classifier failed open under a flood: one API key filling the queue pushed other keys' prompts to "overloaded", and they passed unchecked | the prompt-classifier latency scenario (L2) | `9a85f92` (a fair share per key; a throttled prompt never passes) | `a_client_is_throttled_only_past_its_share_while_others_wait` | fixed |
| E6 | Low (false positive) | At paranoia level 3, a parameter also listed under its PHP alias in `*_NAMES` was counted twice by rule 921180 (parameter pollution) | detection against false-positive curves, paranoia levels 1 to 4 (E4) | `0aee63a` | `one_parameter_with_a_php_alias_is_one_parameter`, `a_repeated_parameter_is_still_pollution` | fixed |
| E7 | Low (false positive) | Bodies of a type no body processor takes are parsed into ARGS (a fail-closed choice): once such types are allowed, browser beacons trip rule 921150 | the CRS as shipped against the CRS tuned for APIs (E11) | `4979720` (`SecRequestBodyUnknownArgs Off` gives v3's handling; the default is unchanged); then one strict JSON document in such a body is read as JSON (`parse_unknown_body`), which removed rule 942550's and the semantic rules' false positives on beacons | `unknown_body_arguments`, `unknown_body_json_is_read_as_json` | by design, configurable |
| E8 | High | Malformed bodies bypassed the CRS when rule 200002 (refuse on `REQBODY_ERROR`) was off: a parse error in a `MULTIPART` body (a NUL in a part header, RFC 2231 `boundary*0`/`boundary*1`), a `JSON` or NDJSON body (NULs around or in keys, broken quotes, truncation), an `XML` body (a DTD internal subset, version 1.1, KOI-7, broken tags, HTML5 `<?x>`) or a `URLENCODED` body dropped `ARGS_POST`, `FILES` and `XML:/*`, though real frameworks still read the attack out of them | the WAFFLED parsing-discrepancy corpus (E14; issue #126) | `6eaabed`, then the review rounds of 2026-12-28 (`08336c9` to `6626167`): the body processors keep `REQBODY_ERROR` / `URLENCODED_ERROR` set and still extract fields, files and XML text within the shared argument budget and `SecArgumentsLimit`. Later (2026-12-30) this salvage was frozen as it is, and rule 210011 added: the semantic engine over the raw body whenever `REQBODY_ERROR` is set | `waffled_malformed_bodies_are_refused_and_salvaged_for_crs`, `malformed_body_salvage_is_linear_and_stack_safe`, `malformed_bodies_flag_error_and_salvage_values`, `ndjson_shares_argument_limit_budget_and_charset_checks`, `salvaged_multipart_parts_are_redacted_in_audit_log` | fixed |
| E9 | High | WebSocket binary messages skipped the WAF: with message inspection on, a client sent its attack text with the binary opcode (whole, fragmented or compressed) and it reached the upstream unjudged; any backend that reads binary messages as text (Node's `Buffer.toString()`, `JSON.parse` of the data, Python's `bytes.decode()`) took it | the WebSocket conformance run (the Autobahn test suite through the WAF in block mode, C5, 2026-12-29): every block-mode failure was a text message, and the binary cases passed only because binary was never judged | `b6a9f3c`: the policy's `websocket.binary`, by default `"waf"`, judges every binary message as text (invalid UTF-8 read as U+FFFD); the opt-in `"limits"` still judges valid-UTF-8 binary as text and keeps every size, rate and decompression limit for the rest ([gateway.md](../gateway.md)) | `attack_text_sent_as_binary_is_refused_by_default`, `binary_messages_are_judged_as_the_site_chooses`, `binary_limits_judge_utf8_and_keep_every_limit` | fixed |
| E10 | High | GraphQL and gRPC values passed silently. The API guards that extract them called the semantic engine's `Engine::detect`, which drops incomplete inspections, so a GraphQL argument or gRPC field padded past a scan window (an LDAP injection inside 60 KB of text) was a clean pass. And the projected names repeat a long field name or variable key per value: 1,024 arguments of a 50 KB field name held 50 MB. (An earlier review round, `1c32029`, had fixed a 4,096-character cut and silent drops of the same values.) | a review of `crates/wafi-core/src/api/protocols.rs` for the class of the incomplete-inspection bug in the semantic engine | `9ad58ca`: the guards judged values with the `@detectSemantic` operator's policy (findings and structural budgets refuse; other incomplete inspections are detect-mode notices, never blocking alone). Then `ce958f6` and `cbc36d7` made GraphQL values and the first gRPC frames' fields WAF rule targets (`GQL_ARGS`, `GQL_VARS`, `GRPC_FIELDS`) inspected by the built-in semantic rules, so one policy covers them (tiers, structural budgets, incomplete inspections logged and scored, audit); the guard still judges the gRPC frames that stream after the WAF's phase. Projected names and values are held to 8 times the request (at least 64 KiB); past it the request is refused | `api::protocols::tests` (a padded gRPC field is not a clean pass; the projection byte budget); `canonical_semantic_rules_inspect_protocol_values` (a padded GraphQL argument, variable and gRPC field logged and scored); `grpc_protobuf_method_policy_and_semantic_blocking` (through the gateway) | fixed |
| E11 | High | The LLM API's CRS settings acted on every site. The rule that takes the injection rule families (SQLi, XSS, RCE, PHP, LFI/RFI, Java, generic, protocol) off the arguments of completion and embedding requests matched by path alone (`/v1/chat/completions`, `/v1/embeddings`, `/openai/deployments/<name>/...`), so a reverse-proxy site serving such a path itself (a proxied OpenAI-compatible service, or any application using those paths) had its request arguments out of those rules: `POST /v1/chat/completions` with `1' UNION SELECT ...` in a JSON value reached the upstream under the CRS at paranoia level 1 | an integration review of the WAF's rule assembly (2026-12-30) | `33b2317` generated those settings for the LLM sites only; the configuration model of the same day (`5704c2c`) keys them on the scope whose handler is the LLM API, as the router resolved it ([security/model.md](model.md), **Scopes**). Proxy and file scopes keep the CRS's defaults; the old global rule file survives only as a wafi-modsec test fixture (`crates/wafi-modsec/tests/data/llm-api-crs.conf`) | `llm_relaxation_acts_on_llm_scopes_alone` (the same SQL injection refused on a proxy route, passed as a prompt on the LLM route), `llm_settings_match_the_modsec_fixture` (both in `crates/wafi-core/src/security/waf_tuning.rs`) | fixed |
| E12 | High | Identity headers passed through from clients. Many applications trust the request headers by which an authenticating proxy in front of them says who the user is (`Remote-User`, oauth2-proxy's `X-Forwarded-User` and `X-Auth-Request-*`, Kong's `X-Consumer-*`, Azure App Service's `X-MS-Client-Principal*`, Google IAP's, the AWS load balancer's, Next.js's `X-Middleware-Subrequest`); the proxy forwarded a client's own, so any client could claim to be any user, with no attack syntax for the WAF to see. A review then found the same through the other spelling: CGI, WSGI and Rack applications read `X_Forwarded_User` as `X-Forwarded-User` (Django's CVE-2015-0219) | the API CVE measurement (2026-12-30: the "forged credential" class) and the review of its fix (issue #180) | `0c9bf82`: one list (`crates/wafi-core/src/identity_headers.rs`) by which the proxy removes them from every client request before dispatch (every HTTP version, WebSocket upgrades, `forward_auth`), except the ones a site trusts (`trusted_identity_headers`), and by which API protection's `trusted_header_spoofing` refuses them; the review (issue #180) added the `_` spellings, never trusted, and the headers of Cloudflare Access, Pomerium, authentik, Vouch Proxy and Tailscale Serve | `identity_headers_from_clients_never_reach_upstreams`, `identity_headers_from_clients_never_reach_upstreams_over_http3` (every name and prefix, in both spellings, over HTTP/1.1, HTTP/2, HTTP/3 and WebSocket upgrades), `underscore_spellings_are_identity_headers_and_never_trusted` | fixed |
| E13 | Medium | BOLA object provenance (`[sites.<name>.api.bola] provenance`, off by default) never flagged a successful access to another user's object: the response naming the object was recorded as issued to the session before the request was judged | tests of the API response inspection's untested branches (issue #183) | the verdict is taken as the request arrives, before its response is read (`ObjectAccess::unissued`) | `object_ids_are_learned_from_responses` | fixed |

## 3. Security review rounds

Between 2026-12-23 and 2026-12-30 the code went through many rounds of
adversarial security review. Each round took an area of the code and a
class of attack, and its commit fixed what it found, with a regression
test per finding; the commit message lists each finding. Commit subjects
number the rounds ("Pass-12", "Wave 6B", "Batch 4C R2"); those labels
only order the work, so the tables below describe each commit instead.

Much of what the rounds of 2026-12-27 and 2026-12-28 added to the SecLang
rule-file parser and to audit-log redaction (recovery heuristics for
malformed rule files, salvage parsers inside the redactor), and all of the
ZIP decoder's multi-engine emulation of 2026-12-29, was removed on
2026-12-29 and 2026-12-30, when those modules were cut back to strict
parsing that fails closed ([decisions.md](../development/decisions.md);
[engineering-lessons.md](../development/engineering-lessons.md) §1.9 and §4). The
commits remain the record of what was found.

### What the rounds found, by kind

- **Parsers disagreeing with the servers behind them.** The database
  protocol inspectors lexed SQL differently from PostgreSQL and MySQL
  (conditional comments, dollar quotes, `standard_conforming_strings`,
  character sets), accepted pipelined frames before a check finished, or
  let a client switch on TLS or compression mid-stream. Rule: synchronise
  on every message and normalize before lexing
  ([security/practices.md](practices.md) §2.5).
- **Two components parsing one thing two ways.** Host and authority
  (routing against the WAF's presets), Content-Type (the WAF, the
  antivirus scanner and the LLM proxy), hop-by-hop headers (the WAF and the
  proxy), `Content-Length: 00` (the edge guard and the proxy). Rule: one
  canonical implementation (§1.2).
- **Floods and unbounded state.** HTTP/2 and HTTP/3 control frames, slow
  bodies, idle connections, cache locks, Wasm plugin resources, YAML
  anchors, classifier queues. Rule: meter every control path and bound
  every structure an attacker sizes (§2.4, §5).
- **Quadratic work on hostile input.** Rescans in the rule-file lexer,
  in audit redaction, in multipart boundary search, in the semantic
  engine's lexers. Rule: strictly advancing cursors and linear-time tests
  (§5).
- **Streaming and split inputs.** Secrets and injections split across SSE
  chunks, JSON segments or tool-call arguments in the LLM guard. Rule:
  scan across boundaries and finalize at end of stream (§6.1).
- **Outbound requests.** SSRF through IP literals, IPv6 translation
  prefixes, metadata addresses and redirects in every outbound client.
  Rule: validate at dial time and never follow redirects with credentials
  (§2.5).
- **Salvage that never converged.** Malformed multipart, XML and JSON
  bodies, and ZIP archives, read the way many different backends read
  them. Rule: freeze, bound and fail closed (§1.5, §1.6, §3).

### 3.1 Gateway-wide rounds, 2026-12-23 to 2026-12-26

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `c91129c` | 2026-12-23 | Proxy, WAF, bots | An independent review: on proxy sites a POST with `Content-Length: 00` skipped the WAF's body phase, because the edge guard compared the raw header with `"0"` while the proxy parsed it as zero (both now use one `declares_body`); Googlebot verification accepted `googleusercontent.com`, where every Google Cloud VM has a forward-confirmed name; JSON Schemas matched the raw path, so `/api/Orders/` or `/api/%6frders` sidestepped `/api/orders`'s schema |
| `307ec7f` | 2026-12-23 | Audit export | Not a finding: security events exported to Azure Monitor and Sentinel, Splunk and HTTP collectors, batched and retried, never slowing requests |
| `2da32d8` | 2026-12-25 | HTTP, proxy | Nine findings of an independent audit: WebSocket upgrades carrying a body, and the WAF's deferred body phase skipped on static, gRPC and WebSocket dispatch; raw sockets handed off without a clean `101`; silent connections, router concurrency and the redirect listener unbounded; HTTP/2 control-frame floods (unsolicited ACKs, duplicate GOAWAY, tiny WINDOW_UPDATE); a pre-allocation sized by a forged Content-Length (100,000× amplification); POST and PATCH replayed on a stale keep-alive; Transfer-Encoding on HTTP/1.0; forbidden trailer fields |
| `a13b551` | 2026-12-25 | Database protocols | Six findings in the PostgreSQL, MySQL and Redis inspectors: TLS and compression upgrades that would hide the stream from inspection; capability flags and command codes that skipped the policy; Redis inspection stopping after `SUBSCRIBE` or `MONITOR`; Redis inline commands split differently from Redis; `$` in identifiers and dollar-quote tags lexed differently from the servers; a read-only allow-list missing statements (`SET`, `KILL`, `PREPARE`, ...) |
| `505ebc8` | 2026-12-25 | Database protocols, proxy | MySQL conditional comments desynchronising quotes; MySQL frames pipelined during authentication; MySQL handshake parsing out of step with MySQL 8 and 9; PostgreSQL `standard_conforming_strings=off` and fast-path function calls; client-nominated hop-by-hop headers stripped only after trusted headers were injected |
| `a216956` | 2026-12-25 | Database protocols, routing, client IP, JA4 | MySQL version-conditional comments; PostgreSQL Unicode identifiers and `SEARCH`/`CYCLE` clauses masking an outer write; PostgreSQL startup options not tokenized as PostgreSQL does; routing, upstream prefix stripping and file serving disagreeing on unnormalized paths; `X-Forwarded-For` not walked strictly right to left; fragmented TLS ClientHellos not reassembled for JA4 and SNI |
| `5d35104` | 2026-12-25 | WAF engine, database protocols, Host | The WAF's value cache aliased two transformation chains, a CRS paranoia-level-1 bypass through `multiMatch`; PostgreSQL client encodings and startup options; CTEs after `EXPLAIN`; MySQL `INTO OUTFILE`; NUL in Redis inline commands; Host header syntax not strictly validated, and the forwarded Host not canonical |
| `1040bb3` | 2026-12-25 | Database protocols, WAF, policy API, admin, LLM, OAuth | MySQL character sets and non-UTF-8 queries; non-UTF-8 XML text dropped from the WAF's view; Prompt Shields dropping documents past the fifth; remote policy submissions that could read local files or reach internal hosts; admin routes not listed failing open to a lower role; OAuth providers not limited to the site's own |
| `abdc949` | 2026-12-25 | HTTP | Four denial-of-service findings: HTTP/2 tiny-DATA and SETTINGS floods; HTTP/1.1 slow POST (now a body read idle timeout); no deadline across the HTTP/2 preface and the first header bytes |
| `ad528ef` | 2026-12-25 | Cache, Content-Type, gRPC | Cached responses shared across client-certificate identities; duplicate Content-Type headers (now refused with 400); 304 revalidation skipping the storability and `Vary` checks; gRPC dispatched without POST or a single Content-Type; response header rules applied after caching; cache keys and purges on unnormalized paths |
| `8a99a2e` | 2026-12-25 | Database protocols, policy, virtual patches | MySQL and PostgreSQL statements that change the session's character set or quoting; the provenance of an API-submitted policy lost on restart; virtual patches able to use control characters, chained rules or file operators; policy file references not scoped by role; file contents echoed in error messages |
| `0fe4be9` | 2026-12-25 | LLM, Wasm, YAML | Content Safety batch limits failing open; multi-line SSE data fields; Wasm plugin resources (tables, logs, shared data, outbound calls) unbounded; YAML anchors expanded before the byte budget, and quadratic rescans of quoted scalars |
| `970b5b5` | 2026-12-25 | Database protocols, cache, WAF, regex, LLM, controller | SQL lexer identifiers and pipelined PostgreSQL queries during session changes; a cache key delimiter and an `Upgrade` bypass; Content-Type essence parsing and inline rule validation in the WAF; named groups in the ECMA-262 regex checker made linear; pre-tokenized prompts and homoglyph padding in the LLM guard; an empty expected bearer token accepted; a hard-coded default admin token removed from the controller |
| `baf3a5f` | 2026-12-25 | Database protocols, virtual patches, LLM, outbound HTTP | PostgreSQL pipelining (synchronization barriers) and string continuations; an allow-list of SecLang directives and actions for virtual patches, which also get their own rule-ID range (9,100,000–9,999,999); Unicode normalization (NFKC, UTS #39) and whole-tree inspection in the LLM guard; outbound URLs validated (no metadata, link-local or userinfo) and redirects disabled |
| `51a9303` | 2026-12-25 | Database protocols, routing, SSRF, LLM | Control bytes and comments in SQL lexing; `X-Forwarded-Uri` in `forward_auth`, encoded semicolons in exempt paths, path-scoped WAF exclusions, schema validation on empty bodies; SSRF filtering of IPv4/IPv6 metadata and translation prefixes; LLM transcript aggregation and fail-closed redaction |
| `d8e6769` | 2026-12-25 | Protocols, HTTP, cache, SSRF, ACME, Wasm, LLM | Strict framing and authentication state for the PostgreSQL, MySQL, Redis and SSH proxies; trailing bytes after compressed bodies; duplicate JSON keys in schema validation; protocol-relative redirects in file serving; DNS-time IP checks for outbound calls (HTTP/2 client, Wasm); the OIDC discovery issuer checked; safe CRS archive extraction; more fields covered by the LLM guard; token-rate pre-charging made atomic |
| `964e013` | 2026-12-26 | Protocols, SSRF, redirects, Wasm, Unicode, LLM | PostgreSQL name lengths and replication parameters; an explicit MySQL command allow-list; Redis replies streamed in constant memory; more IPv6 SSRF ranges; control characters in redirect paths; bounded CRS archive extraction; a cache lock leak on cancellation; Wasm plugin path validation and gRPC timeouts; Unicode normalization in constant scratch space |
| `6c7817f` | 2026-12-26 | Protocols, response WAF, HTTP/3, LLM | Oversized MySQL frames and PostgreSQL bind queues; response inspection after a detect-mode hit or with compressed bodies; idle, body and write timeouts on the redirect listener and HTTP/3 streams; Latin small capitals and combining marks in the LLM guard |
| `79d9224` | 2026-12-26 | Response WAF, LLM, PostgreSQL | Compressed responses decoded (bounded) before the response rules, with `Content-Encoding` no longer hiding the body from rule 950020; duplicate response Content-Types disabling inspection; a PostgreSQL message-type allow-list; escapes and SSE control lines in LLM streams; invariant test matrices added |
| `74767ce` | 2026-12-26 | XML, deflate, WebSocket, X.509, Content-Type, LLM | Twelve findings: XML charset and root-element handling; quoted action values in the rule-file parser; zlib and raw-deflate polyglots; WebSocket frame headers validated before buffering, and client masking keys from the OS random generator; strict DER lengths and certificate times; comma-folded Content-Types; LLM choice objects and SSE comments |
| `0be2b20` | 2026-12-26 | tar, deflate, Content-Type, LLM | TARmageddon (CVE-2025-62518): PAX headers parsed strictly in CRS archive extraction; deflate polyglots behind Adler-32 trailers; quote-aware Content-Type parameters; no leaks from LLM streams (stream identity pinned, unknown fields and SSE control lines stripped) |
| `d78b274` | 2026-12-26 | Content-Type, LLM | Strict RFC 9110 Content-Type validation in the XML and JSON processors and the antivirus scanner; cross-segment scanning of LLM streams |
| `23f694e` | 2026-12-26 | WAF engine | Not a review: kept the two previous rounds' checks on comma-folded Content-Types but restored ModSecurity v3's multipart boundary handling, which they had broken in the v3.0.19 suite |
| `16b572b` | 2026-12-26 | LLM, Content-Type | Eight findings: cross-segment scanning of LLM metadata and tool JSON, stream finalization at `[DONE]`, comments and whitespace in Content-Type |
| `fa5a142` | 2026-12-26 | LLM, Content-Type, auth | Short numbers and long secrets split across LLM segments; Content-Type parameter quoting; `Bearer` and `Basic` schemes matched case-insensitively everywhere |
| `15a4214` | 2026-12-26 | WAF engine, auth, LLM | Persistent collections expiring active records, and a panic on huge `expirevar` values; chained rules' side effects run on every link; a lockout-time overflow; LLM tool JSON and cross-segment budgets failing closed |
| `361eed4` | 2026-12-26 | Matchers | The multi-literal matcher's output lists grew quadratically on suffix-sharing patterns (now dictionary-suffix links); duplicate `@pm` phrases deduplicated |
| `7418da4` | 2026-12-26 | Tests, auth | The review method turned into systematic test suites (`scripts/test/security-audit-tests.sh`); a duplicate or non-UTF-8 API-key header let `Authorization` leak upstream |

### 3.2 WAF engine rounds, 2026-12-27 to 2026-12-28

These rounds reviewed `wafi-modsec`: the SecLang rule-file parser, the
operators and transformations, the body processors and their salvage
(issue #126), and audit-log redaction.

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `84ae813` | 2026-12-27 | Common, core, WAF engine | 22 findings in code added the days before: JSON Schema cycles; MaxMind database sizes; DNS label syntax; the DNS blocklist cache's tables; IPv4-mapped addresses in IP sets; PCRE backreferences, stacked quantifiers and search budgets; audit index escaping, UTF-8 JSON and `O_NOFOLLOW` log files; macro expansion in file operators |
| `5a954c7` | 2026-12-27 | JSON Schema, system helpers, WAF engine | 15 findings: schema annotations leaking between branches and huge `multipleOf`; a safe process-group kill, a symlink-safe directory helper and an OS random generator; a multi-line bypass of `!@rxGlobal`; IPv4-mapped addresses in `@geoLookup`; quoted-printable and Base64 multipart fields; `@restpath`; `@inspectFile` timeouts; PCRE quirks; incomplete audit sanitisation and log injection |
| `55b213b` | 2026-12-27 | System helpers, WAF engine | 13 findings: symlink-safe directory creation; `kill(-1)` made impossible; random-generator failure fails closed; lenient Base64; PCRE character classes; audit sanitisation of multipart, XML, JSON and URIs; dangling rule chains taking over the next rule |
| `254c674` | 2026-12-27 | WAF engine | Rule-file quoting; chains left dangling across `SecMarker` and `SecAction`; multipart Base64 variants; audit redaction of headers, XML, JSON and PHP-style names |
| `96feddf` | 2026-12-27 | WAF engine | Chains skipped with excluded rules; a UTF-8 panic in the multipart boundary check; Base64 variants; operator arity; audit redaction of multipart names and response bodies |
| `9ad7810` | 2026-12-27 | WAF engine | OpenSSL Base64 variants in multipart; chain detection in rules that failed to parse; audit redaction passes overwriting each other; quadratic and cubic redaction costs |
| `18eb058` | 2026-12-27 | WAF engine | OpenSSL Base64 line handling; XML and comment handling in audit redaction; a 10 GB memory blowup on deeply nested JSON under long keys |
| `9ecd2e3` | 2026-12-27 | WAF engine | OpenSSL MIME Base64; apostrophes in unquoted rule tokens; the JSON budget charged before names are allocated; XML attribute redaction and CDATA |
| `8aa9ce5` | 2026-12-27 | WAF engine | Base64 matched byte for byte with OpenSSL; quoting in rule words; multipart parameter handling in redaction; XML declaration scanning kept `O(N log N)` |
| `ec2262d` | 2026-12-27 | WAF engine, common | XPath predicates and quotes in rule files; multipart parameters in redaction; re-entrancy and deadlock fixes in the lock-free configuration cell (`Current`) and the sharded map |
| `626a4db` | 2026-12-27 | WAF engine | 13 findings: rule target splitting and line continuations in the parser; redaction of multipart parameters, RFC 2231 variants included |
| `a7bfa3a` | 2026-12-27 | WAF engine, common | The SIMD path selector sealed so safe code cannot pick AVX2 without CPU detection; parser continuations; quadratic handling of unclosed comments in redaction |
| `3023f5d` | 2026-12-27 | Proxy, WAF engine, scripts | A client could name, in its `Connection` header, headers the WAF and authentication rely on and have the proxy strip them; trusted proxies could be banned, or used to evade bans; parser and redaction fixes; benchmark scripts' temporary files and remote quoting |
| `3b93f96` | 2026-12-27 | LLM, WAF engine | The LLM API's WAF saw headers after hop-by-hop stripping; multipart redaction spans; `ctl:ruleRemoveTargetBy*` validated; quote smuggling and quadratic cases in the parser |
| `aa110ba` | 2026-12-27 | WebSocket, WAF engine | WebSocket message inspection got the headers after stripping; multipart redaction spans; quote tracking in the parser |
| `732678f` | 2026-12-27 | WAF engine, scripts | Parser and redaction edge cases; the evaluation scripts' input validation, remote quoting and pinned tool versions |
| `fe9c4b6` | 2026-12-27 | WAF engine | Redaction spans of multipart Content-Disposition; directives smuggled past `SecRuleEngine Off` in the lexer; chain recovery in the parser |
| `8f156b5` | 2026-12-27 | WAF engine, scripts | Redaction of LF-only multipart; recursion bounds in the lexer; quote recovery in the parser; testssl.sh pinned by hash and redirects disabled in the evaluation scripts |
| `45838d2` | 2026-12-27 | WAF engine | Mutual recursion in the lexer bounded; comma-joined action lists; redaction of long multipart preambles |
| `2273497` | 2026-12-27 | WAF engine | Lexer caps fail closed; overlapping multipart boundary search made linear (KMP); `t:cmdLine` lower-cases ASCII only, so length bounds hold |
| `4986654` | 2026-12-27 | WAF engine | 12 findings: quote desynchronisation in the lexer and parser; four quadratic loops removed; overlapping multipart delimiters in redaction |
| `c5a05d1` | 2026-12-28 | WAF engine, LLM | Lexer and parser quote handling made linear; multipart boundary masking; oversized requests could skew the classifier queue's estimates and slip past its fail-closed scoring |
| `f0ff951` | 2026-12-28 | HTTP | Not a finding: an idle HTTP/2 connection gives back its stream state (37.6 to 20.9 KiB per connection) |
| `809f8fc` | 2026-12-28 | HTTP, cache, LLM, WAF engine | Ambiguous Content-Length and Transfer-Encoding combinations; cache key, `Vary` and `Authorization` isolation; bounded token encoding and a sliding window so prompt-injection inspection covers the full text; redaction and lexer recovery |
| `7bfa289` | 2026-12-28 | Classifier, LLM, WAF engine | Tokenizer byte budgets and exact token accounting; per-client queue fairness; redaction of nested multipart boundaries; lexer and parser recovery made strictly linear (its stray-backslash change caused T22) |
| `3b1be9b` | 2026-12-28 | Mutual TLS, HTTP/2 and /3, LLM, WAF engine | TLS session resumption disabled where client certificates are required (a revoked certificate could resume a session); one `host[:port]` validation for HTTP/2 and HTTP/3, duplicate HTTP/3 Host headers refused, and the port stripped alike by routing and the WAF's presets; classifier queue fairness; audit-log forging with control characters |
| `9aabcac` | 2026-12-28 | WAF engine | T22: a stray backslash between directives ignored again, as v3 does (issue #128) |
| `08336c9` | 2026-12-28 | WAF engine | Six findings on the malformed-body salvage (E8): multipart delimiters; RFC 2231 boundary parameters; XML processing instructions; UTF-16 and UTF-32 XML; redaction of salvaged fields |
| `3664a6d` | 2026-12-28 | WAF engine | Strict multipart delimiters tried before lenient salvage; quote-aware charset parsing for UTF-16 XML; JSON redaction |
| `a5320ee` | 2026-12-28 | WAF engine | Nine findings: multipart salvage budgets, delimiter ranges and boundary quoting; UTF-32 told apart from UTF-16; DOCTYPE salvage; JSON redaction |
| `800d9d7` | 2026-12-28 | WAF engine | `;` inside quoted boundaries; quote-blind fallbacks for boundaries and charsets; floods of empty file parts; DOCTYPE confined to the prolog; JSON redaction with NULs |
| `dd51633` | 2026-12-28 | WAF engine | The W3C XML 1.0 DTD grammar enforced; `>` inside a DOCTYPE; quote-aware comma splitting; the order of JSON salvage passes |
| `ef7bc63` | 2026-12-28 | WAF body processors | The stricter XML checks recorded as deviations in the differential tests (issue #139); one argument budget, `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit` and charset check shared by all lines of an NDJSON body |
| `6626167` | 2026-12-28 | WAF engine, HTTP, HTTP types, core | XML declaration skipping in linear time; bounds on multipart boundary probes; JSON salvage keeping literals and Unicode; HTTP/3 header limits, Rapid Reset, `STOP_SENDING` and non-blocking body dispatch; `OPTIONS *` keeping its authority; strict RFC 3986 URIs; one host canonicalization for routing and the WAF's presets |

### 3.3 The request-analysis layer and the ZIP decoder, 2026-12-29

These rounds reviewed `wafi-inspect` (the request analysis layer and its
decoders), the zstd decoder, the compute pool's fairness and the
classifier's queue. From the second round on, most findings were in the
ZIP/DEFLATE decoder (`crates/wafi-inspect/src/decode.rs`), which no live
request reached: over 17 rounds it grew from 670 to 17,703 lines, each
round emulating one more unzip implementation's reading of malformed
archives, until it was cut back to a bounded standard extractor
([engineering-lessons.md](../development/engineering-lessons.md) §4, issue #172).

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `9f38d91` | 2026-12-29 | zstd, WebSocket, compute pool, classifier, inspect | zstd sequence bounds; a WebSocket relay self-deadlock; permessage-deflate memory bounded; compute-pool fair share keyed per IPv6 /64 and computed exactly, so colluding clients cannot starve honest traffic; multipart, SSE and NDJSON framing in the streaming parser |
| `a6f3f51` | 2026-12-29 | inspect, zstd, cache, compute pool, classifier | 15 findings: multipart delimiters split across chunks; ZIP64 records and aliased directory entries; JSON depth limits; zstd table reuse; cache weight accounting under its lock; the classifier throttling (never passing) when its fair slice overflows |
| `829ce97` | 2026-12-29 | inspect, zstd, cache, compute pool, classifier | 14 findings: an out-of-bounds read in the multipart stream parser; spoofed ZIP64 markers; cache eviction across shards; zstd table work charged; the classifier failing open only under genuine external load |
| `db79b3e` | 2026-12-29 | ZIP, JSON salvage, zstd, classifier, WAF engine | ZIP64 and overlapping DEFLATE entries; JSON salvage with NUL in keys; zstd table budgets tied to input; audit redaction of matched values running when `sanitiseMatched` is set |
| `8eabf2d` | 2026-12-29 | TLS stream, classifier, ZIP, WAF engine | 15 findings: TLS ciphertext buffers kept bounded on partial writes, and a one-packet out-of-bounds panic before authentication; classifier queue self-contention failing open on timeout; ZIP self-extracting offsets; the WAF's value cache dropping oversized scratch buffers |
| `f79dffd` | 2026-12-29 | ZIP | DEFLATE streams of empty blocks; directory bounds as Go's `archive/zip` reads them; 32-bit end-of-directory fields |
| `8c6ea5b` | 2026-12-29 | ZIP | DEFLATE streams starting mid-byte; truncated directory records as Python's `zipfile` reads them; starvation between entries |
| `77eb18a` | 2026-12-29 | ZIP | ZIP64 extra fields as Python reads them; end-of-directory as OpenJDK finds it; per-block input budgets |
| `f32c047` | 2026-12-29 | ZIP | Stored-block fast paths; OpenJDK's ZIP64 redirection; quadratic ZIP64 extra-field parsing |
| `b15b057` | 2026-12-29 | ZIP | Output duplicated on retries; Info-ZIP's ZIP64 reading and end-of-directory window |
| `4bac125` | 2026-12-29 | ZIP, WAF engine | Decoy bombs in concatenated or polyglot archives exhausting the output cap; `ctl:requestBodyAccess` and `ctl:requestBodyProcessor` limited to phase 1, so a phase-2 rule cannot change how arguments were read mid-phase |
| `c663507` | 2026-12-29 | ZIP | 25 findings in the DEFLATE and directory handling |
| `9c41cab` | 2026-12-29 | zstd, ZIP | 28 findings: strict RFC 8878 zstd validation (block sizes, checksums, table churn); ZIP64 layouts of 7-Zip and minizip; DEFLATE budgets |
| `f2b69a7` | 2026-12-29 | ACME, zstd, ZIP | 46 findings: the ACME DNS hook run in its own process group and killed whole on timeout, its output capped; zstd frames with a reserved bit refused; 44 in the ZIP decoder |
| `b97b578` | 2026-12-29 | Packaging script, ZIP | The packaging script's `PGO` value validated and passed safely to the container; ZIP stored-span and DEFLATE scheduling |
| `30716a6` | 2026-12-29 | ZIP | 22 findings: RFC 1951 reserved symbols and header validation; ZIP64 size guards; stored-span coverage |
| `8456822` | 2026-12-29 | ZIP | 15 findings; the last round before the decoder was cut back (`21ebaa7`). This commit is kept as the archive of the multi-engine prototype (`git show 8456822:crates/wafi-inspect/src/decode.rs`) |

### 3.4 API security, GraphQL and gRPC, the semantic engine, body salvage, 2026-12-29 to 2026-12-30

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `fded957` | 2026-12-29 | API security engine | Ten findings of the first review of the contract-driven API engine ([security/api-contract.md](api-contract.md) §8): a `detect`-mode query deviation (`?extra=1`) ended evaluation before the `block`-mode body, BOLA and sequence checks; a cap of 32 headers let padding hide the real ones; verified token scopes and claims not passed on, so scope checks could not work; response checks not wired; case-variant duplicate parameters; and more |
| `eada139` | 2026-12-30 | XML, DTD, XPath | 19 findings: DTD content models bounded and their automata built in linear time; strict XML 1.0 characters, comments and prolog; XPath node-set comparisons linear and metered, a budget fallback that inspects the whole document instead of nothing, expression size capped for the 2 MiB stack, rule-bound `xmlns` prefixes |
| `f58316e` | 2026-12-30 | Semantic engine | Quadratic Base64 sub-run decoding; multi-layer encodings failing open at the depth limit; HTML5 mutation XSS (`</noscript >`), first-attribute-wins, JavaScript comments and line terminators in breakouts |
| `d1478b4` | 2026-12-30 | Semantic engine | Shell lexer bounds and bash syntax (arithmetic, `case`, `${IFS}`, prefix commands such as `nohup` and `exec`); template lexer bounds and Smarty, escapes and concatenation |
| `7bb815d` | 2026-12-30 | Semantic engine | Quadratic comment rescans in JavaScript breakout detection; more breakout delimiters; HTML raw-text elements |
| `3551f04` | 2026-12-30 | Semantic engine | JavaScript breakouts inside JSON-like values (`",1,alert(1))//`) without JSON false positives; comment floods kept linear; optional chaining |
| `d8322d4` | 2026-12-30 | Semantic engine | `'(alert(1))//` and `'?.(alert(1))//` breakouts |
| `ef70094` | 2026-12-30 | Semantic engine | Not a vulnerability but a regression of the rounds above: they had turned probe caps and lookahead budgets into Medium findings, raising benign false positives from 0.17% to 6.3%; a budget reached is now a notice ([engineering-lessons.md](../development/engineering-lessons.md) §5.1) |
| `8da2642` | 2026-12-30 | Body salvage | Floods of `X-` part headers starving the real Content-Disposition; non-evictable boundary candidates; UTF-16 and UTF-32 JSON; salvage inside deep JSON; an SSE byte-order mark split across chunks |
| `8ec3bcb` | 2026-12-30 | Body salvage | Decoy header lines starving Content-Disposition parsing; ambiguous file names exposed both as a file and as a form field; RFC 2231 sections with leading zeros or duplicates |
| `c90f242` | 2026-12-30 | Body salvage | A NUL anywhere in Content-Disposition makes the file name ambiguous (both views kept) |
| `1c32029` | 2026-12-30 | GraphQL, gRPC | 11 findings: duplicate JSON keys; strict gRPC compression and frame limits; strict Protobuf varints and tags; GraphQL transport conflicts, variable defaults, fragment multipliers and batch complexity; no 4,096-character cut or silent drop of values; gRPC streams inspected frame by frame |
| `753e41a` | 2026-12-30 | GraphQL, gRPC | Schema-less Protobuf sniffing recursing into groups and reserved fields; a UTF-8 panic in GraphQL path matching |
| `9ad58ca` | 2026-12-30 | GraphQL, gRPC | E10: no silent pass for padded values; a byte budget on projected names |
| `25ef639` | 2026-12-30 | API contract, BOLA, response scanning | Duplicate query, header and cookie values each validated; body checks not short-circuited on a non-JSON Content-Type; OpenAPI security requirements evaluated atomically, so an API-key caller cannot satisfy an OAuth scope; BOLA identifiers canonical; response scanning bounded and failing closed (502/503) on malformed or truncated JSON |
| `a2c78ed` | 2026-12-30 | API contract, BOLA, response scanning | Unknown OpenAPI security schemes fail closed; conflicting session cookies; leading-zero object IDs; case-variant duplicate JSON keys; a UTF-8 panic on `+json`; a short secret no longer hides an enclosing connection string |
| `dfbad30` | 2026-12-30 | API, response streaming, grammar engine | Kept from later review rounds after the complexity review: claim binding with duplicate parameters; secret redaction in response streams; bounded group depth in the declarative grammar engine; open-value tracking in the JSON sniffer |
| `ac0de65` | 2026-12-30 | Semantic engine | Quadratic scans on unclosed quotes, CDATA, server-side includes and RESP frames made linear; XML external entities and billion-laughs expansion bounded |

### 3.5 Module review, 2027-01-01 (released in v0.2.1)

Writing the [module documents](../modules/README.md) meant reading every
module's code; these were found that way and fixed before they were
described anywhere. All were released in v0.2.1, with the advisories
[GHSA-rcp9-4h8f-g482](https://github.com/huangyingting/wafi/security/advisories/GHSA-rcp9-4h8f-g482)
(memory and CPU),
[GHSA-pgj4-w8g6-vjpg](https://github.com/huangyingting/wafi/security/advisories/GHSA-pgj4-w8g6-vjpg)
(skipped protections) and
[GHSA-f48w-hcrv-6c33](https://github.com/huangyingting/wafi/security/advisories/GHSA-f48w-hcrv-6c33)
(identity and quotas).

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `52972c6`, `f5d8f3f`, `6ea5c60`, `241f23a` | 2027-01-01 | Edge protection | Bot-verification and DNS-blocklist caches and lookups without bounds; network bans found by scanning all of them; the XDP guard stopped when a table was full; challenge and intelligence endpoints outside the per-address budget |
| `ef7b377` | 2027-01-01 | Challenges | A clearance issued by one site was accepted by another |
| `8380c49`, `8db324c`, `8692b95` | 2027-01-01 | Shared state | A Redis that lost its data lifted bans and policies; a restart reverted a hand edit of the policy; publishes were not ordered. The first fix made each resync quadratic in the number of bans; the review before the release caught it |
| `cece202` | 2027-01-01 | WAF | A regular-expression search that reached its match limit let the request pass |
| `3b740d0` | 2027-01-01 | WAF | Answers that read no body were given before the WAF's body phase ran |
| `308d85a`, `1198d7a`, `d1343c0`, `4b3798b` | 2027-01-01 | gRPC | Only a call's first messages were judged; a message the WAF could not read was forwarded where it blocks |
| `57efa31`, `9d7c6dd` | 2027-01-01 | UDP | Name lookups held up the receive loop; a full session table refused new clients; a reload failed with `[[udp]]` configured |
| `022af6b`, `53409f8` | 2027-01-01 | HTTP/3 | Uploads were cut after a fixed total time; connections had no JA4, so JA4 rules did not apply |
| `357c164`, `dcb817e`, `46e7057`, `e994f09` | 2027-01-01 | API protection, login detection | Parameter checks compared every pair; a full BOLA table was scanned for each new entry; login flags were dropped once the local maps were full; IPv6 clients had a quota per address |
| `cf1cbf5` | 2027-01-01 | Authentication | Browser sign-in and bearer tokens shared a cached quota entry, so signing in replaced a caller's model list and limits |
| `7cb7420`, `9a84d7b` | 2027-01-01 | Logins, API | Failed logins whose credentials could not be read were not counted; bodies of operations without a schema were not compared with the URL's parameters |
| `e59b488` | 2027-01-01 | Tokens | A header declaring critical extensions (`crit`) was ignored |
| `837c539`, `ab5eb4f` | 2027-01-01 | Response cache | A request with a body could be answered from, or fill, the cache; header rules' values for one request were stored and served to others |
| `fd1aaf1` | 2027-01-01 | Headers | The `_` spelling of a header the gateway owns reached applications that read headers as CGI variables |
| `6b769ee` | 2027-01-01 | Antivirus | `fail_open` also passed bodies the scanner refused or did not answer for in time |
| `d815113`, `0a612d3`, `b682166` | 2027-01-01 | LLM, plugins | Buffered LLM and plugin bodies were outside the body budget; a site's `max_body_bytes` did not apply to its LLM routes; held plugin data was copied for every chunk |

### 3.6 Found while working the module review's issues, 2027-01-02 (released in v0.2.2)

Advisory [GHSA-mcv5-gp4f-5f6c](https://github.com/huangyingting/wafi/security/advisories/GHSA-mcv5-gp4f-5f6c).

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `b819a7b` | 2027-01-02 | Sensitive-data detectors | Two validators cut their match at byte offsets; `\d` also matches digits of other scripts, so such text made the detector panic and ended the request that carried or returned it |
| `f39ace1` | 2027-01-02 | LLM output checks | The scan for secrets split across the fields of a stream read the held text again for every event, far more than the response's size |
| `c2126f3` | 2027-01-02 | Login protection | A password sent without a user name, as in a password change, was not checked against leaked passwords |
| `da5bb61` | 2027-01-02 | WAF tuning | A client's parameter name was written unescaped into a suggested exclusion's TOML |

### 3.7 Second module review, 2027-01-02 (released in v0.2.3)

Advisory [GHSA-q3xj-777x-7vhh](https://github.com/huangyingting/wafi/security/advisories/GHSA-q3xj-777x-7vhh).

| Commit | Date | Area | What was found and fixed |
| --- | --- | --- | --- |
| `4b72543` | 2027-01-02 | Admin views | Rule statistics kept whole request paths per rule, so matching requests grew memory far beyond their size, until it ran out; events, the API inventory and the BOLA and sensitive-data tables kept unbounded client text too |
| `cdf319c`, `76c826d`, `264008e`, `542258b` | 2027-01-02 | WAF tuning | A client's parameter name, or a value read from a rule's log data, could make a suggested exclusion cover more than the parameter that matched |
| `4a268c5` | 2027-01-02 | gRPC | With `api.grpc` blocking and the WAF off or only detecting, a call's first messages were not judged |

## 4. Open

One entry, low severity, listed with its reason in
`crates/wafi-modsec/tests/data/ext_modsec_regression.known` (the other
entries there are documented deviations,
[waf/feature-parity.md](../waf/feature-parity.md#different-on-purpose)):

- A quoted operator argument spanning lines (a CR LF inside the quotes) is
  not read as ModSecurity v3 reads it (1 suite case).

Closed 2026-12-29 (issue #107): configuration errors v3 reports at load;
nested `Include` paths; response body access and the default
`SecResponseBodyLimit` (512 KiB) and `SecRequestBodyLimit` (128 MiB; both
were unbounded when not set); XML into ARGS (attributes and mixed text are
arguments, charged to `SecArgumentsLimit` and the argument budget;
namespace declarations are charged but, as before, not arguments); XPath in
`XML:` targets. Re-triaged as deviations: the multipart strictness and
arguments-limit entries (the engine is On by default; some expectations
hold for v3.0.14 only; `ARGS_COMBINED_SIZE` is an integer).

## 5. Third-party defects seen (not ours)

- **libmodsecurity 3.0.12** (Ubuntu's nginx connector): `@pmFromFile`
  misses `config.credentials` though `lfi-os-files.data` lists
  `.credentials`; multi-byte UTF-8 before a doubly encoded `<script` hides
  it from rules 941100/941160. Found while explaining the detection
  differences of the CRS-as-shipped against CRS-tuned comparison
  ([evaluation.md](../benchmarks/evaluation.md), scenario E11). Not yet reported
  upstream.
- **open-appsec**: its online learning can be taught to pass payloads
  ([waf/beyond-crs.md](../waf/beyond-crs.md)).
