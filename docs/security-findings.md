# Security findings register

Every security finding of the testing, audits and evaluation so far: what
it was, how it was found, the fix and its regression test, and its status.
The distilled rules and test-case catalog live in
[security-practices.md](security-practices.md); process and differential-test
lessons live in [engineering-lessons.md](engineering-lessons.md) and issues
#91, #94, #110, #111. The fixes are on `main` (`security/hardening` merged in PR #99).

**Severity.** High: a crash or a wrong security decision reachable from a
request. Medium: CPU or memory DoS, or wrong data. Low: a rare conformance
gap or a hardening item. **Owner of open items:** the security machine (the
other VM fixes security issues; performance work is this one's).

**Status at 2026-12-28 (`main`):**
every finding below is **fixed**, but for the low-severity ModSecurity
conformance gaps listed under "Open".

## 1. Found by testing (external suites, limits, fuzzing, differential tests)

| # | Severity | Finding | How found | Fix | Regression test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| T1 | High | ECMA-262 regex checker recursed without limit: about 10,000 `(` overflowed a 2 MiB stack and aborted the process (JSON Schema `format: regex`) | limits test on a 2 MiB-stack thread | `7fbdb3d` (nesting limited to 256) | `deep_nesting_is_refused_not_a_stack_overflow` | fixed |
| T2 | High | `@detectSQLi` / `@detectXSS` ran libinjection over the internal stand-in encoding instead of the request bytes: `GET /?q=1%a0OR%a01%3d1` passed CRS PL1 (942100) | ModSecurity v3.0.19 regression suite; a C build of libinjection 4.0.2 as oracle | `f347b7d` (byte entry points) | `crs_raw_bytes.rs` (403 through the gateway's CRS) | fixed |
| T3 | High | Multipart `filename*` took precedence over `filename`: `filename="shell.php"` with `filename*=utf-8''safe.jpg` hid the `.php` name from 933110, a full PL1 bypass of the upload rules | ModSecurity v3.0.19 regression suite (`variable-MULTIPART_FILENAME.json`, `variable-FILES.json`) | `5fbb631` | `crs_request_bodies.rs` | fixed |
| T4 | Medium-high | JSON argument names repeat the parent key with no byte budget: a 54 KB body (30 KB key, 4,096 children) cost 9.0 s of CPU with CRS PL1 | ModSecurity v3.0.19 regression suite (`request-body-parser-argument-budget.json`) | `b8e8f65` (names plus values ≤ max(8 × body, 64 KiB), JSON and XML; refused in 17 M instructions) | `exceeding_the_argument_budget_is_reported_as_an_error`, `the_limit_is_eight_times_the_body_and_at_least_64_kib` | fixed |
| T5 | Medium | Punycode decoding quadratic before any length check: 3.1 s for a 50 KB A-label, about 50 s for 200 KB (`format: idn-hostname`) | limits test timing long labels | `d1df19a` | four 200 KB names bounded at 10 ms | fixed |
| T6 | Medium | libinjection 4.0.2 XSS bypass, GHSA-r97g-xfh2-h3jj (`ja&Tab;vascript:`) | libinjection's data against our port and C 4.0.3 | `f347b7d` (4.0.3 ported; 0 differences on 253,872 inputs) | the oracle corpus | fixed |
| T7 | Medium | `t:base64Decode` strict where v3 is forgiving (`PHNjcmlwdD4` unpadded): bypass of 934100/934101 | ModSecurity unit tests | `eae0d6a`, `c0bef70` | unit suite | fixed |
| T8 | Medium | `t:htmlEntityDecode` decoded only `;`-terminated references (`javascript&#58alert(1)`): 35 XSS rules | ModSecurity unit tests | `eae0d6a` (v3.0.19's algorithm) | unit suite | fixed |
| T9 | Medium | `t:utf8toUnicode` leaked stand-in code points and didn't decode overlong forms (`\xc0\xbcscript` → `%uf7c0…` where v3 gives `%u003cscript`): 33 rules. Same class: `t:md5,t:hexEncode` dropped bytes about once in 7,000 values | ModSecurity unit tests; the stand-in audit | `4f22f79` (stand-ins map one to one) | `standin_bijection.rs` (`digests_hex_encode_in_full`), `utf8_to_unicode_reads_the_request_bytes_as_v3_does` | fixed |
| T10 | Medium | Multipart nested parts (GHSA-f2wv), duplicate Content-Disposition and parameter syntax | ModSecurity v3.0.19 regression suite | `b8e8f65` (v3.0.19's multipart processor ported whole) | regression suite | fixed (some strictness flags open, see Open) |
| T11 | Medium | `SecRequestBodyNoFilesLimit` not enforced for urlencoded, JSON and XML bodies | ModSecurity v3.0.19 regression suite | `4f22f79`; `c3baacf` (refused when no rule decided) | `bodies_over_the_no_files_limit_are_refused_or_inspected_in_part` | fixed |
| T12 | Medium | MMDB `networks()`: a tree whose nodes share children enumerated 2^32 paths and aborted on memory (operators' files, feed downloads) | crafted-file tests | `b509e5f` (walk bounded at 64 steps a node) | `mmdb_crafted.rs` | fixed |
| T13 | Low | `t:cssDecode` line continuations; `t:hexDecode` odd lengths; `t:base64DecodeExt` `=` in the middle | ModSecurity unit tests | `eae0d6a` | unit suite | fixed |
| T14 | Low | `@ipMatch`: IPv4-mapped addresses under `::ffff:0:0/96`; a NUL after the address could bypass a negated allow-list | ModSecurity unit tests | `eae0d6a` (a negated `@ipMatch` fails closed on a NUL) | `a_nul_byte_ends_the_address_unless_the_rule_is_negated` | fixed |
| T15 | Low–medium | `@pm` phrases with bytes ≥ 0x80 never matched; `@pmFromFile` couldn't read non-UTF-8 files | ModSecurity unit tests | `4f22f79` | unit tests in `operators/pattern.rs` | fixed |
| T16 | Low | `@verifyCC` / `@verifyCPF` / `@verifySSN` re-applied anchors at each rescan offset | ModSecurity unit tests | `4f22f79` | `rescans_keep_anchors_and_take_the_first_valid_number` | fixed |
| T17 | Low | `t:replaceComments`, `t:escapeSeqDecode`, `t:sqlHexDecode`, `t:removeComments` edge cases; `parity*7bit` were stubs; `t:normalisePath` with `name..`; XML internal subsets (DTD); `SERVER_NAME` from `Host` | ModSecurity unit and regression suites | `4f22f79`, `4b72d51`, `b8e8f65` | unit and regression suites | fixed |
| T18 | Low | Punycode whose only delimiter was the first character; `xn---b1ac0a` rewritten as `xn--b1ac0a` (two names normalised to one) | differential tests against `idna` 1.1 | `71e4294` | `encode(decode(x)) == x` on 100,000 bodies | fixed |
| T19 | Low | RESP negative lengths other than -1; DNS names not capped at 255 octets; MMDB repeated metadata keys, records pointing into the metadata | hiredis cases, MaxMind-DB bad data | `0e6ab2b` | `names_are_at_most_255_octets` and the reader tests | fixed |
| T20 | Low | MMDB tree record pointing into the 16-byte separator underflowed | while writing the fuzz target | `1a9de9f` | crafted-bytes test | fixed |
| T21 | Medium | Redis client `select!` cancel-safety: a cancelled read lost a reply and desynchronised the connection | code review | `9945b04` | cancel tests (#89) | fixed |

## 2. Found by the evaluation (2026-12-27/28)

| # | Severity | Finding | How found | Fix | Regression test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| E1 | Medium | A urlencoded, JSON or XML body over `SecRequestBodyNoFilesLimit` passed uninspected when no rule decided (v3 leaves it to a REQBODY_ERROR rule) | accuracy runs (body limits) | `c3baacf` | `bodies_over_the_no_files_limit_are_refused_or_inspected_in_part`, `a_body_error_rule_decides_before_the_no_files_backstop` | fixed |
| E2 | Medium | A multipart part cut short by a missing final boundary was dropped, though PHP and Go read it | accuracy runs (multipart) | `1e6b733` | `a_part_left_unterminated_is_inspected` | fixed |
| E3 | Medium | Decompression bomb: a gzip body decoded to the body limit regardless of its size, on the event loop | resilience scenario (R4, gzip bomb) | `2ca33ec`, `464955e` (`edge.max_decompression_ratio`, default 64 past 1 MiB; decoded on the WAF pool) | `a_decompression_bomb_is_refused_early`, `a_body_decodes_to_at_most_a_bounded_multiple_of_its_size` | fixed |
| E4 | Medium | `Connection: close` hid the Connection header from the WAF | smuggling probes (C2/C3) | `48bc33c` | `waf_sees_the_connection_header_the_client_sent` | fixed |
| E5 | Medium | The injection classifier failed open under a flood: one key filling the queue pushed other keys' prompts to "overloaded" and through unchecked | classifier scenario (L2) | `9a85f92` (per-key fair share; `Throttled` never passes) | `a_client_is_throttled_only_past_its_share_while_others_wait` | fixed |
| E6 | Low (false positive) | PL3: a PHP alias in `*_NAMES` counted one parameter twice (921180 parameter pollution) | paranoia curves (E4) | `0aee63a` | `one_parameter_with_a_php_alias_is_one_parameter`, `a_repeated_parameter_is_still_pollution` | fixed |
| E7 | Low (false positive) | Bodies of a type no processor takes are parsed into ARGS (fail-closed): 921150 on beacons once such types are allowed | E11 (CRS tuned for APIs) | `4979720` (`SecRequestBodyUnknownArgs Off` gives v3's handling; default unchanged); JSON sniffing, `parse_unknown_body` (one JSON document is read as JSON: 942550 and the semantic rules' beacon false positives) | `unknown_body_arguments`, `unknown_body_json_is_read_as_json` | by design, configurable |
| E8 | High | WAFFLED E14 (#126, `F-E14-1` multipart part header NUL, `F-E14-2` JSON NUL around/in keys): body-processor parse errors across `MULTIPART` (part headers, NULs, RFC 2231 `boundary*0`/`boundary*1`), `JSON` / `NDJSON` (NULs, broken quotes, truncation), `XML` (DTD internal subset, v1.1, KOI-7, broken tags, HTML5 `<?x>`), and `URLENCODED` dropped `ARGS_POST`/`FILES`/`XML:/*`, bypassing CRS when `200002` is off | WAFFLED corpus (E14) | `6eaabed` + Pass-30..35 (`wafi-inspect::model`, `wafi-inspect::xml`, `wafi-inspect::ir::parse_ndjson_body`: preserve `REQBODY_ERROR`/`URLENCODED_ERROR` and salvage fields/files/XML text nodes within shared `ArgumentBudget` & `SecArgumentsLimit`) | `waffled_malformed_bodies_are_refused_and_salvaged_for_crs`, `issue126_malformed_body_salvage_is_linear_and_stack_safe`, `issue126_malformed_bodies_flag_error_and_salvage_values`, `ndjson_shares_argument_limit_budget_and_charset_checks`, `issue126_salvaged_multipart_parts_are_redacted_in_audit_log` | fixed |
| E9 | High | WebSocket binary messages skipped the WAF: with message inspection on, a client sent its attack text with the binary opcode (or as a compressed or fragmented binary message) and it reached the upstream unjudged; any backend that reads binary messages as text (Node's `Buffer.toString()`, `JSON.parse` of the data, Python's `bytes.decode()`) took it | the 2026-12-29 evaluation's Autobahn analysis: the C5 block-mode failures were all text messages (frame stats, opcode 1), the binary cases passed because binary was never judged | `wafi-core: WebSocket binary messages judged by the WAF` (feat/ws-binary): per-site `websocket.binary`, default `"waf"` judges every binary message as text (invalid UTF-8 read as U+FFFD); opt-in `"limits"` still judges valid-UTF-8 binary as text (docs/gateway.md) | `attack_text_sent_as_binary_is_refused_by_default`, `binary_messages_are_judged_as_the_site_chooses`, `binary_limits_judge_utf8_and_keep_every_limit` | fixed |
| T22 | Low (regression) | Pass-28 lexer hardening (`7bfa289`) kept `at_logical_line_start = false` across top-level `\\`+newline, breaking `stray_backslashes_are_ignored` (#128) | `cargo test --release -p wafi-modsec` (#128) | `#128` (`Lexer::next_top_level_token()` allows directive recognition only between completed directives while preserving Pass-28 smuggling invariants) | `stray_backslashes_are_ignored`, `issue128_top_level_stray_backslash_preserves_pass28_invariants` | fixed |
| E10 | High | GraphQL / gRPC values (#151) silently passed: the API guards called `Engine::detect`, which drops incomplete inspections (#158), so a GraphQL argument or gRPC field padded past a scan window (an LDAP injection inside 60 KB of text) was a clean pass. Projected names repeat a long field name or variable key per value: 1,024 arguments of a 50 KB field name held 50 MB. (The 4,096-character cut and silent drops of the same values were fixed with Batch 6C, `1c32029`.) | review of `api/protocols.rs` (#158 class) | first the guards judged values with the `@detectSemantic` operator's policy (findings and structural budgets refuse; other incomplete inspections are detect-mode notices, never blocking alone); then GraphQL values and the first gRPC frames' fields became WAF rule targets (`GQL_ARGS`, `GQL_VARS`, `GRPC_FIELDS`) inspected by the canonical semantic rules (one policy: tiers, structural budgets, incomplete inspections logged and scored, audit), the guard still judging the gRPC frames that stream after the WAF's phase; projected names and values are held to 8 x the request (at least 64 KiB), past it the request is refused | `api::protocols::tests` (padded gRPC field is not a clean pass; projection byte budget); `canonical_semantic_rules_inspect_protocol_values` (padded GraphQL argument, variable and gRPC field logged and scored); `grpc_issue_151_protobuf_method_policy_and_semantic_blocking` (live) | fixed |
| E11 | High | The LLM API's CRS settings acted on every site: the rule that takes the injection rule families (SQLi, XSS, RCE, PHP, LFI/RFI, Java, generic, protocol) off the arguments of completion and embedding requests matched by path alone (`/v1/chat/completions`, `/v1/embeddings`, `/openai/deployments/<name>/...`), so a reverse-proxy site serving such a path itself (a proxied OpenAI-compatible service, or any app using those paths) had its request arguments out of those rules: `POST /v1/chat/completions` with `1' UNION SELECT ...` in a JSON value reached the upstream under CRS PL1 | integration review of the WAF assembly (2026-12-30) | `wafi-core: the LLM API's CRS settings act on its sites alone`: the gateway generates those settings for the LLM sites' hosts only (every request when there are no sites); proxy and file sites keep CRS's defaults; the global file is gone (a wafi-modsec test fixture now) | `llm_settings_act_on_llm_sites_alone` (the same SQLi body refused on a proxy site, passed as a prompt on the LLM site), `llm_settings_match_the_modsec_fixture` | fixed |

## 3. Security audit passes (the security machine)

Each pass reviewed a part of the code for a class of attack and fixed what
it found, with tests (the commit messages list each finding):

| Commit | Date | Pass |
| --- | --- | --- |
| `c91129c` | 2026-12-23 | Security review fixes: WAF body phase, crawler verification, schema paths |
| `307ec7f` | 2026-12-23 | Gateway SIEM export of security events |
| `d8e6769` | 2026-12-25 | security: Pass-12 hardening across protocols, HTTP/WAF/cache, SSRF/auth, Wasm, and LLM guard |
| `51a9303` | 2026-12-25 | security: pass-10 hardening across DB protocols, HTTP proxy/WAF, SSRF, and LLM guardrails |
| `baf3a5f` | 2026-12-25 | security: Pass-8 hardening (Pg/MySQL sync-barrier & SQL lexer, SecLang AST allowlist, Unicode TR15/UTS#39 & full-tree LLM guardrails, SSRF/redirect locks) |
| `970b5b5` | 2026-12-25 | security: fix Pass-7 findings across core, modsec, llm, controller, common, gateway |
| `0fe4be9` | 2026-12-25 | security: fix Pass-6 Wave 6C alerts across wafi-llm, wafi-wasm, and wafi-common |
| `8a99a2e` | 2026-12-25 | security: harden DB charset guards, policy provenance, SecLang patches, and role-scoped refs |
| `ad528ef` | 2026-12-25 | security(wafi-core): fix Pass-6 Wave 6B-1 cache, Content-Type, gRPC, and response-rule issues |
| `abdc949` | 2026-12-25 | security(wafi-http): mitigate H2 tiny-DATA/SETTINGS floods and H1 Slow-POST/preface timeouts |
| `1040bb3` | 2026-12-25 | security: harden MySQL charset/UTF-8, XML parser, policy API, admin RBAC, LLM guard, and OAuth provider scoping |
| `5d35104` | 2026-12-25 | security: fix pass-4 findings in modsec ValueCache, SQL/Redis proxies, and Host validation |
| `a216956` | 2026-12-25 | security: fix pass-3 protocol, routing, XFF, header, and JA4 bypasses |
| `505ebc8` | 2026-12-25 | security: fix pass-2 SQL/MySQL/Postgres protocol and Connection-header bypasses |
| `a13b551` | 2026-12-25 | fix(security): harden Postgres, MySQL, and Redis L4.5 protocol inspectors |
| `2da32d8` | 2026-12-25 | security: harden wafi-http and wafi-core against all 9 audit findings |
| `361eed4` | 2026-12-26 | security(multi_literal,modsec): bound output storage with dictionary-suffix links and deduplicate @pm phrases |
| `7418da4` | 2026-12-26 | Add cross-crate security-discovery test suites and fix auth credential stripping |
| `15a4214` | 2026-12-26 | security(modsec,llm,auth): Wave-22 persistent collections, chains, and cross-segment guardrails |
| `fa5a142` | 2026-12-26 | security(wave-21): harden LLM numeric/head-tail/long-secret/input cross-scans, ModSec Content-Type parsing, and RFC 9110 auth schemes |
| `16b572b` | 2026-12-26 | security(llm,modsec): wave-20 hardening for cross-segment scanning, tool JSON, [DONE] finalization, and Content-Type parsing |
| `23f694e` | 2026-12-26 | wafi-modsec: keep wave-18's comma-folding checks, restore v3's multipart boundary quoting |
| `d78b274` | 2026-12-26 | security(wave-19): harden Content-Type RFC 9110 validation and LLM cross-segment streaming guard |
| `0be2b20` | 2026-12-26 | security: Wave-17 hardening across tar PAX, deflate polyglot, XML/AV Content-Type, and LLM zero-leak streaming |
| `74767ce` | 2026-12-26 | security: fix Pass-16 findings across XML, deflate, WS, X.509, Content-Type, and LLM guardrails |
| `79d9224` | 2026-12-26 | security: fix Pass-15 response WAF, LLM guardrail, PG allowlist gaps and add invariant test matrices |
| `6c7817f` | 2026-12-26 | security: pass-14 hardening across DB protocols, WAF response inspection, HTTP/3, redirect listener, and LLM guards |
| `964e013` | 2026-12-26 | security: pass-13 hardening across protocols, core, wasm, common, and llm |
| `4986654` | 2026-12-27 | security(modsec): pass-25 lexer/parser/audit hardening and O(N) DoS bounds |
| `2273497` | 2026-12-27 | security(modsec): pass-24 hardening for lexer caps, chain recovery, multipart audit, and cmdLine |
| `45838d2` | 2026-12-27 | security(modsec): fix Pass-23 lexer/parser DoS & smuggling and multipart audit redaction |
| `8f156b5` | 2026-12-27 | security(modsec,bench): fix Pass-22 audit redaction, parser/lexer smuggling, and eval script hardening |
| `fe9c4b6` | 2026-12-27 | security(modsec): pass-21 audit CD-span tracks, lexer smuggling, and parser chain recovery |
| `732678f` | 2026-12-27 | security(modsec,bench): harden Pass-19 parser, audit redaction, and eval scripts |
| `aa110ba` | 2026-12-27 | security: pass-18 hardening for WS WAF headers, multipart audit redaction, and modsec parser |
| `3b93f96` | 2026-12-27 | security: Pass-17 hardening across LLM WAF, audit redaction, ctl init, and SecLang parser |
| `3023f5d` | 2026-12-27 | security: fix Pass 16 findings across proxy, modsec parser/audit, and bench scripts |
| `a7bfa3a` | 2026-12-27 | security(modsec,common): fix Pass-13 parser, audit redaction, and SIMD Path soundness issues |
| `626a4db` | 2026-12-27 | security(modsec): pass-12 parser recovery and audit redaction hardening |
| `ec2262d` | 2026-12-27 | security: fix Pass-11 parser, audit redaction, and sync primitive issues |
| `8aa9ce5` | 2026-12-27 | security(modsec): fix pass-10 base64, parser, audit redaction, and XML DoS issues |
| `9ecd2e3` | 2026-12-27 | security(modsec): fix pass-9 base64/parser/json/audit findings |
| `18eb058` | 2026-12-27 | security(modsec): pass-8 hardening for OpenSSL base64, parser chain, XML/CFWS/JSON audit redaction and OOM/DoS |
| `9ad7810` | 2026-12-27 | security(modsec): pass-6 hardening for Base64 CTE, chain fallback, and O(N) non-destructive audit redaction |
| `96feddf` | 2026-12-27 | wafi-modsec: Pass-5 security hardening for ruleset chains, parser, multipart Base64, and audit redaction |
| `254c674` | 2026-12-27 | security(modsec): fix Pass 4 parser, ruleset, multipart, and audit redaction findings |
| `55b213b` | 2026-12-27 | security: pass 3 hardening across unix_sys, multipart, PCRE, parser, chains, and audit sanitisation |
| `5a954c7` | 2026-12-27 | security: fix 15 Pass-2 findings across json_schema and wafi-modsec |
| `84ae813` | 2026-12-27 | security: fix 22 findings across wafi-common, wafi-core, and wafi-modsec |
| `6626167` | 2026-12-28 | security: fix Pass-35 audit findings across modsec, http, http-types, and core |
| `8456822` | 2026-12-29 | security(inspect): Passes 36–52 ZIP/DEFLATE multi-parser hardening (archived final 17,703-line prototype before #172 Option-A simplification to bounded standard ZIP extractor; lessons recorded in `engineering-lessons.md` §4) |
| `dd51633` | 2026-12-28 | security(modsec): harden XML/DOCTYPE, multipart CT, and JSON salvage (Pass-34) |
| `800d9d7` | 2026-12-28 | security(modsec): fix Pass-33 multipart, XML, JSON, and audit redaction findings |
| `a5320ee` | 2026-12-28 | security(modsec): fix Pass-32 multipart, wide-XML, DOCTYPE, and JSON audit findings |
| `3664a6d` | 2026-12-28 | security(modsec): harden multipart/XML salvage and JSON audit redaction (Pass-31) |
| `08336c9` | 2026-12-28 | security(modsec): harden #126 salvage boundaries, wide XML, and audit redaction (Pass-30) |
| `9aabcac` | 2026-12-28 | wafi-modsec: restore top-level stray backslash recovery while preserving Pass-28 smuggling invariants (#128) |
| `3b1be9b` | 2026-12-28 | security: fix Pass-29 mTLS, H2/H3 authority, LLM scheduler, audit log, and ModSec parser findings |
| `7bfa289` | 2026-12-28 | security: fix Pass-28 guard, audit redaction, and modsec lexer/parser invariants |
| `809f8fc` | 2026-12-28 | security: fix Pass-27 findings across http, cache, guard/llm, audit, lexer, and parser |
| `f0ff951` | 2026-12-28 | wafi-http: an idle HTTP/2 connection gives back its stream state |
| `c5a05d1` | 2026-12-28 | security(modsec,llm): Pass-26 lexer/parser/audit O(N) & LLM queue hardening |

## 4. Open

Low severity, listed with its reason in
`crates/wafi-modsec/tests/data/ext_modsec_regression.known` (one low entry;
the others there are documented deviations):

- A quoted operator argument spanning lines (1).

Closed 2026-12-29 (#107): configuration errors v3 reports at load, nested
`Include` paths, response body access and the default
`SecResponseBodyLimit` (512 KiB) and `SecRequestBodyLimit` (128 MiB; both
were unbounded when not set), XML into ARGS (attributes
and mixed text are arguments, charged to SecArgumentsLimit and the budget;
namespace declarations are charged but, as before, not arguments), XPath
in `XML:` targets. Re-triaged as deviations: the
multipart strictness and arguments-limit entries (engine On by default,
v3.0.14-only expectations, ARGS_COMBINED_SIZE as an integer).

Owner: the security machine.

## 5. Third-party defects seen (not ours)

- **libmodsecurity 3.0.12** (Ubuntu's nginx connector): `@pmFromFile`
  misses `config.credentials` though `lfi-os-files.data` lists
  `.credentials`; multi-byte UTF-8 before a doubly encoded `<script` hides
  it from 941100/941160 (docs/evaluation.md, E11 follow-up). Not yet
  reported upstream.
- **open-appsec**: its online learning can be taught to pass payloads
  (docs/waf-beyond-crs.md).
