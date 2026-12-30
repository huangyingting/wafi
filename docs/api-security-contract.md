# Unified Contract-Driven API Security Architecture

Design and industry research for WaFi's contract-driven API security engine
(`crates/wafi-core/src/api/`: `mod.rs`, `bola.rs`, `sensitive.rs`,
`protocols.rs`; wired in `edge_guard.rs`, `site_proxy.rs` and `admin.rs`).
Tracks issues #169, #149, #141, #82, and #57.

A site's API protection is configured in the security policy as the
`api` key of the site's attachment, `[sites.<name>.api]`, keyed by the
site's `name` in gateway.toml (or in a profile that attachment names;
docs/gateway.md, **Configuration model** and **APIs**; #175). It is per
site, not per route or global: a route attachment or `[defaults]` setting
`api` is refused, because the protection's state is the site's. Its
contract is matched in the edge guard against the request's path after
the site's rewrites and before a route's `strip_prefix` (normalized:
percent-decoded, dot segments and `;` parameters resolved). The policy
compiles it into `SitePolicy::api` and hot-reloads it (a changed policy
file, a version published over the admin API, the `openapi` or
`descriptor_set` file changing on disk). It is the gateway's only check of
request bodies against JSON Schemas (the policy's earlier per-route
`schemas` were removed 2026-12-30).

What survives, by site name:

| Change | The site's `SiteApi` (inventory, BOLA trackers and baselines, sensitive-data baselines, runtime contract edits) |
| --- | --- |
| a policy reload, the site's `api` and its files unchanged | kept, whatever else changed |
| the site's `api` or a file it names changed | built anew (`SiteApi::reuse_or_build`): empty inventory, trackers and baselines; the contract from the runtime edits persisted in `state_dir/api-contracts/<name>.json`, else `openapi` and `endpoints`; with Redis, the contract its peers share |
| a gateway.toml reload or restart (a new process) | as a change: the in-memory state starts empty, the persisted edits and Redis's contract are applied |
| the site renamed | as a new site: its persisted edits stay in the old name's file |

The admin API's `?site=` is the site's `name`. Below, `[sites.api.X]`
stands for `[sites.<name>.api.X]`.

## 1. Core thesis: Security = Contract Diff

Signature WAFs and semantic injection engines (`wafi-semantic`) catch malformed
syntax (SQLi, XSS, SSTI, RCE, XXE). API attacks — **BOLA/IDOR (OWASP API1)**,
**Broken Authentication (API2)**, **BOPLA / Mass Assignment & Excessive Data
Exposure (API3)**, **BFLA (API5)**, **Business-Flow Skipping (API6)**, and
**Shadow / Zombie / Drifted APIs (API9)** — are syntactically valid HTTP
requests carrying well-formed JSON and often valid tokens.

Rather than piling up heuristic keyword lists or app-specific rules, WaFi treats
every API security check as a **structured diff against a single compiled
`ApiContract` IR**:

- **Isomorphic dual sources (Cloudflare Schema Profile model)**: both explicit
  **OpenAPI 3.x** specs and the **traffic-learned `ContractLearner`** compile
  into the **same `ApiContract` representation**. Every downstream control
  (validation, reconciliation, auth posture, BOPLA, BOLA, sequence integrity)
  consumes one IR regardless of whether the contract was authored or learned.
- **Zero-rule generality**: object ID slots (`ObjectSlot`), auth requirements,
  expected parameter types, `readOnly`/`writeOnly` property boundaries,
  deprecation status, and prerequisite flows derive from the contract rather
  than hardcoded parameter-name or path-keyword tables.

## 2. Industry comparison & five key architectural lessons

Comparison against **Cloudflare API Shield**, **Salt Security**, **Akamai API
Security (Noname)**, **Traceable**, and **Wallarm**:

| Capability | Industry pattern | How WaFi implements it cleanly in-process |
| --- | --- | --- |
| Unified Schema Profile | Cloudflare: Schema Learning and OpenAPI Validation emit the same profile type | `ContractLearner` and `Spec::compile` share the same `ApiContract` / `EndpointContract` IR |
| Fast routing | Radix/segment trie instead of linear regex scan | `PathTrie` (literal segments beat `{param}` segments; O(path depth), zero regex backtracking; a path matching no template exactly is matched again with literals compared without regard to ASCII case, so case-blind applications cannot be reached around an operation's contract) |
| 1-shot BOLA (API1) | Kong/OPA/Envoy claim binding; Cloudflare parameter-location pollution | OpenAPI `x-wafi-bind` claim binding (`principal.id` / claim match) + **Parameter Location Conflict** check (same parameter name with conflicting values across path/query/header/cookie/body) |
| Low-and-slow BOLA (API1) | Traceable/Salt object lineage | Per-session **128-byte Object Provenance Bloom Filter** recording hashes of response-issued object IDs (zero raw IDs stored); flags requests touching unissued IDs |
| Volumetric / Enumeration BOLA (API1) | Cloudflare per-endpoint outlier vs session baseline; Wallarm BOLA trigger | Bounded **64-byte `MiniHll`** per `(actor, endpoint, slot)` + **per-endpoint online EWMA/variance baseline** (e.g. P99=1 on `/users/{id}/cards` vs P99=80 on `/products/{id}`) + adjacent numeric stepping (`1 <= |Δ| <= 2`) + `401/403/404` probing ratio + Redis native HLL (`PFADD`/`PFCOUNT`) cross-instance sync |
| BOPLA (API3) | Salt/Noname/OpenAPI strict schema | Request-side OpenAPI `readOnly: true` & `additionalProperties: false` enforcement (blocks Mass Assignment); response-side `writeOnly: true` & undeclared field checks (bridges #82/#147) |
| Auth Posture & BFLA (API2/API5) | Cloudflare Authentication Posture + OpenAPI `security` scopes | Enforces OpenAPI `security` & required scopes/roles; tracks per-endpoint historical auth ratio so an endpoint that is normally authenticated returning unauthenticated `200 OK` triggers an **Auth Posture Regression** alert even with no OpenAPI spec |
| Sequence Integrity (API6) | Cloudflare Sequence Mitigation | Compact per-session **64-bit visited-endpoint bitmask** checking contract-declared (`x-wafi-requires`) or learned prerequisite endpoints (e.g. `POST /checkout` requires prior `POST /cart`) |
| Shadow / Zombie / Drift (API9) | All major WAAPs | Four-state lifecycle reconciliation (`documented_active`, `drifted`, `shadow`, `zombie` via `deprecated: true`, inactivity TTL, or `/v1` vs active `/v2` coexistence), 404 scanner-noise filtering, OpenAPI Patch export, and one-click reload-free virtual patch blocking |

## 3. Unified `ApiContract` IR & two-plane execution

```text
OpenAPI 3.x (YAML/JSON) ──┐
                          ├──► ApiContract (immutable, Arc-shared)
ContractLearner (traffic) ┘       ├─ PathTrie (O(depth) segment trie)
                                  └─ EndpointContract (indexed by ID & method)
                                       ├─ AuthContract      (Public | Required(schemes, scopes))
                                       ├─ ClaimBindings     (slot -> principal.id / header claim)
                                       ├─ ParamContracts    (path/query/header/cookie + JSON Schema)
                                       ├─ BodyContracts     (per Content-Type + JSON Schema + readOnly paths)
                                       ├─ ResponseContracts (status codes + Content-Type + writeOnly paths)
                                       ├─ ObjectSlots       (contract-derived ID slots for BOLA & Provenance)
                                       ├─ SequenceRequires  (prerequisite endpoint bitmask)
                                       └─ LifecycleMeta     (deprecated, api_version, x-wafi-bola overrides)
```

### Inline fast-path vs post-response async split

1. **Inline ingress check (< 5 µs, request headers + optional body)**:
   - `PathTrie::match_request(method, path)` → exact `EndpointContract` + extracted path parameters.
   - `AuthContract` / BFLA scope check & `ClaimBinding` (`x-wafi-bind`) 1-shot BOLA check.
   - **Parameter Location Conflict** check (path vs query vs header vs cookie vs body value conflict on any contract parameter name).
   - Typed `path`, `query`, `header`, and `cookie` parameter validation via `wafi_common::json_schema` (#141).
   - `BodyContract`: Content-Type check, JSON Schema validation (rejecting duplicate JSON keys), and **`readOnly` Mass Assignment** check.
   - `SequenceContract` prerequisite bitmask check for authenticated/tracked sessions.
   - Active BOLA block-window lookup (`check_blocked`, O(1) sharded map read).
2. **Post-response async observer (zero added TTFB)**:
   - `Inventory` & `ContractLearner` update (404/405/501 filtered so scanners cannot pollute Shadow APIs; distinct source IP cardinality via `MiniHll`, top-5 sources, notable headers, exact statuses, auth ratio).
   - **Auth Posture Regression** check (normally-authenticated endpoint returning unauthenticated `2xx`).
   - `ResponseContract` status/Content-Type check (and optional `writeOnly` field check when response body is inspected).
   - **Object Provenance Bloom** update for response-issued IDs on contract `ObjectSlot`s.
   - **BOLA** update (`MiniHll` + per-endpoint baseline + stepping + `401/403/404` probing ratio + Redis HLL sync).

### Unified `ContractDeviation` & granular enforcement

Every deviation emits a typed `ContractDeviation` (`kind`, `status`, `reason`, `severity`, `signal`, `points`):

| `DeviationKind` | Default action (`Mode`) | Reputation signal |
| --- | --- | --- |
| `UnknownEndpoint` (Shadow path/method) | follows site `mode` | `api_violation` |
| `DeprecatedOrZombie` | `detect` | `api_violation` |
| `AuthViolation` / `BflaScopeViolation` | follows site `mode` | `auth_failure` / `api_violation` |
| `ClaimBindingMismatch` (1-shot BOLA) | follows site `mode` | `bola_suspect` |
| `ParamLocationConflict` (BOLA pollution) | follows site `mode` | `bola_suspect` |
| `ParamValidation` (missing / bad type / format / enum / range) | follows site `mode` | `api_violation` |
| `SchemaDrift` (undeclared query/header/body/status/CT) | follows site `mode` | `api_violation` |
| `ReadOnlyMassAssignment` (BOPLA request) | follows site `mode` | `api_violation` |
| `WriteOnlyDataExposure` (BOPLA response) | `detect` | `api_violation` |
| `SequenceViolation` | `detect` | `api_violation` |
| `AuthPostureRegression` | `detect` | `api_violation` |
| `BolaAnomaly` (enumeration / stepping / probing / unissued object) | follows `bola.mode` | `bola_suspect` |

Operators can override any individual deviation kind via `[sites.api.policy]`
(`off | detect | block`) without turning off the rest of the contract.

## 4. Security & memory invariants

- **Zero raw object IDs or raw session cookies persisted**: object IDs and
  session cookies are hashed immediately with a process-local keyed `RandomState`
  before insertion into `MiniHll`, Bloom filters, or Redis HLL keys.
- **Strictly bounded state**:
  - `Inventory`: capped at `max_endpoints` (default 1,000), ignores `404/405/501`,
    evicts single-hit catch-all noise first, caps `params` (32), `headers` (16),
    `content_types` (8), `exact_statuses` (16), `top_sources` (5).
  - `BolaTracker`: capped at `max_entries` (default 50,000); ~160 bytes per entry
    (64B `MiniHll` + fixed counters); evicts expired windows first, then
    lowest-activity unalerted entries so attackers cannot evict their own active
    alert state by flooding noise.
  - `SessionState` (Object Provenance Bloom + Sequence Bitmask): capped at
    `max_sessions` (default 50,000); ~160 bytes per session (128B Bloom + 64-bit
    sequence mask + expiry).
- **Zero regex DoS on routing**: `PathTrie` matches in O(path segments) without
  regex evaluation on the request path.

## 5. OpenAPI extensions supported

All extensions are optional; standard OpenAPI 3.0 / 3.1 specs work out of the box:

- `x-wafi-object-id: true` on a parameter schema: explicitly mark a query/header
  parameter as a BOLA/Provenance `ObjectSlot`.
- `x-wafi-pagination: true` on a parameter schema: explicitly exclude a numeric
  parameter (e.g. `page`, `limit`, `offset`) from BOLA `ObjectSlot` inference.
- `x-wafi-bind: "principal.id"` (or `"header:<name>"`) on a parameter: enforce
  1-shot identity-to-object claim binding (`x-wafi-bind-bypass-scopes: ["admin"]`
  allows admin principals to access arbitrary IDs).
- `x-wafi-requires: ["POST /v1/cart"]` on an operation: require prerequisite
  endpoint(s) in the session's sequence mask before this operation.
- `x-wafi-bola: { distinct_ids: 10, sequential_hits: 5, mode: "block" }` on
  an operation: per-endpoint BOLA threshold override directly in the contract.

## 6. Governance Admin API

- `GET /admin/v1/api/inventory?site=<name>`: four-state reconciled asset view
  (`documented_active`, `drifted`, `shadow`, `zombie`, `documented_idle`),
  drift diffs, auth posture, distinct/top sources, BOLA tracker summary, and
  backward-compatible `endpoints` + `not_recorded` fields.
- `GET /admin/v1/api/openapi?site=<name>`: full discovered OpenAPI 3.0.3 draft
  (with inferred parameter types and `x-wafi-object-id` annotations).
- `GET /admin/v1/api/openapi/patch?site=<name>`: minimal OpenAPI 3.0.3 diff
  covering only discovered `shadow` endpoints and `drifted` additions.
- `POST /admin/v1/api/inventory/block?site=<name>`: installs a live, reload-free
  virtual `Patch` (`Conditions { host, method, path_regex }`) blocking a chosen
  shadow or zombie endpoint (`Role::SecurityAdmin`).
- `GET / PUT /admin/v1/api/contract?site=<name>`: inspect or atomically hot-swap
  the site's complete OpenAPI 3.x contract (JSON or YAML) via lock-free `CurrentOption`.
- `POST / DELETE /admin/v1/api/endpoints?site=<name>`: dynamically add, update,
  promote (from Shadow API), or retire individual custom API endpoints at
  runtime without restarting (also supported statically via `[[sites.api.endpoints]]`).

## 7. Zero-rule-fitting validation against 2020–2026 CVEs

The 2020–2026 API Security CVEs come from wafi-datasets' `api_security`
split (`02_splits/api_security/cves_api_security.jsonl.zst`, and
`cves_api_security_temporal.jsonl.zst` for 2025–2026: IDOR/BOLA,
Auth-Bypass/BAC, Shadow/Sensitive Exposure, and Parameter-Abuse/Drift),
scored by `cargo run --release -p wafi-core --example api_cve_eval -- --cves <file>`
(docs/evaluation.md). Integration tests in
`crates/wafi-core/tests/api_security.rs` validate the engine by declaring only
clean, normal application OpenAPI contracts (zero CVE signatures) and verifying
that benign traffic passes with 0% FPR while real CVE traces are caught purely
by `UnknownEndpoint`, `AuthViolation`, `SchemaDrift`, `ReadOnlyMassAssignment`,
`ParamLocationConflict`, `ClaimBindingMismatch`, `SequenceViolation`, and
`BolaAnomaly`.

## 8. Review & hardening log

### Round 1 adversarial review (PR #170, commit `572c6e7`, 2026-12-29)

| # | Severity | Finding | Root-cause lesson & fix |
| --- | --- | --- | --- |
| 1 | **P0** | Detect-mode short-circuit (`?extra=1` caused `check_request` to return `Err` before attaching `ApiOperation`, skipping Body `readOnly`, ClaimBinding, Sequence & BOLA) | Added `Spec::evaluate_request -> CheckOutcome { matched, deviations }`; `edge_guard.rs` evaluates every deviation by `action_for` and always attaches `ApiOperation` unless a `Block` fires |
| 2 | **P0** | 32-header cap in `edge_guard.rs` let 32 `X-Pad-*` headers hide `Cookie`, declared headers, or BOLA pollution headers | Removed the ad-hoc 32-header cap; collect all UTF-8 headers bounded by the HTTP server framing limit |
| 3 | **P0** | `edge_guard.rs` passed empty `principal_scopes` / `claims`, breaking live BFLA scope checks and `x-wafi-bind: "claim:*"` | Extended `wafi_core::ext::Principal` with `scopes` and `claims`, populated in `wafi-auth` from verified OAuth tokens, and forwarded in `edge_guard.rs` |
| 4 | **P0** | `check_response_contract` (`writeOnly` BOPLA + response status/CT drift) and `ProvenanceBloom` feeding were not wired on proxied responses | Wired zero-buffer status/CT contract checks in `edge_guard.rs::record_post_response` and bounded (`<= 256 KiB`) JSON body inspection for `writeOnly` & `ProvenanceBloom` in `site_proxy.rs` |
| 5 | **P1** | `ParamLocationConflict` missed case-insensitive duplicate query params (`?id=1&ID=2`), `path`/`query` vs `Cookie`/`Header`, case-insensitive JSON body key conflicts, and `application/*+json` request body schemas | Hardened all cross-location conflict pairs case-insensitively and compiled `*+json` body schemas |
| 6 | **P1** | `AuthPosture` unconditionally treated raw `Authorization` headers as authenticated regardless of `require_verified_principal` | Unified `authenticated` definition with `api.config.require_verified_principal` |
| 7 | **P1** | Admin contract writes lacked operator audit logs, 4 MiB body cap, collision-free `api_inventory_block` patch IDs, OpenAPI `servers` base-path stripping on `DELETE /endpoints`, and restart persistence | Added `admin::record` audit trails, 4 MiB cap on `PUT /contract`, 8-hex SHA-256 suffix on block patch IDs, base-path stripping in `remove_endpoint`, and atomic `<state_dir>/api-contracts/<site>.json` persistence |
| 8 | **P1** | `ContractLearner` threshold `>= 5` could misclassify small `page=1..6` pagination as `x-wafi-object-id`; `Operation.id` `saturating_add` could collide with `u16::MAX` sentinel | Raised non-UUID inferred slot gate (`>= 12`, excluding small `0..=20` integer ranges) and enforced `< u16::MAX` operation limit in `Spec::compile` |
| 9 | **P2** | `collect_flagged_paths` traversed `allOf` but not OpenAPI 3.1 `oneOf` / `anyOf` | Added `oneOf` and `anyOf` traversal for `readOnly` / `writeOnly` |
| 10 | **P2** | No ASan + libFuzzer target covering `ApiContract` / `PathTrie` / `BolaTracker` | Added `fuzz/fuzz_targets/api_contract.rs` + seeds and verified 60s ASan fuzz clean (40,079 runs, 4 workers, 0 crashes/hangs) |

**Round 1 closure verification (2026-12-29):** all 10 items fixed and covered by
regression tests (`wafi-core` `api::tests` 5/5, `tests/api_security.rs` 11/11 on
both SIMD and `WAFI_SIMD=portable`, `wafi-auth` 17/17, `wafi-gateway`
`edge_security` `api_*` 4/4, `api_cve_eval` 2,153/2,157 positive contract & 8/8
IDOR traversal at 0.00% FPR, and `api_contract` 60s ASan libFuzzer 40,079 runs
with 0 failures).

### Round 2 production polish & #141 closure (PR #170, 2026-12-29)

- **#141 array parameters & HPP compatibility**: added OpenAPI `type: array`
  coercion & schema validation (`style`: `form`, `simple`, `spaceDelimited`,
  `pipeDelimited`; `explode: true/false`), exempted declared exploded array
  parameters (`?tag=vip&tag=beta`) from `ParamLocationConflict` while keeping
  strict HPP checks on scalar parameters, added load-time `tracing::warn!` for
  unsupported `type: object` / `content:` parameters, and updated
  `docs/gateway.md`.
- **Compressed JSON response inspection**: decompressed `gzip`/`deflate`/`br`/
  `zstd` JSON responses (`<= 256 KiB` via `coding::decoded_prefix_with_budget`)
  before `writeOnly` BOPLA checks and `ProvenanceBloom` feeding in `site_proxy.rs`.
- **Multi-node Redis contract sync**: added `shared::Message::ApiContract` and
  `api_contracts` Redis hash (`put_api_contract` / `get_api_contract` /
  `all_api_contracts`) so runtime `PUT /admin/v1/api/contract` and
  `POST/DELETE /admin/v1/api/endpoints` replicate across every gateway instance.

### Issue #82 — Response sensitive-data scanning & excessive data exposure

- Moved PII (including Asian national IDs) and credential detectors from
  `wafi-llm` into `wafi_core::security::detectors` (re-exported by `wafi-llm`
  for zero breakage and usable by `wafi-edge` without the LLM crate).
- Implemented `wafi_core::api::sensitive` (`[sites.api.sensitive_data]`):
  probabilistic sampling, `max_bytes` cap (SSE & large streams untouched),
  bounded recursive JSONPath field scanning (`$.data[*].id_card`), `mode`
  `off` / `detect` / `redact` / `block` (502), inventory + OpenAPI
  `x-wafi-sensitive-data` aggregation, and per-operation JSON array EWMA
  baseline (`api:excessive_data`).

### Issue #151 — GraphQL & gRPC (Protobuf) deep protocol security

- `wafi_inspect::graphql`: zero-dependency, explicit-stack (2 MiB stack safe)
  GraphQL lexer & AST analyzer enforcing depth, complexity (list multipliers),
  aliases, fields, directives, batching, circular-fragment & DAG-bomb budgets,
  introspection blocking, persisted-query allowlists, and `GQL_ARG:*`/`GQL_VAR:*`
  projection into the WAF's `GQL_ARGS` / `GQL_VARS` (inspected by the
  `@detectSemantic` rules).
- `wafi_inspect::protobuf`: zero-dependency, explicit-stack gRPC & Protobuf
  inspector with both `.pb` `FileDescriptorSet` schema validation and zero-
  config UTF-8 wire sniffing, bounded `gzip` decompression-bomb guard, method
  allow/deny lists, and `GRPC_FIELD:*` projection into the WAF's
  `GRPC_FIELDS`.
- Wired into `wafi-core` (`[sites.api.graphql]` / `[sites.api.grpc]`) with
  GraphQL-spec JSON errors, native `grpc-status` responses, and ASan fuzz
  targets `graphql_parse` & `protobuf_inspect`.
