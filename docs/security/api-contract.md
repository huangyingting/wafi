# API security: the contract-driven design

This document explains how WaFi protects APIs beyond what the WAF's rules
do: the design of its contract-driven API security engine
(`crates/wafi-core/src/api/`: `mod.rs` for a site's runtime state,
`config.rs` for its configuration, `contract.rs` for the compiled
contract's types, `openapi.rs` for compiling an OpenAPI description,
`check.rs` for checking requests against it, `inventory.rs` for the
endpoints learned from traffic, and `bola.rs`, `sensitive.rs`,
`protocols.rs`, `generic.rs`; wired in `edge_guard.rs`, `site_proxy/` and
`admin.rs`), the checks it makes without a contract, the industry practice
it follows, its memory bounds, its OpenAPI extensions and admin API, what
it catches of published API security flaws, and the reviews it has had. It is for operators
deciding what to turn on and for anyone changing the engine. The
configuration keys are documented in [gateway.md](../gateway.md) under
**APIs**. Design issues: #57, #82, #141, #149, #169.

## Terms

The engine is organised around the OWASP API Security Top 10 (2023):

| Term | Meaning |
| --- | --- |
| BOLA / IDOR (API1) | Broken object-level authorization: a client reads or changes an object that is not theirs by changing its ID in the request (`/users/42/cards` → `/users/43/cards`). |
| Broken authentication (API2) | Calling an endpoint without the credentials its contract requires. |
| BOPLA (API3) | Broken object-property-level authorization: *mass assignment* (the client sets a property it should not, such as `is_admin`, marked `readOnly` in the contract) and *excessive data exposure* (the response carries a property the client should not see, marked `writeOnly`). |
| BFLA (API5) | Broken function-level authorization: calling an operation without the scope or role it needs. |
| Business-flow skipping (API6) | Calling a step of a flow without its prerequisite (`POST /checkout` without a prior `POST /cart`). |
| Shadow, zombie, drifted APIs (API9) | Endpoints in use that the contract does not describe (shadow), described but deprecated or long unused (zombie), or used differently from their description (drifted). |
| Contract | The description of a site's API the engine holds requests to: an OpenAPI 3.x document, endpoints declared inline in the policy, or a draft exported from observed traffic and loaded by the operator. |
| Deviation | One way a request or response differs from the contract; each has a kind, an HTTP status and a mode. |

## Where it is configured, and where it runs

A site's API protection is configured in the security policy as the `api`
key of the site's attachment, `[sites.<name>.api]` (or in a profile that
attachment names), keyed by the site's `name` in gateway.toml
([gateway.md](../gateway.md), **Configuration model** and **APIs**). It is
per site, not per route or global: a route attachment or `[defaults]`
setting `api` is refused, because the protection's learned state belongs to
the site.

```toml
# security.toml
[sites.shop.api]
mode = "block"                          # off | detect (default) | block
openapi = "/etc/wafi/shop-openapi.yaml"
discover = true                         # learn the endpoints clients call

[sites.shop.api.bola]
mode = "detect"

[sites.shop.api.policy]                 # per-deviation overrides
schema_drift = "detect"
```

The contract is matched in the edge guard, after authentication and before
the WAF ([security/model.md](model.md) §2), against the request's
path after the site's rewrites and before a route's `strip_prefix`,
normalized (percent-decoded, dot segments and `;` parameters resolved), so
its templates are written as clients send the paths. The policy compiles
it per site (`SitePolicy::api`) and hot-reloads it when the policy file
changes, when a version is published over the admin API, or when the
`openapi` or gRPC `descriptor_set` file changes on disk. It is the
gateway's only check of request bodies against JSON Schemas (the policy's
earlier per-route `schemas` were removed on 2026-12-30).

**What survives a change.** A site's runtime API state (`SiteApi` in
`api/mod.rs`: the endpoint inventory, BOLA trackers and baselines,
sensitive-data baselines, contract edits made over the admin API) is kept
by site name:

| Change | The site's runtime API state |
| --- | --- |
| a policy reload with the site's `api` and its files unchanged | kept, whatever else changed |
| the site's `api` or a file it names changed | built anew (`SiteApi::reuse_or_build`): the inventory and baselines carried over, the trackers empty; the contract from the runtime edits persisted in `<state_dir>/api-contracts/<name>.json`, else from `openapi` and `endpoints`; with Redis, the contract the site's peers share |
| a gateway.toml reload or a restart (a new process) | the inventory and baselines from `<state_dir>/api-state/<name>.json`, the trackers empty; the persisted edits and Redis's contract are applied |
| the site renamed | as a new site: its persisted edits stay in the old name's file (a warning at load names it) |

**The learned state file.** With `[security] state_dir`, each site's endpoint
inventory and its BOLA and excessive-data baselines are written to
`api-state/<name>.json` (`api/persist.rs`): once a minute when they changed,
before a `SIGUSR2` handover, at `SIGTERM` and after the drain; a retired
process writes nothing. It holds no request or response value (parameter
minima and maxima are reduced to what the pagination heuristic needs), but
does hold the client addresses the inventory lists (mode 0600). Per-client
call rates (the quota suggestions) are kept over a reload, not a restart; BOLA
baselines are dropped when `bola.window_secs` changes. A file that cannot be
read is reported and learning starts afresh. Without `state_dir` nothing
survives a restart. Instances do not merge their inventories (not planned:
each reports what it saw; `GET /admin/v1/api/openapi` from each can be merged
outside the gateway).

The admin API's `?site=` is the site's `name`. Below, `[sites.api.X]`
stands for `[sites.<name>.api.X]`.

## 1. Core thesis: security as a contract diff

Signature rules (the CRS) and the semantic engine (`wafi-semantic`) catch
malformed syntax: SQL injection, XSS, template injection, command
injection, XXE. API attacks are different: BOLA, broken authentication,
BOPLA, BFLA, business-flow skipping and shadow APIs arrive as
syntactically valid HTTP requests carrying well-formed JSON, often with
valid tokens. Nothing in their syntax is wrong; what is wrong is what they
do relative to what the API allows.

So rather than keyword lists or application-specific rules, WaFi treats
every API check as a **structured diff against one compiled contract**
(the `ApiContract` representation, `Spec` in the code):

- **Two sources, one form** (as Cloudflare's schema profiles do): an
  OpenAPI 3.x document someone wrote, and the draft the inventory exports
  from observed traffic, which is an OpenAPI document an operator can review
  and load. Both compile into the same representation, so the checks read one
  structure.
- **No rules to fit**: object-ID slots, authentication requirements,
  parameter types, `readOnly`/`writeOnly` properties, deprecation and
  prerequisite flows come from the contract, not from tables of parameter
  names or path keywords.

## 2. Industry comparison

Compared with Cloudflare API Shield, Salt Security, Akamai API Security
(formerly Noname), Traceable and Wallarm:

| Capability | Industry pattern | How WaFi implements it in-process |
| --- | --- | --- |
| Unified schema profile | Cloudflare: schema learning and OpenAPI validation emit the same profile type | The inventory exports OpenAPI, which `Spec::compile` reads like any other document |
| Fast routing | A radix or segment trie instead of a linear regex scan | `PathTrie`: literal segments win over `{param}` segments, `O(path depth)`, no regex backtracking. A path matching no template exactly is matched again comparing literals without regard to ASCII case, so a case-blind application cannot be reached around an operation's contract |
| One-request BOLA (API1) | Kong, OPA and Envoy bind claims to parameters; Cloudflare checks parameter-location pollution | OpenAPI `x-wafi-bind` binds a parameter to the caller's identity (`principal.id` or a token claim); the **parameter location conflict** check refuses one parameter name given different values in the path, query, headers, cookies or body |
| Slow BOLA (API1) | Traceable and Salt track object lineage | A 128-byte Bloom filter per session records hashes of the object IDs responses gave out (no raw IDs stored) and flags requests for IDs the session was never given |
| Enumeration BOLA (API1) | Cloudflare compares an endpoint against its session baseline; Wallarm's BOLA trigger | Distinct IDs per (actor, endpoint, slot) are counted exactly up to 32 and by a 64-byte HyperLogLog (`MiniHll`) beyond, against an online per-endpoint mean and variance (e.g. 1 card per user on `/users/{id}/cards`, 80 products on `/products/{id}`); plus adjacent numeric stepping (`1 <= |Δ| <= 2`), the share of `401/403/404` answers, and Redis's native HyperLogLog (`PFADD`/`PFCOUNT`) to combine gateways |
| BOPLA (API3) | Salt, Noname and strict OpenAPI schemas | Requests: `readOnly: true` and `additionalProperties: false` enforced (mass assignment). Responses: `writeOnly: true` checked (excessive data exposure), with sensitive-data scanning (issue #82); with `response_schemas`, mistyped and undeclared response fields are reported |
| Authentication posture and BFLA (API2, API5) | Cloudflare's authentication posture; OpenAPI `security` scopes | OpenAPI `security` requirements and required scopes or roles enforced; each endpoint's history of authenticated calls tracked, so an endpoint normally called with credentials that answers an unauthenticated `200 OK` raises an **authentication posture regression**, even without an OpenAPI document |
| Sequence integrity (API6) | Cloudflare's sequence mitigation | A 64-bit bitmask per session of the endpoints visited, checked against prerequisites the contract declares (`x-wafi-requires`); sequences are not learned |
| Shadow, zombie and drifted APIs (API9) | All major API security products | Lifecycle reconciliation into `documented_active`, `documented_idle`, `drifted`, `shadow` and `zombie` (`deprecated: true`, an inactivity period, or `/v1` in use beside an active `/v2`); 404 scanner noise filtered; an OpenAPI patch export; one-click blocking by a virtual patch, without a reload |

## 3. One compiled contract, two planes of execution

```text
OpenAPI 3.x (YAML/JSON) ──┐
                          ├──► ApiContract (immutable, shared)
Inline endpoints ─────────┘       ├─ PathTrie (O(depth) segment trie)
                                  └─ EndpointContract (by ID and method)
                                       ├─ AuthContract      (public, or required schemes and scopes)
                                       ├─ ClaimBindings     (parameter -> principal.id or token claim)
                                       ├─ ParamContracts    (path/query/header/cookie + JSON Schema)
                                       ├─ BodyContracts     (per Content-Type + JSON Schema + readOnly paths)
                                       ├─ ResponseContracts (status codes + Content-Type + writeOnly paths)
                                       ├─ ObjectSlots       (where object IDs are, for BOLA and provenance)
                                       ├─ SequenceRequires  (prerequisite endpoint bitmask)
                                       └─ LifecycleMeta     (deprecated, api_version, x-wafi-bola overrides)
```

Checks that can refuse a request run inline, before the request goes
upstream; checks that only learn or report run after the response, off
the request's critical path:

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Edge guard
    participant P as Proxy handler
    participant U as Upstream
    C->>G: request
    G->>G: checks without a contract: unsigned tokens, proxy-only headers
    G->>G: route by PathTrie, authentication and scopes, claim binding
    G->>G: parameter location conflicts, typed parameters
    G->>G: sequence prerequisites, active BOLA block
    G->>P: passes, with the matched operation attached
    P->>P: request body against Content-Type, JSON Schema, readOnly
    P->>P: without a contract: a privileged role set without credentials
    P->>U: request
    U->>P: response
    P->>P: writeOnly and sensitive data in bounded JSON
    P->>C: response
    P-->>G: after the response, inventory, learning, posture, provenance, BOLA counters
```

1. **Inline, on the request** (request headers, then the body in the
   proxy handler):
   - The [checks without a contract](#checks-without-a-contract): an
     unsigned JSON Web Token, a header only an authenticating proxy sets
     and, on the body, a privileged role set without credentials.
   - A `PathTrie` lookup of the method and path: the operation and its path
     parameters.
   - Authentication and BFLA scope checks, and the `x-wafi-bind` claim
     binding (one-request BOLA).
   - The parameter location conflict check (one contract parameter name
     with different values across path, query, headers, cookies and body).
   - Typed `path`, `query`, `header` and `cookie` parameters, validated
     with `wafi_common::json_schema` (issue #141). However many query
     parameters are undeclared, a request records one deviation for them.
   - The body: Content-Type, JSON Schema (duplicate JSON keys refused; form
     and multipart fields read into an object for their schema, see
     [Form and multipart bodies](../modules/api-protection.md#form-and-multipart-bodies))
     and `readOnly` mass assignment. A body sent to an operation that declares
     no `requestBody` is `schema_drift` (unless its selector reads the body;
     gRPC calls excepted), and is still compared with the URL's parameters;
     the inventory shows such an endpoint as `drifted`, and the OpenAPI patch
     adds its `requestBody`.
   - The sequence prerequisites of tracked sessions.
   - An active BOLA block for this actor (`check_blocked`, one read of a
     sharded map).
2. **After the response** (adds no time to the first byte):
   - The inventory updated (404, 405 and 501 ignored
     so scanners cannot invent shadow APIs; distinct sources counted with
     `MiniHll`; the top 5 sources, notable headers, exact statuses, the
     share of authenticated calls).
   - The authentication posture regression check.
   - The response's status and Content-Type against the contract (and
     `writeOnly` fields when the response body is inspected).
   - The provenance Bloom filter fed with the object IDs the response gave
     out: any operation's successful JSON answer, a listing included, in a
     field called `id` or named after any object slot of the contract
     (`order_id`, `orderId` and `OrderID` are one; `/orders/{id}` also
     takes `order_id`), at most 256 values per response. Whether the
     request's own ID had been issued is judged as the request arrives,
     since its response usually names it; each ID a request names is looked
     up on its own, the caller's own principal ID aside, and one that was
     not issued is enough. A plain `id` answers for a slot of any name, so
     an ID issued for one kind of object is not told apart from the same
     number for another.
   - The BOLA counters (`MiniHll`, the per-endpoint baseline, stepping, the
     `401/403/404` ratio, Redis synchronisation).

### Deviations and their modes

Every deviation is a typed `ContractDeviation` (`kind`, `status`, `reason`,
and the reputation `signal` it feeds to the client's score):

| Kind (`DeviationKind`) | Default mode | Reputation signal |
| --- | --- | --- |
| `UnknownEndpoint` (a shadow path or method) | the site's `mode` | `api_violation` |
| `DeprecatedOrZombie` | `detect` | `api_violation` |
| `AuthViolation` / `BflaScopeViolation` | the site's `mode` | `auth_failure` / `api_violation` |
| `ClaimBindingMismatch` (one-request BOLA) | the site's `mode` | `bola_suspect` |
| `ParamLocationConflict` (parameter pollution) | the site's `mode` | `bola_suspect` |
| `ParamValidation` (missing, wrong type, format, enum, range) | the site's `mode` | `api_violation` |
| `SchemaDrift` (an undeclared query parameter, header, body field, status or Content-Type; the query parameter of an `apiKey` security scheme `in: query` counts as declared) | the site's `mode` | `api_violation`; none for a response's status or Content-Type |
| `ReadOnlyMassAssignment` (BOPLA, request) | the site's `mode` | `api_violation` |
| `WriteOnlyDataExposure` (BOPLA, response) | `detect` | none: the upstream's fault |
| `ResponseSchemaViolation` (a response outside its schema, with `response_schemas`) | `detect` | none: the upstream's fault |
| `SequenceViolation` | `detect` | `api_violation` |
| `AuthPostureRegression` | `detect` | none: the upstream's fault |
| `BolaAnomaly` (enumeration, stepping, probing, an unissued object) | `bola.mode` (off without `[sites.api.bola]`) | `bola_suspect` |
| `UnsignedToken` (no contract needed: a JSON Web Token without a signature) | the site's `mode` | `auth_failure` |
| `TrustedHeaderSpoofing` (no contract needed: a header only an authenticating proxy sets, from a client) | the site's `mode` | `auth_failure` |
| `AnonymousPrivilegeWrite` (no contract needed: a write without credentials granting a privileged role) | the site's `mode` | `api_violation` |
| `RateLimitExceeded` (a consumer over an operation's quota; 429 with `Retry-After`) | the site's `mode` | `api_violation` |
| `ResourceLimit` (a page or JSON array larger than allowed) | the site's `mode` | `api_violation` |
| `CorsMisconfiguration` (a response, [Responses](#responses-cors-and-required-headers)) | `detect` | none: the upstream's fault |
| `SecurityHeaders` (a response without a required header) | `detect` | none: the upstream's fault |

The site's `mode` defaults to `detect`. An operator can override any kind
in `[sites.api.policy]` (`off | detect | block`, by the kind's snake-case
name, e.g. `schema_drift`) without turning off the rest of the contract
(`ApiConfig::action_for` in `crates/wafi-core/src/api/config.rs`).

### Quotas and size limits

OWASP API4 (unrestricted resource consumption). An operation states its
limits in the contract, and `[sites.<name>.api.resources]` gives the ones
it states none of (`crates/wafi-core/src/api/resources.rs`):

```yaml
paths:
  /orders:
    get:
      x-wafi-rate-limit: {requests: 100, window_secs: 60, burst: 20}
      x-wafi-max-page-size: 200
    post:
      x-wafi-max-array-items: 50
```

```toml
[sites.shop.api.resources]
rate_limit = { requests = 600, window_secs = 60 }   # per operation and consumer
max_page_size = 100
max_array_items = 1000

[sites.shop.api.policy]                             # in detect mode, enforce these alone
rate_limit_exceeded = "block"
```

- **Quota.** A token bucket (`requests` per `window_secs`, `burst` at once)
  per operation (and selector action) and consumer: the gateway-verified
  principal, else the client address (IPv6 by /64). Shared between instances through
  `[security.redis]`, as the policy's rate limits are. Every request matched
  to the operation counts, refused or not. Requests that match no operation
  have no quota (policy rules limit those by path).
- **Page size.** A query parameter named `limit`, `page_size`, `pagesize`,
  `per_page`, `perpage`, `max_results`, `maxresults`, `page[size]` or
  `page[limit]`, or marked `x-wafi-pagination` (other than `page`, `offset`,
  `cursor`, `after`, `before`, `skip` and `start`), whose value is a number
  above the limit, or a negative one. Every occurrence is judged.
- **Arrays.** No array of a JSON body (a batch included) has more than
  `max_array_items` elements, and nothing is nested deeper than 128.
- The largest body an operation takes is the site's or route's
  `max_body_bytes`.

Only operations of the contract have these limits: with none (discovery
alone), there are none. With `discover = true` the inventory's
`rate_per_client` shows, per endpoint, how often one client address calls it
in a minute (the first 64 clients of each minute are sampled) and, after 100
client-minutes, a suggested `x-wafi-rate-limit`: twice what 99 in 100 of
them stayed within. Nothing is applied.

### Responses: CORS and required headers

OWASP API8 (security misconfiguration). Every upstream response of a site
with API protection is read, in `detect` by default:

```toml
[sites.shop.api.responses]
allowed_origins = ["https://app.example.com", "https://*.example.com"]
require = { "cache-control" = "no-store" }           # none by default

[sites.shop.api.policy]
cors_misconfiguration = "block"     # withdraw the grant
security_headers = "block"          # add the missing header
```

- `cors_misconfiguration`: `Access-Control-Allow-Credentials: true` with
  `Access-Control-Allow-Origin` `*` or `null`, or, when `allowed_origins`
  lists any, an origin not in it (how a reflected `Origin` shows). Without
  the list a reflected origin cannot be told from an allowed one. Enforced,
  both headers are removed, so browsers do not hand the response to the
  other origin's script. The gateway's own `[sites.cors]` headers are added
  after this check.
- `security_headers`: a successful response without a header of `require`.
  The gateway sets `Strict-Transport-Security` and
  `X-Content-Type-Options: nosniff` on every response itself.
- Each is recorded once an hour per endpoint (every response of a
  misconfigured endpoint deviates alike); neither counts against the
  client's reputation.

Not covered: **API10** (unsafe consumption of APIs) is about what the
application does with the APIs it calls; a reverse proxy does not see those
calls, so it is out of scope.

### Checks without a contract

Most of the engine compares a request with a contract. Three checks need
none: each states a rule no legitimate client of any API breaks, so they
run on every site with API protection (`[sites.<name>.api]`), with or
without an `openapi` file or `endpoints`
(`crates/wafi-core/src/api/generic.rs`). The first two run in the edge
guard on the request's head, before the contract's checks; the third runs
on the request body in the proxy handler, with the contract's body checks.

| Kind | The rule | Example refused | Status |
| --- | --- | --- | --- |
| `unsigned_token` | A JSON Web Token (a JWS in compact form: three base64url parts, a JSON header with an `alg`) whose `alg` is `none` (in any case) or whose signature part is empty is not a credential: RFC 8725 (JSON Web Token best current practices) §2.1 and §3.1 require refusing them. Looked for in every header value (after a scheme such as `Bearer`), every cookie and every query parameter. Every three-part value is decoded as JWT libraries decode it: white space before or inside the header's object, padding and non-zero unused bits in a part's last character are accepted; only a JSON object with an `alg` counts. | `Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.` | 401 |
| `trusted_header_spoofing` | The headers by which an authenticating proxy tells the application who the user is are set by that proxy, never by a client: Apache's and Authelia's `Remote-User` (and `Remote-Groups`, `Remote-Email`, `Remote-Name`), `X-Remote-User`, Grafana's and Gitea's `X-WebAuth-User`, oauth2-proxy's `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Preferred-Username`, `X-Forwarded-Groups`, `X-Forwarded-Access-Token` and `X-Auth-Request-*`, Kong's `X-Consumer-*`, `X-Authenticated-Userid`, `X-Authenticated-Scope` and `X-Credential-Identifier`, Azure App Service's `X-MS-Client-Principal*`, Google IAP's `X-Goog-Authenticated-User-*` and `X-Goog-IAP-JWT-Assertion`, the AWS load balancer's `X-Amzn-OIDC-*`, Cloudflare Access's `Cf-Access-Jwt-Assertion` and `Cf-Access-Authenticated-User-Email`, Pomerium's `X-Pomerium-*`, authentik's `X-authentik-*`, Vouch Proxy's `X-Vouch-*` and Tailscale Serve's `Tailscale-User-*`, each also spelled with `_` for `-` (which CGI, WSGI and Rack applications read as the same header). So is `X-Middleware-Subrequest`, by which Next.js marks its own middleware's subrequests. An application behind a misconfigured proxy (or none) takes such a header as proof of identity. The list is the one by which the proxy removes these headers before forwarding (crates/wafi-core/src/identity_headers.rs; [gateway.md](../gateway.md), **Identity headers**), so on a proxy site the check reports the attempt the stripping already defeats. | `X-Remote-User: admin` | 403 |
| `anonymous_privilege_write` | A write (`POST`, `PUT`, `PATCH`) carrying no credential at all does not grant a privileged role: a JSON or form body that sets a role property (`role`, `roles`, `user_role`, `access_level`, `user_level`, `account_type`, `user_type`, `capabilities`, `permissions`) to `admin`, `administrator`, `root`, `superuser`, `super_admin`, `superadmin`, `sysadmin` or `owner`, or a privilege flag (`admin`, `is_admin`, `isAdmin`, `superuser`, `is_superuser`, `is_staff`) to true, at any depth (a form key `data[user][role]` counts as `role`; every member of a JSON object is read, so a duplicate key cannot hide one). "No credential" means no `Authorization` or `Cookie` header, no header and no query parameter whose name contains `token`, `auth`, `key`, `session`, `secret` or `signature`. This is mass assignment (OWASP API3) by an anonymous caller: self-registration that makes the new account an administrator. | `POST /register` `{"username":"eve","role":"administrator"}` | 403 |

What they do not do, and why:
- `anonymous_privilege_write` cannot tell a real session from a made-up
  cookie: a caller who adds `Cookie: a=1` is not checked. It stops
  exploit scripts and scanners, which send no credentials; the guarantee
  against mass assignment is a contract that marks the property
  `readOnly` (or `additionalProperties: false`), which holds for every
  caller. It reads JSON and `application/x-www-form-urlencoded` bodies
  (and a body without a `Content-Type` that looks like either), not
  multipart forms.
- A site whose clients reach the gateway through another authenticating
  proxy that sets some of these headers (an SSO proxy in front of WaFi,
  Azure App Service authentication, an AWS load balancer with OIDC) lists
  them in gateway.toml's `trusted_identity_headers`: a trusted header is
  neither refused by this check nor removed before forwarding, and the
  others still are. (`[sites.<name>.api.policy] trusted_header_spoofing =
  "off"` turns the check off altogether; the headers are still removed.)
  A site with `forward_auth` needs nothing: the gateway removes the
  client's own copies of every identity header, those the service returns
  (its `copy_headers`) included ([gateway.md](../gateway.md), **Forward
  auth**), and the check still refuses a client sending them.
- Not added, because they did not hold for any API: refusing ambiguous
  path encodings (`%2F`, `%5C`, dot segments) refused 3.2% of legitimate
  requests in wafi-datasets' `val/benign_full` (APIs such as GitLab's put
  `%2F` in path parameters), and caught 5 of the 2025–2026 API CVE
  requests the WAF did not; URLs to internal addresses in parameters (SSRF) are the WAF's
  (the CRS's rules 934xxx), and legitimately appear in internal admin
  APIs; a method-override header (`X-HTTP-Method-Override`) is used by
  legitimate clients (9 requests of `val/benign_hard`), and which method
  the application runs (the request's or the header's) is the
  application's choice, so neither refusing it nor checking the contract
  against one of the two methods is right for every API.

The `api_contract` fuzz target (`fuzz/fuzz_targets/api_contract.rs`) runs
the three on arbitrary headers, query strings and bodies.

On wafi-datasets' validation traffic (`val/benign_full`, `benign_hard`,
`benign_hard_api` and `eval_temporal/benign_full`, 152,000 legitimate
requests) the three checks refuse none; on the 2025–2026 API security
CVEs they refuse 8 requests, 7 CVEs ([section 7](#7-what-the-api-protection-catches-of-the-api-security-cves)).

## 4. Security and memory invariants

- **No raw object IDs or session cookies are stored**: they are hashed at
  once with a process-local keyed hash before they enter `MiniHll` or Bloom
  filters. What goes to Redis (keys and HyperLogLog elements) is an unkeyed
  SHA-256, so that instances agree: whoever can read that Redis can test
  guesses of principal IDs, addresses and object IDs against it.
- **Every structure is bounded**:
  - The inventory: at most `max_endpoints` (default 1,000); 404, 405 and
    501 ignored; single-hit catch-all noise evicted first; at most 32
    `params`, 16 `headers`, 8 `content_types`, 16 `exact_statuses` and 5
    `top_sources` per endpoint.
  - The BOLA tracker: at most `max_entries` (default 50,000), about 160
    bytes each (a 64-byte `MiniHll` and fixed counters) plus 4 bytes per
    distinct ID up to 33 (132 bytes more at most); expired windows
    evicted first, then the least active entries that have not alerted, so
    an attacker cannot flood noise to evict their own alert state. A full
    table chooses among a few entries at a time, never reading all of it for
    one insert.
  - Session state (the provenance Bloom filter and sequence bitmask): at
    most `max_sessions` (default 50,000), about 160 bytes each (a 128-byte
    Bloom filter, a 64-bit mask, an expiry).
- **No regex on the routing path**: `PathTrie` matches in `O(path
  segments)`.

## 5. OpenAPI extensions

All are optional; standard OpenAPI 3.0 and 3.1 documents work as they are:

- `x-wafi-object-id: true` on a parameter's schema: mark a query or header
  parameter as an object-ID slot for BOLA and provenance.
- `x-wafi-pagination: true` on a parameter's schema: keep a numeric
  parameter (`page`, `limit`, `offset`) out of object-ID inference.
- `x-wafi-bind: "principal.id"` (or `"principal.sub"`, or
  `"claim:<name>"` for a claim of the verified token) on a parameter: the
  parameter must equal the caller's identity, or the request is refused
  (403). `x-wafi-bind-bypass-scopes: ["admin"]` lets principals holding
  those scopes access any ID.
- `x-wafi-requires: ["POST /v1/cart"]` on an operation: the session must
  have called those endpoints first.
- `x-wafi-bola: { distinct_ids: 10, sequential_hits: 5, mode: "block" }` on
  an operation: per-endpoint BOLA thresholds (also `probe_min_distinct`,
  `denied_ratio`, `points`).
- `x-wafi-selector` on an operation: one method and path serving many
  actions, below.
- `x-wafi-kind: plain | code | richtext | url | querydsl` on a query
  parameter or a request body schema: what the field holds, below.
- `x-wafi-rate-limit`, `x-wafi-max-page-size`, `x-wafi-max-array-items` on
  an operation: its limits ([Quotas and size
  limits](#quotas-and-size-limits)).

### Field kinds from the contract

The semantic rules judge a value by what its field holds: a
documentation field may hold commands and SQL, an editor's HTML, a webhook
a URL ([semantic-engine.md](../waf/semantic-engine.md), "Field context").
On a site with a contract the gateway reads each **query parameter** and
**JSON request body** value's kind from its schema:

| Schema | Kind |
| --- | --- |
| `x-wafi-kind` (on the parameter or the schema) | that kind; `plain` turns the others off |
| `contentMediaType: text/markdown` or `text/x-*` | `code` |
| `contentMediaType: text/html` | `richtext` |
| `format: uri` or `uri-reference` | `url` |
| anything else | `plain` |

`x-wafi-kind` wins over a media type, a media type over a format. On an
object or an array, `x-wafi-kind` covers everything in it. Every `allOf`
member counts (two that disagree leave the field plain); `anyOf` and
`oneOf` declare nothing, since the value picks the branch. Fields whose
names are not letters, digits, `_` and `-`, form fields, path, header and
cookie parameters keep the plain reading.

The kind applies to that field of that operation only: the built-in rules
take the field out of rule 210002 and inspect it again with its kind, so
`code` leaves only Low findings (logged by a rule that asks for them),
`richtext` lets embeds and page-code handlers through, `querydsl` lets
query operators through and `url` also reports a bare
`127.0.0.1:6379`. Only the contract decides: nothing a client sends changes a
kind, and a request that names a body value's argument name in its query
(or a query parameter's name in its body) keeps the plain reading of both.
Argument names are ModSecurity v2's (`sections.sections.text` for
`{"sections":[{"text":…}]}`), so a body shaped to give the same name is
read the same way. The CRS rules that block alone (such as 930120 on
`/etc/passwd`), the whole-body rules 210003 and 210017 and an operator's own
rules are not changed: a hand-written `kind=` rule or exclusion still applies.
`querydsl` also takes the fields' keys out of rule 210018, which reads
operator names.

**The floor.** A kind that lowers findings (`code`, `richtext`, `querydsl`)
applies only if the floor lets it (`[floor] api_kinds`; unset, only while
the floor does not require `block` and names none of the semantic rules).
`url`, which only adds findings, always applies.

The rules follow the contract in force when the policy is loaded: after
editing a contract through the admin API, reload the policy for its new
kinds to apply (until then, fields whose declaration changed are read as
plain). `GET /admin/v1/api/inventory` lists the declared kinds per
operation (`declared_kinds`) and whether the floor lets them lower findings
(`declared_kinds_may_lower`).

On the Kubernetes documentation corpus (8,000 requests carrying
documentation in JSON fields, query parameters and form fields), declaring
the JSON and query fields `text/markdown` took their refusals from 668 to
110 of 5,914, all of them CRS rule 930120 (paths such as `/etc/passwd`);
the semantic rules refused none. The form fields are not declared and keep
their 228 refusals.

### Shared dispatchers: `x-wafi-selector`

`admin-ajax.php`, a JSON-RPC endpoint or an XML-RPC endpoint is one path
serving many actions chosen by a parameter. Without this extension they are
one operation, so authentication can be required for all of them or for
none. With it, each action is an operation of its own:

```yaml
paths:
  /wp-admin/admin-ajax.php:
    post:
      security: [{cookieAuth: []}]
      x-wafi-selector:
        in: query-or-form
        name: action
        operations:
          heartbeat:      {security: []}                      # public
          my_plugin_save: {security: [{cookieAuth: [admin]}]} # a role, as a scope
        default: {}     # an action not listed: the endpoint's own rules

  /rpc:                 # JSON-RPC
    post:
      x-wafi-selector:
        in: json
        name: /method   # a JSON pointer
        operations:
          eth_blockNumber: {security: []}
          admin_peers:     {security: [{bearerAuth: []}]}

  /xmlrpc.php:
    post:
      x-wafi-selector:
        in: xml-rpc     # <methodCall><methodName>
        operations:
          demo.sayHello: {security: []}

  /soap:                # a SOAP backend that dispatches on SOAPAction
    post:
      x-wafi-selector:
        in: header
        name: SOAPAction
        operations:
          "urn:shop#GetOrder": {security: [{bearerAuth: []}]}

  /service.asmx:        # one that dispatches on the body's element
    post:
      x-wafi-selector:
        in: soap        # the local name of the one element in Body
        operations:
          GetOrder: {security: [{bearerAuth: []}]}
```

| `in` | The action is | `name` |
| --- | --- | --- |
| `query` | a query parameter | the parameter |
| `form` | a field of an `application/x-www-form-urlencoded` or multipart body | the field |
| `query-or-form` | either, once (PHP's `$_REQUEST`) | the parameter |
| `header` | a request header, quotes removed | the header |
| `json` | the string at a JSON pointer in the body; a top-level array is a JSON-RPC batch | the pointer |
| `xml-rpc` | `methodName` | none |
| `soap` | the local name of the one element in the SOAP `Body` | none |

- **Inheritance.** An action takes the endpoint's `security`, `requestBody`,
  `responses` and `deprecated` unless it sets them; its `parameters` are
  added to the endpoint's. It may also set `x-wafi-requires`. Other fields
  (`x-wafi-bola` among them) are refused when the description is loaded, as
  are two actions that differ only by case. A query selector's parameter
  need not be listed in `parameters`.
- **Unlisted actions** take `default`. Without one they are an
  `unknown_endpoint` (404), so a new privileged action is closed until it is
  described.
- **One value, in one place.** The action is read as the application reads
  it (percent-decoded). It is a `param_location_conflict` to name it twice;
  in a place the selector does not declare (query and form, or a JSON body
  beside a query selector); in a spelling a backend folds into the name
  (`Action`, ` action`, `action[]`, `rest.route` for `rest_route`); after a
  `;`; in a form without a `Content-Type`; or in another case of a JSON key.
  A batch must call one action throughout; each call is checked against its
  `requestBody` schema. A request in conflict is held to the authentication
  and scopes of every action it names, so relaxing
  `param_location_conflict` to `detect` does not open a protected action. A
  value that differs from a listed action only by case or surrounding space
  is held to that action and to `default`.
- **Unreadable requests** (bad JSON or XML, duplicate keys, a document type,
  another charset or encoding, a content coding that cannot be removed, a
  multipart body with anomalies, a body of the wrong type) are a
  `param_validation` deviation and are held to the authentication of every
  action.
- **The body** of a dispatcher is read before authentication is decided,
  within the site's body limit, the gateway's body budget and the body read
  timeout, and passed on unchanged. Other endpoints are not affected. The
  GraphQL, gRPC and WAF checks are unaffected.
- **SOAP.** `header` and `soap` read different places, and a backend uses one
  of them; choose the one yours dispatches on. A `Content-Type` `action`
  parameter that differs from `SOAPAction` is a conflict.
- **Per endpoint, not per action:** the inventory, BOLA baselines and
  `x-wafi-requires` targets (`"POST /rpc"` means any of its actions).
  `system.multicall` wraps other calls, which are not looked into; leave it
  unlisted.

### Kind suggestions

With `discover = true` the inventory also looks at what each field takes:
query parameters, and the string values of JSON request bodies of at most
128 KiB, of endpoints it already records. A value counts as documentation
when it is long prose with Markdown structure (headings, fences, code
spans, lists and links) or editor HTML. A field is suggested `code` (or
`richtext` for HTML) once at least 20 documentation values from at least 5
distinct sources are 80% or more of its values; one source flooding a field
never gets it suggested. Each suggestion shows the counts, how many of the
judged values (the first 64) the default semantic rules refuse and by which
constructs (what the kind would stop refusing), and the contract line to
add. The path and field names in that line are clients' own: none is offered
for a name with white space, control or invisible direction characters. At
most 32 fields are counted per endpoint. Suggestions are never
applied: an operator declares the kind in the contract (`x-wafi-kind`, or a
media type) or writes a `kind=` rule.

## 6. Governance admin API

- `GET /admin/v1/api/inventory?site=<name>`: the reconciled asset view
  (`documented_active`, `drifted`, `shadow`, `zombie`, `documented_idle`),
  drift diffs, authentication posture, distinct and top sources, a BOLA
  tracker summary, the older `endpoints` and `not_recorded` fields, and
  each endpoint's `kind_suggestions` (below) and `rate_per_client`
  ([Quotas and size limits](#quotas-and-size-limits)).
- `GET /admin/v1/api/openapi?site=<name>`: the full discovered OpenAPI
  3.0.3 draft (inferred parameter types, `x-wafi-object-id` annotations).
- `GET /admin/v1/api/openapi/patch?site=<name>`: a minimal OpenAPI 3.0.3
  diff of the discovered `shadow` endpoints and `drifted` additions.
- `POST /admin/v1/api/inventory/block?site=<name>`: installs a virtual
  patch (by host, method and path regex) blocking a chosen shadow or zombie
  endpoint, live, without a reload (role `SecurityAdmin`).
- `GET` / `PUT /admin/v1/api/contract?site=<name>`: read, or atomically
  replace, the site's whole OpenAPI 3.x contract (JSON or YAML, at most
  4 MiB).
- `POST` / `DELETE /admin/v1/api/endpoints?site=<name>`: add, update,
  promote (from a shadow API) or retire single endpoints at run time (also
  declarable statically as `[[sites.api.endpoints]]`).

Runtime contract edits are persisted per site and, with Redis, replicated
to every gateway.

## 7. What the API protection catches of the API security CVEs

wafi-datasets' `api_security` split holds the proofs of concept of API
security flaws (Nuclei templates and a GraphQL payload set; three in five
published 2023–2026):
`02_splits/api_security/cves_api_security.jsonl.zst`, 1,625 requests of
965 CVEs or advisories, of which `cves_api_security_temporal.jsonl.zst`
is the 2025–2026 part (681 requests, 398 CVEs). The other 944 requests
are ones the dataset assigns to its locked holdout, which is not
evaluated on (evaluation.md, **Holdout rule**), so the numbers here are
on the 2025–2026 part. Most are access-control flaws: a well-formed
request that reaches an operation without the authentication or
authorization it needs, with nothing in its syntax for a WAF to see. The
default WAF refuses 8.7% of the requests.

What the API protection adds depends on what the operator gives it, so it
is measured under deployments an operator could have, each request
classed by the flaw its advisory names. The method (how each record is
classed, how the contract an operator would have for the vulnerable
product is built, what is credited and what is not) and the table per
class are in [evaluation.md](../benchmarks/evaluation.md#api-security-what-catches-the-api-cves-2026-12-30);
`cargo run --release -p wafi-core --example api_cve_eval` reproduces them.
In short, on `cves_api_security_temporal` (2026-12-30):

| Deployment | Requests refused | CVEs with a request refused (of 398) |
| --- | ---: | ---: |
| The WAF (CRS and semantic rules, as shipped) | 8.7% | 36 |
| API protection without a contract (before the checks of [Checks without a contract](#checks-without-a-contract) → after) | 0% → 1.2% | 0 → 7 |
| API protection with the vulnerable product's contract, the gateway verifying credentials (before → after) | 40.4% → 41.0% | 182 → 186 |
| The WAF and the product's contract together (before → after) | 46.7% → 47.3% | 203 → 207 |

The contract is what catches access-control flaws: an operation the
product's documentation says needs authentication refuses a request
without a credential the gateway verified (`auth_violation`), whatever the
product's own code forgets, and a forged or default credential (a JWT
signed with a product's hard-coded secret) is not one the gateway
verifies. 63.6% of the requests exploiting broken function-level
authorization, 51.9% of those exploiting missing authentication and 63.3%
of the IDOR/BOLA ones are refused this way. What it cannot reach, and
why:
- **Shared dispatchers** (107 requests, 77 CVEs, of the
  access-control classes): one script serving many functions chosen by a
  parameter (WordPress's `admin-ajax.php?action=...` and
  `?rest_route=...`, `admin-post.php`, front controllers, SOAP and
  JSON-RPC). An OpenAPI operation is a method and a path, so a contract
  cannot require authentication for one action of `admin-ajax.php` and not
  the others. Letting a contract key an operation on the selecting
  parameter (in the query, or in the body once it is read) would close
  this; it is a change to the contract's matching that is not made yet.
- **Flaws in public operations** (108 requests, 68 CVEs, of the
  access-control classes): registration, sign-in, password reset and
  account recovery are public by design, and the flaw is in what they
  accept (a role in the registration form, a reset token not checked).
  The product's real schema (`readOnly` on the role, `additionalProperties:
  false`) and `anonymous_privilege_write` catch some; the rest is the
  application's logic.
- **Data exposure** (102 requests): an endpoint, public or not, returning
  more than it should. That is visible only in the response (`writeOnly`
  properties, sensitive-data scanning), and the proofs of concept have no
  responses, so it is not measured here.
- **Exposed files and debug endpoints** (31 requests): a real contract
  does not describe `/actuator/heapdump` or a log file, so they would be
  `unknown_endpoint`; the evaluation documents every path a proof of
  concept calls, so it does not credit that.
- **Injection, open redirect, SSRF** are the WAF's; **enumeration and
  brute force** (8 requests) are rate limits'.

An earlier evaluation replayed these requests against the contract of an
unrelated API (orders and users) and reported 99.9% refused as unknown
endpoints. That number only says that a contract refuses what it does not
describe: the contract of the vulnerable product describes the vulnerable
endpoint, so it is not a detection rate, and it is superseded by the
measurement above.

The integration tests in `crates/wafi-core/tests/it/api_security.rs` declare
clean, ordinary OpenAPI contracts for the applications of a few CVEs (no
CVE signatures) and check that benign traffic passes while the CVE
requests are refused as `UnknownEndpoint`, `AuthViolation`, `SchemaDrift`,
`ReadOnlyMassAssignment`, `ParamLocationConflict`, `ClaimBindingMismatch`,
`SequenceViolation` and `BolaAnomaly` deviations.

## 8. Review and hardening log

### First adversarial review (2026-12-29, PR #170, fixed in `fded957`)

Severity here: P0, a bypass or a check that did not work at all; P1, a
check weaker than designed; P2, a gap in coverage or tooling.

| # | Severity | Finding | Fix |
| --- | --- | --- | --- |
| 1 | P0 | A `detect`-mode deviation ended the evaluation: an undeclared query parameter (`?extra=1`) made `check_request` return before it attached the matched operation, so the body's `readOnly` check, claim binding, sequence and BOLA checks were all skipped | `Spec::evaluate_request` returns every deviation (`CheckOutcome { matched, deviations }`); the edge guard applies each one's mode (`action_for`) and always attaches the operation unless a `block` fires ([engineering-lessons.md](../development/engineering-lessons.md) §1.7) |
| 2 | P0 | The edge guard passed only the first 32 headers to the check, so 32 padding headers hid `Cookie`, declared headers or duplicate-parameter evidence | The cap removed; every header is passed, bounded by the HTTP server's own framing limit ([engineering-lessons.md](../development/engineering-lessons.md) §1.8) |
| 3 | P0 | The edge guard passed empty scopes and claims, so BFLA scope checks and `x-wafi-bind: "claim:..."` never worked on live traffic | The verified principal (`wafi_core::ext::Principal`) carries `scopes` and `claims`, filled by `wafi-auth` from verified OAuth tokens and passed on |
| 4 | P0 | Response checks (`writeOnly` BOPLA, response status and Content-Type drift) and the provenance Bloom filter were not wired to proxied responses | Status and Content-Type checked without buffering after the response (`record_post_response` in `edge_guard/api_record.rs`); JSON bodies up to 256 KiB inspected in `site_proxy.rs` for `writeOnly` fields and provenance |
| 5 | P1 | The parameter location conflict check missed duplicates differing in case (`?id=1&ID=2`), path or query against cookie or header, case-variant JSON body keys, and `application/*+json` body schemas | Every pair of locations compared case-insensitively; `*+json` body schemas compiled |
| 6 | P1 | The authentication posture check counted any raw `Authorization` header as authenticated, whatever `require_verified_principal` said | One definition of "authenticated", following `require_verified_principal` (on by default: unverified client headers are never trusted) |
| 7 | P1 | Admin contract writes lacked audit logging, a body cap, collision-free IDs for block patches, stripping of the OpenAPI `servers` base path on `DELETE /endpoints`, and persistence across restarts | Admin audit records; a 4 MiB cap on `PUT /contract`; an 8-hex-digit SHA-256 suffix on block patch IDs; base-path stripping in `remove_endpoint`; atomic persistence to `<state_dir>/api-contracts/<site>.json` |
| 8 | P1 | The learner's threshold (5 distinct values) could take small pagination ranges (`page=1..6`) for object IDs; an operation ID could reach the `u16::MAX` sentinel | Inferred non-UUID slots need 12 distinct values and exclude small integer ranges (0–20); `Spec::compile` refuses `u16::MAX` operations or more |
| 9 | P2 | `readOnly` / `writeOnly` collection followed `allOf` but not OpenAPI 3.1's `oneOf` / `anyOf` | `oneOf` and `anyOf` followed too |
| 10 | P2 | No fuzz target covered the contract, the trie or the BOLA tracker | `fuzz/fuzz_targets/api_contract.rs`, with seeds; 60 s under AddressSanitizer clean (40,079 runs, 4 workers) |

**Verification (2026-12-29):** all ten fixed with regression tests
(`wafi-core`'s `api::tests` and `tests/it/api_security.rs`, on the SIMD and
the `WAFI_SIMD=portable` paths; `wafi-auth`; `wafi-gateway`'s
`edge_security` `api_*` tests); `api_cve_eval` caught 2,153 of 2,157
positive contract cases and 8 of 8 IDOR traversals at 0.00% false
positives; the `api_contract` fuzz target ran 40,079 times without
failure.

### Second round: array parameters, compressed responses, multi-gateway sync (2026-12-29, PR #170)

- **Array parameters and HTTP parameter pollution** (issue #141): OpenAPI
  `type: array` parameters are coerced and validated (`style` `form`,
  `simple`, `spaceDelimited`, `pipeDelimited`; `explode` true or false).
  A declared exploded array (`?tag=vip&tag=beta`) is exempt from the
  parameter location conflict check, while scalar parameters keep the
  strict duplicate check. Unsupported `type: object` and `content:`
  parameters produce a warning at load instead of being ignored silently.
- **Compressed JSON responses**: `gzip`, `deflate`, `br` and `zstd`
  responses are decoded (at most 256 KiB, `coding::decoded_prefix_with_budget`)
  before the `writeOnly` check and the provenance filter in `site_proxy/response.rs`.
- **Contract sync across gateways**: runtime contract edits
  (`PUT /admin/v1/api/contract`, `POST`/`DELETE /admin/v1/api/endpoints`)
  replicate to every gateway through Redis (a `shared::Message::ApiContract`
  message and the `api_contracts` hash).

Later review rounds of the engine (2026-12-30: duplicate values, atomic
OpenAPI security requirements, response scanning that fails closed) are
in [security/findings.md](findings.md) §3.4.

### Response sensitive-data scanning and excessive data exposure (issue #82)

- The personal-data (including Asian national IDs) and credential
  detectors moved from `wafi-llm` to `wafi_core::security::detectors`
  (re-exported by `wafi-llm`), so `wafi-edge`, the build without the LLM
  API, has them too.
- `wafi_core::api::sensitive` (`[sites.api.sensitive_data]`): sampled
  scanning of buffered JSON responses up to `max_bytes` (SSE and large
  streams untouched), bounded recursive JSONPath field matching
  (`$.data[*].id_card`), `mode` `off` / `detect` / `redact` / `block`
  (502), hits aggregated in the inventory and the OpenAPI export
  (`x-wafi-sensitive-data`), and a per-operation baseline of JSON array
  lengths (`api:excessive_data`) to flag responses far larger than usual.

### GraphQL and gRPC (issue #151)

- `wafi_inspect::graphql`: a dependency-free GraphQL lexer and analyser
  with an explicit stack (safe on a 2 MiB thread stack), enforcing depth,
  complexity (with list multipliers), aliases, fields, directives,
  batching, circular fragments and fragment "DAG bombs", introspection
  blocking and persisted-query allow-lists. Argument and variable values
  are projected into the WAF's `GQL_ARGS` / `GQL_VARS` (named
  `GQL_ARG:<path>` / `GQL_VAR:<path>`), which the `@detectSemantic` rules
  inspect.
- `wafi_inspect::protobuf`: a dependency-free gRPC and Protobuf inspector
  with an explicit stack: validation against a `FileDescriptorSet`
  (`.pb`) where one is given, sniffing of UTF-8 strings on the wire where
  none is, a bounded `gzip` decompression guard, method allow and deny
  lists, and projection of text fields into the WAF's `GRPC_FIELDS`.
- Wired into `wafi-core` (`[sites.api.graphql]`, `[sites.api.grpc]`), with
  GraphQL-spec JSON errors, native `grpc-status` answers, and fuzz targets
  under AddressSanitizer (`graphql_parse`, `protobuf_inspect`).
