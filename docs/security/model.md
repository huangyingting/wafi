# Security model: threats and controls

This document is for anyone who needs to know what WaFi protects against
and how: operators deciding what to turn on, reviewers checking a change,
and newcomers to the code. It covers the threats the gateway is built
against, where each protection sits on a request's path and what it
decides, how protection is chosen per site and route (the scope model),
how the WAF's rules are assembled, and how secrets and hosts are kept.

Related documents:

- [security/practices.md](practices.md): the rules for security
  work on the code (invariants, review checklist, test catalog).
- [security/findings.md](findings.md): every security finding so
  far, how it was found, its fix and its regression test.
- [gateway.md](../gateway.md): the configuration keys this document names
  (**Configuration model**, **Profiles**, **Sites**).
- [security/api-contract.md](api-contract.md): API protection
  (OpenAPI contracts, BOLA) in detail.
- [ddos-runbook.md](ddos-runbook.md) and
  [origin-lockdown.md](origin-lockdown.md): the operational runbooks.

## Contents

1. [Terms](#1-terms)
2. [A request's path through the protections](#2-a-requests-path-through-the-protections)
3. [Scopes: one route resolution for every protection](#3-scopes-one-route-resolution-for-every-protection)
4. [Threats and the controls against them](#4-threats-and-the-controls-against-them)
5. [The WAF](#5-the-waf)
6. [The security policy](#6-the-security-policy)
7. [OAuth and Entra ID](#7-oauth-and-entra-id)
8. [TLS](#8-tls)
9. [Secrets](#9-secrets)
10. [Hosts](#10-hosts)

## 1. Terms

| Term | Meaning |
| --- | --- |
| WAF | Web application firewall: rules that inspect each HTTP request (and optionally response) for attacks. WaFi's is `wafi-modsec`, an in-house engine compatible with ModSecurity v3's rule language (SecLang). |
| CRS | The OWASP Core Rule Set, the standard open-source rule set for ModSecurity-compatible WAFs. WaFi ships v4.32.0. |
| Anomaly score, threshold | CRS rules do not block one by one: each match adds points to the request's anomaly score, and the CRS's blocking evaluation (rule file REQUEST-949) refuses the request when the score reaches the threshold (5 by default). |
| Paranoia level | CRS's dial from 1 to 4: higher levels add stricter rules, catching more attacks at the cost of more false positives. Level 1 is the default. |
| Semantic engine, semantic rules | `wafi-semantic`: an in-house analyser that parses a value as SQL, shell, a template and 10 other languages and reports an injection when the value changes the structure of that language. The built-in rules that call it are the *semantic rules* (IDs 210001–210012). |
| Phase | The point in a transaction where a WAF rule runs: 1 request headers, 2 request body, 3 response headers, 4 response body (ModSecurity's numbering). |
| Mode | One switch every protection takes: `off` (not evaluated), `detect` (recorded, never refused) or `block` (refused). |
| Site, route | gateway.toml's units of serving: a site (by `name`) answers some hosts; a route is a path prefix within a site with its own handler (`proxy`, `static` or `llm`). |
| Scope | Where a request landed: its site's name and, if one matched, its route's path. Resolved once per request by the router; every per-site and per-route protection is chosen by it. In the code: `ScopeKey` in `crates/wafi-core/src/scope.rs`. |
| Profile, attachment | A profile is a named set of protection settings in the security policy (WAF mode and tuning, API protection, LLM protection, deep inspection). An attachment applies one to every request (`[defaults]`), a site (`[sites.<name>]`) or a route (`[sites.<name>.routes."<path>"]`). |
| Floor | `[floor]` in the security policy: settings no profile or attachment may go below. A policy that would is refused at load. |
| Preset | The WAF engine's compiled form of one distinct effective WAF profile: the rule set with that profile's removals and settings applied, prepared once when the rules load. |
| Security policy | `/etc/wafi/security.toml`: everything about *how* requests are protected, hot-reloaded. gateway.toml says *what* serves them. |

## 2. A request's path through the protections

Each protection runs at the lowest layer that can decide it, and the
cheapest checks run first, so most attack traffic is refused before it
costs a TLS handshake, a key lookup or a WAF evaluation. The order below is
the code's (`crates/wafi-core/src/edge.rs` and `edge/` for connections,
`site_rules.rs` for rewrites, `edge_guard.rs::guarded_inner` for the edge
guard, `sites.rs` and `site_proxy.rs` for dispatch and the handler).

```mermaid
flowchart TD
    P["Packet"] --> X["XDP filter in the network driver"]
    X --> C["Connection: caps, bans, TLS handshake, JA4, client certificates"]
    C --> H["HTTP/1.1, /2, /3 codecs: framing, limits, timeouts, flood meters"]
    H --> RW["Site rules: rewrites"]
    RW --> G1
    subgraph EG ["Edge guard"]
        G1["One Host, site by host, route resolved once: the scope"] --> G2["Security policy: origin header, rules, IP sets, geography, bans, rate limits"]
        G2 --> G3["Enforcement: throttles, reputation, under-attack mode, per-IP budget"]
        G3 --> G4["Client certificate required for this site"]
        G4 --> G5["CORS preflight answered, gRPC only where enabled"]
        G5 --> G6["Authentication: API keys, OAuth, Entra"]
        G6 --> G7["API contract: endpoint, parameters, BOLA"]
        G7 --> G8["WAF phase 1, and phase 2 when there is no body"]
    end
    G8 --> D["Dispatch: forward_auth, redirects"]
    D --> B["Handler: WAF body phase, upload scanning, API body schema, GraphQL and gRPC guards, LLM guard"]
    B --> U["Upstream"]
    U --> R["Response: WAF response rules, sensitive-data scanning, LLM output filter, headers"]
```

| Stage | What it decides | A refusal |
| --- | --- | --- |
| XDP filter (`xdp.rs`) | Drops packets from banned and listed sources, blocked countries and networks; caps SYN and QUIC handshake rates per source (IPv6 per /64); answers SYN floods with SYN cookies; drops SYNs to closed ports | the packet is dropped in the driver |
| Connection (`edge.rs`) | Global and per-IP connection caps; bans checked before the TLS handshake; JA4 TLS fingerprint recorded; client certificates asked only for sites that want them | the connection is closed |
| HTTP codecs (`wafi-http`) | Request smuggling (conflicting lengths, bad encodings, obs-fold, NUL), header and body size limits, read timeouts, HTTP/2 and HTTP/3 control-frame floods and stream-reset abuse | 400, or the connection closed (HTTP/2 `ENHANCE_YOUR_CALM`, HTTP/3 `H3_EXCESSIVE_LOAD`) |
| Rewrites (`site_rules.rs`) | The site's path rewrites, matched on the normalized path, before anything else reads the path | none |
| Host and scope | More than one Host or Content-Type header is refused; the target's authority replaces Host; the site and route are resolved once (**Scopes**, below) | 400 |
| Security policy | `require_header` (the CDN's header), ordered `[[rules]]` on IP sets, countries, ASNs, paths, headers, JA4; bans; rate-limit rules; challenges | 403, 429, or a proof-of-work challenge |
| Enforcement | Throttled clients, flagged networks, the under-attack mode, the reputation ladder; the per-IP request budget (allow-listed sources exempt) | 403, 429 or a challenge |
| Client certificates | A site with `client_certs` on a connection that was not asked for one (HTTP/2 reused for another name, HTTP/3) | 421; 403 when `required` and none was sent |
| Revoked client certificates | `[client_certs] crl_files`: a revoked certificate, one no list covers, or one whose list is past its next update; lists read again on change | Handshake refused; an open HTTPS connection is closed |
| Authentication (`wafi-auth`) | API keys, OAuth/OIDC and Entra tokens, before the WAF, so unauthenticated traffic costs a key lookup or a signature check | 401 or 403 |
| API contract (`api/`) | The site's OpenAPI or inline contract: unknown endpoints, parameter types, claim binding, sequence prerequisites, an active BOLA block | 4xx in JSON, per the contract's mode |
| WAF head phase (`waf.rs`) | CRS and semantic rules on the method, URI, query, headers and cookies, with the scope's preset and mode | 403 (or the rule's status) |
| Dispatch (`sites.rs`) | `forward_auth` to an external authentication service, before the body is read; the site's redirects | the service's answer; 503 when it is unreachable |
| Handler (`site_proxy.rs`, `wafi-llm`) | The WAF's body phase (after authentication), ClamAV upload scanning, the API contract's request body schema, GraphQL and gRPC guards, the LLM guard on prompts | 400, 403, 413 |
| Response | CRS response rules (opt-in per scope), sensitive-data scanning of API responses, the LLM output filter on completions; security headers on every response | 502, a redacted body, or a stream ended with `finish_reason: content_filter` |

Requests without a body are judged completely by the edge guard (phases 1
and 2). A request with a body is judged on its head first; the handler
runs the body phase once authentication has passed, so an unauthenticated
client cannot make the gateway buffer and inspect a large body.

## 3. Scopes: one route resolution for every protection

What serves a request (gateway.toml: sites by `name`, routes by path
prefix, a handler kind per route) and how it is protected (security.toml:
profiles attached globally, per site and per route, over a floor) are
configured separately, at the same scopes ([gateway.md](../gateway.md),
**Configuration model**). Three properties make that safe.

```mermaid
flowchart LR
    Q["Request: Host and path"] --> RT["Router, once: site by host, route by the longest prefix of the normalized path"]
    RT --> SK["Scope: site name, route path"]
    SK --> W["WAF preset and mode"]
    SK --> A["Profile attachments: defaults, site, route"]
    SK --> AU["Authentication"]
    SK --> API["API contract"]
    SK --> L["LLM guard"]
    SK --> HD["Handler and upstream"]
    F["Floor"] -.->|"checked at load"| A
```

**One route resolution.** The edge guard resolves a request's site (by
host) and route once, before authentication and WAF phase 1. The route is
the longest route prefix of the path after the site's rewrites, compared
on the path as upstreams get it: percent-decoded once, dot and empty
segments and `;` parameters resolved, backslashes read as slashes
(`Site::resolve` in `crates/wafi-core/src/sites.rs`). The resulting scope
travels with the request; the WAF preset, the policy's attachments,
authentication, API and LLM protection and the handler all take it from
there, and no protection matches the host or path itself.

Before this design (2026-12-30), WAF path exclusions matched
`REQUEST_FILENAME` with their own regular expressions and normalisation,
while the router matched prefixes with its own handling of `..`, `;` and
encodings, and the WAF's per-site tuning was chosen by the Host header.
Every difference between the two was a way to reach one route under
another route's protection: `/public/..;/admin` (a Tomcat path parameter),
`/%2e%2e/` (encoded dots), `//admin` (an empty segment). The worst
instance was a finding: the LLM API's relaxed CRS settings, matched by path
alone, applied to any proxied site that served `/v1/chat/completions`
itself, so SQL injection in that site's JSON bodies passed the CRS
([security/findings.md](findings.md), row E11). Now there is one
answer.

`crates/wafi-gateway/tests/it/scopes.rs` sends 41 path spellings (trailing
slashes and prefix boundaries, letter case, `//` and `.`/`..` segments,
`%2e%2e`, `%2f`, backslashes, `..;` and `..%3b`, `;` parameters, overlong
UTF-8 and double encoding) to sites of both `path_case` settings and
asserts that the scope the request carries is the route whose upstream
answers. Exclusions accordingly have no `path`: an exclusion for some
paths is attached to the route that serves them.

**Letter case.** Route prefixes are compared as the site's upstreams
compare paths (`path_case` on the site in gateway.toml). By default
(`"sensitive"`, as nginx) `/Admin/` is not the route `/admin/` but the
site's own path. An upstream that ignores case (IIS, some Windows and Java
servers) would serve it as `/admin/` under the site's protection, not the
route's: such sites set `path_case = "insensitive"`, and every ASCII case
of a route's prefix (`/Admin/x`, `/ADMIN/x`, `/%41dmin/x`) is that route,
its scope and its upstream; routes differing only in case are refused. The
site's rewrites and redirects, the policy's `path` conditions (rules,
virtual patches, rate-limit counters by path, behaviour detectors and their
distinct-path counts) and the response cache (keys and purges) fold case
for its requests too (`crates/wafi-core/src/paths.rs`); regular
expressions stay as written. Lists that exempt paths from authentication
stay case-sensitive: a spelling they miss is authenticated, which can only
ask for more. `tests/it/scopes.rs` checks every spelling against a route's WAF
profile, a route's exclusion, the site's API contract and a route's LLM
guard, on both kinds of site.

**The floor.** `[floor]` sets what every scope keeps whatever its
attachments say. By default it only keeps the body-error rules
(200002–200016, which refuse bodies the parsers could not read) from being
disabled or excluded. Operators raise it to their baseline: a least `mode`
(`"detect"`: no scope turns the WAF off), CRS classes every scope keeps
(`crs_classes = ["protocol"]`: rules 911, 920 and 921), more `rules`, a
`max_body_bytes` bound. A policy below the floor anywhere is refused at
load, naming the scope and the layer, and the previous policy stays
(`Floor` in `crates/wafi-core/src/security/profiles.rs`).

```toml
[floor]
mode = "detect"              # no scope turns the WAF off
crs_classes = ["protocol"]   # every scope keeps CRS 911, 920, 921
rules = ["200002-200016"]    # the default: the body-error rules
```

F5 NGINX App Protect gives the same advice for its per-`location` policies:
keep a baseline policy at the `http`/`server` level, because a request can
reach a location whose policy is weaker or disabled. With attachments per
route, a mistaken profile, a route added without one, or a path that lands
on an unexpected route cannot take a request below the baseline. The
default stays narrow because operators turn CRS rules (920350, 920450, ...)
and whole sites' WAF off routinely.

**The two files checked against each other.** A policy naming a site,
route or profile that does not exist is refused; a gateway.toml reload
whose new process cannot compile the running policy against it (a site or
route it names is gone, the floor's body limit is exceeded) fails, and the
running gateway keeps serving. Neither file can leave the other pointing
at nothing. With the earlier design, policy keyed by host silently dropped
a site's protection when its hosts changed.

Capabilities that judge clients rather than routes (per-IP rate limits,
bans, reputation, bot checks, XDP) stay global, with `[[rules]]` conditions
for exceptions.

## 4. Threats and the controls against them

### Network, connections and protocols

| Threat | Controls |
| --- | --- |
| Volumetric floods | Azure platform DDoS protection (optionally DDoS IP Protection, or a CDN in front); nothing on the VM can stop a flood that fills its link ([ddos-runbook.md](ddos-runbook.md)) |
| Spoofed SYN floods | SYN cookies answered in the network driver while a listener's queue is full (kernel-compatible cookies, checked by the kernel), so the flood never reaches the stack |
| SYN floods, handshake floods, banned or listed sources | XDP filter in the network driver: bans, block lists, countries and networks dropped; per-source SYN and QUIC handshake rate caps (IPv6 per /64, extension headers walked); SYNs to closed ports dropped; bans enforced before the TLS handshake |
| Connection exhaustion | Global and per-IP connection caps; idle connections closed (5 s when the listener is 80% full), including HTTP/2 connections kept alive by PINGs; per-IP request budget; global concurrency cap with fast 503 |
| Slow-client attacks | TLS handshake, header read and body read timeouts; clients that stop reading a response (including HTTP/2 zero-window) cut off; silent WebSockets closed; header size limit |
| Address rotation within IPv6 | Connection caps, request budgets, lockouts, bans and IP rate limits count an IPv6 /64 as one client |
| Protocol abuse (HTTP/1, HTTP/2, HTTP/3) | Request smuggling closed off (conflicting lengths, bad encodings, obs-fold, NUL refused; Transfer-Encoding wins over Content-Length per RFC 9112; upstream requests framed anew); one Host per request, matching the target; concurrent stream limit; Rapid Reset, CONTINUATION-flood and MadeYouReset fixes; HTTP/2 control-frame floods (PING, SETTINGS, PRIORITY, empty DATA) disconnected; HTTP/3 without 0-RTT, with address validation under load and the same caps, bans and idle limits as TCP |
| Abuse of TCP (layer 4) listeners | Bans and the XDP filter as for HTTP; allow lists; connection caps per client (IPv6 per /64); idle connections closed; TLS passthrough routed by name without decrypting |
| Origin reached around a CDN | `require_header` (e.g. X-Azure-FDID) and trusted-proxy client addresses; at the origin, [origin-lockdown.md](origin-lockdown.md) |

### Authentication and access

| Threat | Controls |
| --- | --- |
| Stolen or forged OAuth / Entra tokens | Signature against the provider's published keys (RSA, RSA-PSS, ECDSA, Ed25519; a key only with its own algorithm; HMAC and `none` refused), expiry (5 min skew), issuer, audience or scope (one of them required); optional roles, required claims (e.g. tenant) and subject allow-list; opaque tokens by introspection; a per-provider algorithm allow-list; tokens bound to a client certificate (RFC 8705) or a DPoP key (RFC 9449) accepted only with that proof |
| Credential guessing | Keys are 192-bit random secrets stored as SHA-256; per-IP lockout after repeated failures, each failure audited and counted toward automatic bans; per-IP request budget before authentication |
| Unauthenticated attack traffic on authenticated sites | Authentication (keys, JWTs) runs before the WAF and the site: requests without valid credentials are refused at the cost of a key lookup or signature check; identity headers to upstreams are set only by the gateway (clients' removed from every request) |
| Unauthenticated access to proxied apps | `forward_auth` to an external service (Authelia, Authentik, oauth2-proxy) before the body is read; fails closed (503); identity headers only from the service (clients' removed); exclusions compared on normalized paths (`..`, encoded dots, `;` parameters cannot reach a protected path) |
| Unauthorized clients of partner or internal sites | Client certificates (mutual TLS) per site: chain to your CA, revocation lists, required or optional; asked only for those sites; 421 on connections made for other names; RFC 9440 headers to upstreams, never from clients |
| Cross-origin abuse (CORS) | Allowed origins only (exact or `*.domain`); `*` with credentials refused; preflights answered without passing upstream; `Vary: Origin` |
| Known-bad networks, unwanted regions, abusive sources | Policy rules on IP sets (inline, files, refreshed feeds such as Spamhaus DROP), country and ASN, DNS blocklists; automatic bans after repeated blocks; operator bans |
| Bots, credential stuffing, scraping | Per-route rate limits (by IP, header, JA4, ...), browser proof-of-work challenge, crawler verification by reverse+forward DNS, JA4 TLS fingerprints |

### Application attacks

| Threat | Controls |
| --- | --- |
| Injection, scanners, known exploits in headers, URI, query and bodies | OWASP CRS 4.32 on the in-house engine (wafi-modsec) with the semantic rules, anomaly scoring, early blocking; modes and tuning per site and route (profiles), with a floor no attachment goes below ([section 5](#5-the-waf)) |
| A route protected less than meant, or a path that reaches one route while its protection is chosen for another | Protection keyed by the scope the router resolved, once, in the edge guard (no protection matches paths itself); a floor no profile or attachment can go below, checked at load ([Scopes](#3-scopes-one-route-resolution-for-every-protection)) |
| WAF denial of service | Linear-time regex engine (no catastrophic backtracking; patterns only PCRE can run go to a backtracking matcher with a step limit, and the CRS uses none); compressed request bodies decoded only up to a bounded multiple of their size (`edge.max_decompression_ratio`), on the compute pool rather than the event loop |
| Path traversal (static files) | Percent-decoding and `..`, encoded-slash and backslash handling by the file server; nothing outside `root` is served |
| Open redirects, header smuggling through rules | Redirect targets are paths or absolute URLs, and a path never becomes `//host`; rules cannot set framing, hop-by-hop or identity headers; values cannot hold line breaks |
| Malicious uploads, malformed API bodies | ClamAV scanning of uploads; request bodies held to the site's API contract (OpenAPI or inline endpoints: JSON Schema, Content-Type, required bodies, `readOnly` properties), also on case and encoding variants of a declared path |
| Broken object-level authorization (BOLA), mass assignment, shadow APIs | The API contract ([security/api-contract.md](api-contract.md)): claim binding, enumeration detection, `readOnly`/`writeOnly` properties, an inventory of undocumented endpoints |
| Attacks over gRPC | Calls pass the same bans, policy rules, rate limits, authentication and WAF (headers and path) as other requests, refused in gRPC's form; only on sites that enable it (`grpc = true`); with the policy's `[sites.<name>.api.grpc]`, method lists, descriptor-set validation and the messages' text fields inspected by the semantic rules; each message limited to `max_body_bytes`; an oversized message is not counted against the upstream |
| Abuse over WebSockets | Message size and rate limits; the WAF on client messages, binary ones judged as text by default (with `websocket.binary = "limits"`, a binary message that is not valid UTF-8 keeps only the size, rate and decompression limits) |
| Data leakage in responses (proxied apps) | CRS response rules (SQL/stack-trace errors, directory listings, web shells), opt-in per site or route; sensitive-data scanning of API responses |
| Cache poisoning or leaks between users | RFC 9111: nothing `private`, `no-store` or with `Set-Cookie`; authenticated requests share only `public` responses; `Vary` respected (encoded bodies vary on `Accept-Encoding`); clients' `Cache-Control` ignored by default (no cache busting); bounded memory |
| Duplicate side effects from retries | POST/PATCH sent again only when nothing reached the upstream (unless allowed), as nginx |

### Upstreams and extensions

| Threat | Controls |
| --- | --- |
| Credentials leaking to or between upstreams | Credentials the gateway verified (API keys always, OAuth tokens unless `forward_token`) are not passed upstream; credentials for upstreams come from files or token endpoints, replace the client's, are marked sensitive for HTTP/2 header compression, and are never logged; redirects are not followed, so they reach no other host; token endpoints only over TLS (except loopback) |
| A client posing as a signed-in user to an application that believes an authenticating proxy's headers (`Remote-User`, `X-Forwarded-User`, Kong's, Azure's, Google's, AWS's, Next.js's `X-Middleware-Subrequest`) | Those identity headers are removed from every client request before it goes upstream, on every HTTP version and WebSocket upgrades, and from request trailers; `forward_auth` sets its own after that; a site behind another authenticating proxy keeps only the ones it names in `trusted_identity_headers` ([gateway.md](../gateway.md), "Identity headers") |
| Impersonated upstreams | Upstream certificates always verified (system roots or a private CA); mutual TLS with a client certificate per site, route or TCP proxy; renewed certificates picked up without a reload |
| Stolen upstream tokens or client secrets | `private_key_jwt` (no shared secret to leak; short-lived signed assertions); DPoP-bound tokens (useless without the gateway's key; proofs bound to method, URL and token) |
| A faulty or hostile plugin | proxy-wasm plugins run in WebAssembly: no files, environment or sockets; HTTP calls only to upstreams the configuration names, on paths it cannot turn into other hosts; memory cap; per-callback time limit; a trapped instance is replaced and its request refused (unless `fail_open`); the module's SHA-256 can be pinned |
| Certificate abuse (on-demand TLS) | Names issued only if allowed (patterns or an `ask` service); per-minute issuance cap; refusals cached (bounded memory); renewals re-checked |

### The LLM API

| Threat | Controls |
| --- | --- |
| Sensitive data or credentials sent to or returned by models; prompt injection | LLM protection: PII and credential detectors (block, redact, detect), injection heuristics, an in-process prompt-injection classifier on prompts and tool results, Azure AI Content Safety Prompt Shields and harm categories, streamed output filtering |
| Oversized or cost-amplifying requests | 1 MiB body limit; bounds on `max_tokens`, `n`, `best_of`, `logprobs`, message count, stop sequences; per-key token rate |
| Quota abuse by a valid key | Per-key RPM, TPM and concurrency; model allow-lists; revocation takes effect within seconds |

### Operations

| Threat | Controls |
| --- | --- |
| Outage during changes | Reloads and upgrades hand the listening sockets to a new process (no refused connection); a configuration that fails to start leaves the running gateway serving |
| A stop or reload held up by connections (a flood's half-open ones, slow clients) | Clients that have sent nothing are closed as draining starts, idle connections after a 2 s grace (a request then is still answered); requests in flight get `[timeouts] shutdown_drain_ms` (30 s), then are cut; the process ends within that bound plus 5 s ([gateway.md](../gateway.md#global-settings)) |
| Log flooding | Bounded log queues (dropped and counted, never blocking requests); logs rotated at 512 MB, checked hourly |

### Dynamic backends (the node table)

An orchestrator can set a pool's backends at run time through
`PUT /admin/v1/nodes` (the dynamic backend pool API,
[gateway.md](../gateway.md#dynamic-backend-pool-api)).

| Threat | Controls |
| --- | --- |
| Someone else rewrites the routing | The API is on the admin listener (loopback by default) and takes the admin token or a scoped token with the security_admin role; wrong credentials are refused for a minute after 20 from one address |
| A node table that points the gateway at internal services (server-side request forgery) | `base_url` must be a plain `http`/`https` origin with no user name, path or query; unspecified, multicast, broadcast, link-local and cloud metadata addresses are refused; one bad node refuses the whole table |
| A stale orchestrator undoing a newer one's table | Versions only go forward (`409 stale_version`) |

The back ends themselves (how they are reached, isolated and started) are
the deployment's. [spotkeeper](https://github.com/huangyingting/spotkeeper),
which runs Azure Spot VM pools behind the gateway, describes its own:
WireGuard tunnels dialled by the nodes, nodes without inbound access,
fenced controllers, per-tenant actuators with managed identities.

## 5. The WAF

The gateway runs its own ModSecurity v3 engine (`wafi-modsec`, begun as a
copy of zentinel-modsec) with the OWASP Core Rule Set vendored in
`third_party/coreruleset` (v4.32.0; installed at
`/usr/share/wafi/coreruleset`). `[waf]` in gateway.toml names the CRS
directory (`crs`), switches the semantic rules (`semantic`, on by default)
and adds the operator's rule files (`before_crs`, `rules`); the gateway
assembles the rest itself (`Waf::directives` in
`crates/wafi-core/src/waf.rs`), in this order:

```mermaid
flowchart TD
    E["1 engine.conf: engine settings, body processors, body-error rules, SecRequestBodyLimit"] --> S["2 CRS crs-setup.conf.example"]
    S --> T["3 Generated tuning: one preset per effective WAF profile, response inspection, virtual patches"]
    T --> BC["4 Operator's before_crs files"]
    BC --> CS["5 crs-semantic.conf: how the CRS and the semantic rules decide together"]
    CS --> CRS["6 CRS rule files, semantic.conf just before REQUEST-949, detect-mode markers after"]
    CRS --> OR["7 Operator's rules files"]
    OR --> LIM["8 limits.conf: regex searches without an answer"]
```

1. `crates/wafi-core/waf/engine.conf` (built in): engine settings, body
   processors, the body-error rules of ModSecurity's
   `modsecurity.conf-recommended` (200002–200016,
   [waf/request-bodies.md](../waf/request-bodies.md)); then
   `SecRequestBodyLimit`, the largest `max_body_bytes` of any site.
2. The CRS's `crs-setup.conf.example`: CRS defaults (paranoia level 1,
   threshold 5).
3. Tuning generated by the gateway (`crates/wafi-core/src/security/waf_tuning.rs`):
   CRS early blocking for every request, then one engine preset per
   distinct effective WAF profile of the security policy (paranoia,
   thresholds, CRS classes and mode, the semantic rules' mode, disabled
   rules, exclusions, methods and content types; the LLM API's settings for
   the scopes it serves, below; gRPC's content types for gRPC sites),
   chosen per request by the request's scope ([gateway.md](../gateway.md),
   **Profiles**); response inspection and virtual patches.
4. The operator's `before_crs` files (the CRS's REQUEST-900 slot, for
   exclusions that must run before the CRS initializes).
5. With the semantic rules, `crates/wafi-core/waf/crs-semantic.conf`
   (built in): how the two decide together, layered by confidence. The
   semantic rules decide injection, and the CRS's rules for it only score
   and log (their anomaly threshold is out of reach unless the operator set
   one, or the scope's semantic rules are not blocking); the CRS rules of
   classes the semantic engine does not parse (913, 921160, 922, 930, 931,
   944),
   the PHP upload file names (933110, 933111, 933220) and the access
   policy block alone ([evaluation.md](../benchmarks/evaluation.md),
   "Combining the CRS and the semantic rules").
6. The CRS rules, with `crates/wafi-core/waf/semantic.conf` (built in: the
   `@detectSemantic` rules 210001–210009, 210011 and 210012) placed just before
   the CRS's blocking evaluation (REQUEST-949), so their anomaly score
   counts in it. After the semantic rules and after each of the CRS's
   blocking evaluations come the rules that record what a capability in
   `detect` mode would have blocked (`waf/modes-*.conf`, 210101, 210102
   and 210111–210114).
7. The operator's `rules` files.
8. `crates/wafi-core/waf/limits.conf` (built in, last): 200015 (phase 1)
   and 200005 (phase 2) refuse a request whose regex search ended without an
   answer.

Rule 210011 is the fallback for bodies the parsers could not read: when
`REQBODY_ERROR` is set, it runs the semantic engine over the raw
`REQUEST_BODY` in every language, so an attack in a malformed body is
still judged even where an operator has turned off rule 200002 (which
refuses such bodies outright).

### The LLM API's settings

Prompts legitimately contain code, SQL and markup that the model never
executes; inspecting them as web input would block normal use. So for the
requests of the sites and routes whose handler is the LLM API (their kind
is `llm` in gateway.toml, as the router resolved it; never a match on host
or path alone), the tuning sets:

* Methods `GET POST`; content type `application/json` only.
* The arguments of the completion, embedding and Responses endpoints are excluded
  from the CRS's injection rule families (SQLi, XSS, RCE, PHP, LFI/RFI,
  Java, generic, protocol) and from the semantic rules (their arguments and
  the body). Headers, URI and query strings are still inspected, and the
  gateway validates the body's structure itself. Prompt risks are handled
  by the LLM guard ([section 6](#6-the-security-policy)).

Reverse-proxy and file scopes get the CRS defaults (forms, uploads, XML)
widened with `text/plain` (browser beacons), CSP and Reporting API
reports, PUT, PATCH and DELETE, and the charset spelling `utf8`; TRACE and
`X-HTTP-Method-Override` stay refused. A proxied service with its own
`/v1/chat/completions` keeps every rule on its arguments
(`llm_relaxation_acts_on_llm_scopes_alone` in `waf_tuning.rs`).

### Modes and logging

The WAF's mode is the security policy's, per scope (`waf.mode` of the
profile attached there, at least the floor's): `block` (reject with 403),
`detect` (record only) or `off`, the same switch every protection takes
(the policy's `[sites.<name>.api]` and each of its parts too). The CRS and
the semantic rules have modes of their own (`waf.crs.mode`,
`waf.semantic.mode`): one in `detect` records what it would have blocked
while the other still decides. Use `detect` when introducing new rules or
clients.

Matches are logged with the IDs of the rules that matched, counted in
`wafi_gateway_waf_matches_total{mode}` and
`wafi_gateway_waf_rule_matches_total{rule}`, and recorded in the request
log (`waf` field) and the security audit log, with the site, route and
profile that decided.

A request the WAF engine could not evaluate (the engine returned an
error in a request phase) is refused rather than let through
uninspected: its verdict names the pseudo-rule `engine-error` (not a
SecLang rule, so no exclusion or `disable_rules` entry can name it) and
follows the scope's mode like any other, so `detect` only records it. A
response the engine could not evaluate is passed, with a warning in the
log: the request was already admitted and served (`ENGINE_ERROR` in
crates/wafi-core/src/waf.rs).

### Updating the CRS

`wafi-gateway waf update-crs` downloads a CRS release and verifies its
SHA-256 digest; the new rules must load with the live tuning, block a
known attack and pass an ordinary request before the CRS symlink is
switched; then the gateway is reloaded (and switched back if it refuses).
It parses an archive from the internet, so the weekly unit runs it as `wafi`
with no capabilities and the gateway's sandbox; `wafi` owns the CRS directory
(the gateway's own sandbox keeps it read-only), and running it as root into a
directory another user owns is refused.
The smoke test is what caught CRS 4.31's change to `allowed_methods`,
which would otherwise have blocked every request.

The engine passes every case of the CRS 4.32 regression corpus
(`scripts/test/crs-conformance.sh`, an exact count gate of 5463). A managed
WAF/DDoS layer in front of the gateway is an open option (issue #25); when
one is used, configure `[edge] trusted_proxies` and `require_header`.

## 6. The security policy

`/etc/wafi/security.toml` (reloaded on change, on SIGHUP and through the
admin API; a broken file is refused and the previous policy stays) holds
everything above the CRS: IP sets and feeds, geography, ordered rules with
allow, block, log, rate-limit, ban and challenge actions, automatic bans,
bot verification; and, per site and route, profiles of WAF modes and
tuning, deep inspection, API protection and LLM protection over a floor
([Scopes](#3-scopes-one-route-resolution-for-every-protection)). Every
decision is written to the security audit log
(`/var/log/wafi/security.jsonl`) with credentials redacted, and can be sent
to Azure Monitor / Microsoft Sentinel, Splunk or an HTTP collector. With
`[security.redis]`, several gateways share rate-limit counters and bans;
when Redis is unavailable each falls back to local state.

LLM protection never logs matched values, only their kinds. Prompts that
are redacted reach the model redacted; blocked prompts never reach it.
Streamed completions are filtered as they flow: text is held back only
while a detector could still match across chunk boundaries, and a blocked
span ends the stream (and the generation) with
`finish_reason: content_filter`. The built-in `llm` profile detects
personal data, credentials and injection in prompts and does not scan
completions, because scanning a stream holds its tokens back; an
attachment turns output scanning on.

## 7. OAuth and Entra ID

`[[oauth]]` providers accept access tokens from any OAuth 2.0 / OpenID
Connect identity provider. The token's issuer selects the provider, but
nothing in the token is trusted until its signature checks out against that
provider's keys.

* **Key discovery.** OpenID discovery documents must name the configured
  issuer, so a look-alike document cannot point key lookups elsewhere.
* **Audience or scope required.** Every provider needs `audiences` or
  `required_scopes`, so tokens the provider issued for other applications
  are refused.
* **Opaque tokens** are introspected with the gateway's own client
  credentials.
* **Introspection caching.** Active answers are cached for at most
  `cache_secs` and never past the token's expiry, so a revoked token stops
  working within `cache_secs`.
* **Provider outages.** An unreachable introspection endpoint refuses
  requests with 503 and does not lock clients out.
* **Sender-constrained tokens.** A `cnf` the gateway cannot check refuses the
  token; DPoP proofs are single-use within their window (a bounded cache per
  instance, and Redis when configured).
* **Browser sign-in** (`[sites.auth.sso]`): PKCE, state and nonce kept in a
  signed cookie; session cookies signed per site and never sent upstream;
  redirects only to paths of the site; cross-site requests that change
  something may not use a session.

`[entra]` is the Microsoft Entra preset. It accepts Microsoft Entra access
tokens as Azure OpenAI does. Keys are fetched from Entra's JWKS endpoint,
cached, refreshed hourly and on demand (at most once a minute,
single-flight) when a token names an unknown key. Accepting the
`https://cognitiveservices.azure.com` audience lets stock Azure OpenAI SDKs
work unchanged, but it also means any token a principal in the allowed
tenants obtains for Azure OpenAI is accepted here: restrict with
`allowed_object_ids`, or use a dedicated app registration audience with
`required_roles`. Entra principals get their own rate and token limits.

## 8. TLS

rustls with TLS 1.2/1.3 and AEAD suites only. Certificates come from Let's
Encrypt (or a configured private ACME CA) through TLS-ALPN-01 on port 443,
one certificate per site selected by SNI, cached in
`/var/lib/wafi/gateway/acme` and renewed automatically. An optional :80
listener only redirects to HTTPS. HSTS and restrictive security headers are
set on every response.

## 9. Secrets

| Secret | Where |
| --- | --- |
| API keys | SHA-256 hashes only, `/var/lib/wafi/gateway/keys.json` |
| Gateway admin token, backend key (`backend_api_key_file`), other secret files the configuration names | `/etc/wafi/secrets` (root:wafi 0640) |

Calls to Azure services (Managed Redis, Content Safety, Azure OpenAI,
Azure Monitor) can authenticate with the VM's managed identity instead of a
stored secret.

## 10. Hosts

* The shipped systemd units (`deploy/gateway/systemd/`) run the gateway as
  the unprivileged `wafi` user with systemd sandboxing (read-only system,
  no new privileges, syscall filter, no capabilities except
  `CAP_NET_BIND_SERVICE`).
* The host itself (operating system, patching, SSH) is the deployment's.
  The gateway VMs spotkeeper deploys run Ubuntu 24.04 with Trusted Launch
  (secure boot, vTPM), unattended security updates and Azure automatic
  guest patching, and take SSH with keys only, from operator addresses
  only.
