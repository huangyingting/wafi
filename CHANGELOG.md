# Changelog

What changed in each release of WaFi, newest first. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0.0 a minor version
(0.x.0) may change configuration or behaviour without keeping the old
form. How a release is made, and how the section of a new version is
drafted from the commits and edited, is in
[docs/development/releases.md](docs/development/releases.md).

## [0.2.0] - 2027-01-01

Many new features, and several changes of behaviour that can refuse requests
0.1.x let through or change how the gateway is run. Read **Upgrading**
before you upgrade. Coming from 0.1.0, the 0.1.1 notes below apply too.

### Upgrading

**Installing**

- Upgrade with the new package's `install.sh`, not by copying the binaries.
  `/usr/share/wafi` now belongs to the `wafi` user and the weekly CRS update
  runs as `wafi`, so run CRS commands as that user:
  `sudo -u wafi wafi-gateway waf update-crs` (as root they are refused).
- With Proxy-Wasm plugins, run `install.sh` with your configuration in
  place: it adds a systemd drop-in that plugins need and restarts the
  service, which cuts open connections. (Under the 0.1.x unit a plugin
  could not load.)
- Before switching, run the new `wafi-gateway check` on your configuration.
  The 0.1.0 example configurations pass unchanged. New error: a file in
  `client_certs.crl_files` that holds no revocation list. A list past its
  next update now refuses the certificates it covers, so check that yours
  are current.

**Requests that may now be refused.** Consider running with the WAF in
`detect` first and reading the audit log.

- MongoDB operators such as `$gt` or `$ne` as parameter names or JSON keys
  (rule 210018). For an API that takes them, declare the field `querydsl`
  in the contract, or disable the rule on that route.
- The structure of JSON and XML bodies is judged (210017), and so are bodies
  with no `Content-Type` or an unknown one (210019).
- Uploads named as a web server configuration file (`.htaccess`,
  `.htpasswd`, `.user.ini`, `web.config`, `php.ini`; 210014) or as a PHP
  script or session file (CRS 933110, 933111, 933220).
- Header injection in a query parameter (CRS 921160) now blocks alone, and
  new rules 210030-210033 refuse four known CVE exploits.
- Semantic detection catches more command and SQL injection (behind quotes
  or comments, padded values, unusual white space). A raw binary upload may
  rarely be refused; `waf.raw_body = true` on routes that store bodies
  unparsed avoids that.
- Your own SecLang rules (`[waf] rules`): an action written without a comma
  after a quoted value (`msg:'x' deny`) is refused at load (its `deny` was
  silently lost); text operators keep trailing blanks; `SecAction` with
  `chain` now chains.
- A token bound to a key or certificate (a `cnf` claim) is refused without
  its proof, or with an unknown method; `sender_constraint = "off"` on the
  provider restores the old behaviour. The admin API refuses bound tokens.
- PostgreSQL and MySQL proxies refuse malformed protocol messages, with or
  without a policy.
- The Redis proxy, with a policy, refuses a null or non-standard length in a
  request (such as `$-1` or a zero-padded number).

**Traffic**

- Client headers that name the user (`Remote-User`, `X-Forwarded-User`,
  `X-MS-Client-Principal` and the like, also spelled with `_`) are removed
  before forwarding. If another authenticating proxy sits in front of the
  gateway, list its headers in the site's `trusted_identity_headers`.
- Shutdown and reload close the remaining connections after
  `[timeouts] shutdown_drain_ms` (30 s), long downloads, event streams,
  WebSockets and LLM streams included. Keep systemd's `TimeoutStopSec`
  above it by a few seconds.
- A client taking a response more slowly than `[edge] min_send_rate`
  (240 bytes/s) for `send_timeout_ms` is cut off (on HTTP/2, that stream).
- Retries have a budget: 20% of the requests in flight, at least 10
  (`retries.budget_percent`).
- Rate limits are token buckets with a new `burst` (default: `requests`).
  About twice `requests` can pass within one window, spread out rather than
  all at the window's edge. `limits.counter_keys` (default 500,000, at
  least 65,536) bounds the tables. Auto-ban and behaviour detectors count
  over a sliding window.
- Cache: `must-revalidate` also stops `stale-if-error`; `s-maxage` stops
  serving a stale answer while refreshing; a 200, 404 or 410 that may not be
  stored removes the old copy.
- Static files are sent with an `ETag`, and a `.zst` file beside a file is
  now served to clients that accept zstd: keep such files current or delete
  them.
- A bot challenge for a request that is not a page load answers 403 with a
  JSON body instead of the proof-of-work page.
- `[circuit]` settings now also apply on the direct proxy path.

**API protection and plugins**

- Sites with API protection check responses for unsafe CORS headers and
  required headers, logging only (`detect`) unless you set `block`.
- A request that a plugin changes is judged by the WAF again.
- OpenAPI files in YAML are read more strictly (for example, a byte order
  mark inside a document or an unknown tag is refused).

**Shared state (`[security.redis]`)**

- Rate-limit keys moved from `rl:` to `tb:`: during a rolling upgrade, old
  and new gateways count separately.
- The WAF's persistent collections (IP, SESSION, USER, GLOBAL) are now
  shared between gateways, so their thresholds count every gateway's
  requests; `collections_sync_ms = 0` keeps them per gateway.
- A Redis user restricted by a command ACL also needs `GET`, `SET`,
  `PEXPIRE`, `TIME`, `HDEL`, `HGETALL` and `HINCRBY`, and `ROLE` with a list
  of addresses or Sentinel.
- A connection that stays silent for four command timeouts while requests
  wait is dropped and reopened.

**Admin, logs and metrics**

- Emptying or deleting the admin token file revokes the token at once.
  After 20 wrong credentials in a minute, an address gets 429 for the rest
  of it.
- Secrets in queries, paths and headers are redacted in the audit log, the
  request log and exports (`[security.redact]` adds names and patterns).
- No metric or admin route was removed. New: connection close reason
  `stream_stall`, `wafi_gateway_counter_evictions_total`, `llm_cache_*`,
  UDP `dns_*` results, and request log fields `cost` and `cache` on LLM
  requests.

**LLM API**

- Any 5xx from a backend now moves on to the next target (before: 500-504).
- The guard also judges one layer of base64 and hex, so it refuses more.

### Security

Fixed since 0.1.1:

- Client certificate revocation lists were read only at start, a list past
  its next update was still accepted, and connections already open stayed
  open after revocation. A list file with no list in it silently turned
  revocation off.
- Headers naming the user could be sent by a client to the application
  behind the gateway.
- Rate-limit, counter and behaviour tables could grow without bound.
- The WAF could miss some injections: certain values and body shapes were
  not fully inspected, plugin-modified requests were not judged again, and a
  BOLA threshold could be reached late.
- A ban published while a gateway was syncing with Redis, or a change made
  while Redis refused writes, could be lost.
- Some forms of unsigned JSON Web Tokens were not detected.
- The weekly CRS update ran as root.
- Redis proxy: a blocked command's name could add lines to the reply and the
  log, and a refusal could be written inside a Pub/Sub message.

### New

- **Proxy:** 103 Early Hints (`early_hints`), HTTP priorities (RFC 9218),
  per-connection request and age limits, gRPC-Web (`grpc_web`), custom
  refusal pages and compression settings, ETags, stale-while-revalidate,
  ranges from cache, purge by tag, cache key control, request mirroring and
  tap sites, least-latency balancing, upstreams from DNS (`discovery`), a
  health endpoint (`health_listen`), overload protection
  (`[edge.overload]`).
- **TLS:** revocation lists reload; ACME renewal information, external
  account binding, certificate profiles and a fallback CA.
- **WAF:** log, challenge or block per rule or tag (`waf.rule_actions`),
  exclusions by method and client address, refusing only on high-confidence
  findings (`waf.semantic.block_at`), upload type lists (`waf.uploads`),
  leak scanning of responses (`response_leaks`), more detectors.
- **API protection:** per-operation quotas and size limits
  (`x-wafi-rate-limit`, `x-wafi-max-page-size`, `x-wafi-max-array-items`),
  operations behind a shared dispatcher (`x-wafi-selector`), CORS and
  response header checks.
- **Accounts and bots:** declared login endpoints, breached-password checks
  (`[account.leaked_passwords]`), credential stuffing and brute-force
  detection, AI-crawler categories for bot rules, a client-side script
  inventory with change alerts, threat feeds with categories and expiry.
- **Authentication:** sign-in for sites with OpenID Connect
  (`[sites.auth.sso]`), certificate-bound and DPoP tokens, per-provider
  signature algorithms.
- **Operations:** scoped admin tokens with expiry, OTLP metrics and logs,
  request log sampling, security analytics in the console, syslog (CEF,
  LEEF or JSON) and alert webhooks, `check --against` to see what a new
  `gateway.toml` changes.
- **LLM:** `/v1/embeddings`, `/v1/responses`, `/v1/usage`, prices and cost,
  an exact-match response cache (`[llm_cache]`, off by default), node choice
  by load and prompt prefix, and a second prompt-injection model for tool
  results (`tool_model_dir`, off by default; its weights are in a private
  repository).
- **Layer 4:** TCP health checks, MongoDB and MQTT inspection, DNS checks on
  `[[udp]]`.
- **Shared state:** Redis Sentinel and lists of addresses.
- **Plugins:** routes can name their own plugins.
- **Packages:** aarch64 builds and a multi-arch container image,
  `ghcr.io/huangyingting/wafi`.

## [0.1.1] - 2027-01-01

Security fixes. Everyone running 0.1.0 should upgrade; no configuration
changes.

### Security

- HTTP/2: a remote client could hold a connection, and the responses
  buffered for it, open indefinitely.
- Reverse proxy and gRPC: a request body that a client aborted, stalled or
  sent over the limit was counted as the upstream's failure and could open
  its circuit for everyone. The client is now answered (400, 408 or 413) and
  the upstream's health is untouched.

### Changed behaviour

- While a request body streams to an upstream, time spent waiting for the
  client is not part of `first_byte_ms`; the client has
  `edge.body_read_timeout_ms` to send each next piece.

## [0.1.0] - 2026-12-31

The first release. WaFi is a self-hosted gateway written in Rust: a reverse
proxy with a built-in web application firewall (WAF), meant to be the only
public entry point of web sites, APIs and LLM services.

### Serving

- Reverse proxy and static files over HTTP/1.1, HTTP/2 and HTTP/3, on
  WaFi's own HTTP stack; load balancing, WebSocket and server-sent events.
- TLS with certificates from files or from an ACME authority (such as
  Let's Encrypt), renewed automatically.
- Two configuration files: `gateway.toml` says what serves a request
  (sites by name, routes, a handler kind per route), `security.toml` how it
  is protected, per site and route over a floor no setting may go below.

### Protection

- A ModSecurity-compatible WAF engine running the OWASP Core Rule Set
  v4.32.0, with WaFi's semantic detectors for 13 attack languages (SQL,
  shell, XSS, path traversal, SSRF, templates, NoSQL, XML, LDAP, XPath and
  others) beside it.
- One switch for every protection: `mode = "off" | "detect" | "block"`.
- API protection from an OpenAPI contract: schema checks, BOLA and
  mass-assignment checks, sensitive data in responses (detected or
  redacted), GraphQL and gRPC.
- Edge protection: rate limits, automatic bans, bot checks, and an XDP
  packet filter that drops banned sources in the network driver.
- Authentication: API keys, OAuth and OpenID Connect, Microsoft Entra ID.

### LLM API (`wafi-gateway` only)

- An OpenAI-compatible API in front of model servers, with per-key quotas,
  model routing, a dynamic backend pool and a prompt-injection classifier
  (a DeBERTa model run in pure Rust on the gateway's CPU).

### Extensions and operations

- Proxy-Wasm plugins in a WebAssembly sandbox.
- An admin API and a web console; Prometheus metrics; request and security
  audit logs; shared state between gateways through Redis.

### Release package

- `wafi-gateway` (with the LLM API) and `wafi-edge` (without it) as fully
  static Linux x86-64 binaries, built with profile-guided optimisation, with
  the CRS, systemd units, an installer and example configuration.
