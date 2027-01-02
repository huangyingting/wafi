# Changelog

What changed in each release of WaFi, newest first. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0.0 a minor version
(0.x.0) may change configuration or behaviour without keeping the old
form. How a release is made, and how the section of a new version is
drafted from the commits and edited, is in
[docs/development/releases.md](docs/development/releases.md).

## [0.3.0] - unreleased

Many new features, and changes of behaviour that can refuse requests 0.2.x
let through or change how the gateway is run. Read **Upgrading** before you
upgrade.

### Upgrading

- **Browser sign-in user IDs change** from `sso:<subject>` to
  `sso:<issuer>#<subject>` (issuers other than Entra). Rewrite
  `api.bola.allow_actors` entries and anything that stores or matches the old
  ID (`X-WaFi-Principal`, `wafi.principal`, log queries); bind contracts to
  `claim:sub` for the bare subject. `issuer` may not have a query or fragment.
  Upgrade a site's instances together; users sign in once more. Client
  certificate subjects containing separators are now escaped, so those IDs
  change too.
- **Review class-tag exclusions and rule actions.** Exclusions and rule actions
  by attack class (`attack-sqli`, ...) now also apply to the semantic
  detection, so a policy written for CRS rules can protect less; check broad
  targets such as `ARGS` and `log` actions. A floor that keeps semantic rules
  now refuses `log` or `challenge` by class tag when the policy loads.
- **An unknown rule directive now fails the load**; run `wafi-gateway check`
  (`--strict` lists rules that can never match) first.
- **PostgreSQL and MySQL `upstream_tls`** now negotiates TLS inside the
  protocol: a front that expects TLS at once stops working. With TLS on both
  sides, libpq needs `channel_binding=disable`; MySQL `caching_sha2_password`
  full authentication fails with TLS on one side only.
- **gRPC calls obey the route's timeouts**: `idle_ms` (60 s without data either
  way) and `total_ms` (30 min). Raise them for watch and subscribe streams.
- **gRPC health checks** now use `grpc.health.v1` (a server without the service
  counts as healthy); a `health_check.path` without `type` stays an HTTP check.
- gRPC calls and WebSockets count against `max_upstream_in_flight`; gRPC
  connects use `connect_ms`.
- Layer-4 server frame errors are counted as `bad_upstream_frame` (were
  `bad_frame`); the plugin histogram buckets changed.

### New

- TLS: several own certificates chosen by server name and reloaded on change,
  `edge.tls_min_version`, TLS on the admin listener, PROXY protocol on the
  HTTP, HTTPS and redirect listeners, a private CA and client certificate for
  `rediss://`, and TLS, ACME and Redis metrics with certificate alerts.
- Proxy: `unix:` upstreams, per-route health checks, expected statuses and
  circuit settings, DNS discovery for gRPC, a per-route `max_body_bytes`, a
  per-site `error_page`.
- WAF: `wafi-gateway waf test`; security events carry the semantic findings,
  and exclusion suggestions can exclude a finding's class; the logging phase
  runs and `SecAuditLog` is written.
- API protection: form and multipart bodies and (opt-in) responses validated
  against their schema, the inventory and baselines kept across restarts
  (`state_dir/api-state/`, which holds client IPs), sequences and provenance
  shared through Redis.
- Authentication: per-route rules, `principal_header` and client-certificate
  principals, `unreadable` logins can be refused, a token prefix per
  introspection provider.
- LLM: pool health checks and failure thresholds; request and token limits
  hold across gateways that share Redis.

### Changed behaviour

- A body sent to an operation that declares none is schema drift (400 in
  `block`); endpoints declared inline need `content_types` or a schema.
  `readOnly` properties are not required in requests and are refused in form
  bodies. NDJSON answers that an operation declares are not held to its JSON
  schema.
- A JSON body sent as `text/plain` or as a CSP report is judged like
  `application/json`, not also as raw text.
- gRPC messages of the JSON codec are judged as JSON bodies (0.2.x refused
  them where the WAF blocks), and `api.grpc` refuses repeated JSON keys.
- LLM: secrets split across fields are found by a new method, so long chats and
  streamed tool calls are no longer refused for their length. A match built
  only from bare numbers (a card number split into numeric fields) is recorded,
  not blocked; pieces out of order are found within 64 texts of each other.
- LLM: detect-only routes pass images, token prompts and vLLM fields; the
  Responses API gets the same WAF settings as chat; a provider's `Retry-After`
  is honoured (at most 60 s), and a backing-off provider is tried last; large
  prompts are inspected on the compute pool, which can answer 503 `guard_busy`.
- Layer-4 refusals count toward `auto_ban`, for what the client did only;
  `accept_proxy_protocol` refuses untrusted peers.
- Findings about the application's responses no longer count against the
  client, and with `waf.semantic.mode = "detect"` API field kinds no longer
  block.
- WebSocket and later gRPC messages are audit-logged only when a rule matched.
- Cache: a successful unsafe request invalidates the URL; cached sites send the
  upstream a canonical `Accept-Encoding`. Compression weakens strong ETags,
  honours `no-transform` and skips compressed formats.
- Plugins: local replies run the response callbacks, HTTP call answers over
  1 MiB fail, request trailers are dropped on plugin sites.
- One failed half-open probe reopens a circuit; after three Redis timeouts in a
  row local state is used without waiting; a non-loopback `admin_listen`
  without `[admin_tls]` warns; a broken-off upload is answered 400.

### Performance

- Memory no longer keeps the caches of dropped rule sets after a reload.
- Class-tag exclusions and rule actions cost much less.

## [0.2.3] - 2027-01-02

A security release: everyone running 0.2.2 or earlier should upgrade. No
configuration change is required.

### Changed behaviour

- Where `api.grpc` blocks, it judges every message of a call itself, the first
  ones too, whether the WAF is off, only detects or also blocks. WAF
  exclusions, `rule_actions` and `semantic.block_at` do not lift what it
  refuses, so a call that passed before can now be refused.
- Rule statistics, security events and API protection's tables keep paths,
  hosts and names cut to a bounded length. API discovery does not record a
  call whose path template is over 1 KiB (it counts in `not_recorded`) and
  does not keep header, content-type or field names over 256 bytes.
- WAF exclusion suggestions are offered only for a name an exclusion reads
  literally, and name the variable a rule's log data names with a macro
  (`found within %{...}`), never `TX`.

### Security

- A remote client could make the gateway keep far more memory than it sent,
  through what is kept of requests that match a rule.
- With `api.grpc` blocking and the WAF off or only detecting, the first
  messages of a gRPC call were not judged.
- A client's parameter name could widen a suggested WAF exclusion.
- A value a client sent could choose the variable a suggested WAF exclusion
  names, up to every argument.

## [0.2.2] - 2027-01-02

A security release: everyone running 0.2.1 or earlier should upgrade. No
configuration change is required.

### Changed behaviour

- A password sent to a declared login endpoint is checked against leaked
  passwords also when the body names no user (a password change usually does
  not): with `new_password = "reject"` or an `action` that blocks, such a
  request can now be refused.
- WAF exclusion suggestions are offered only for variables an exclusion target
  accepts.
- The checks for secrets split across the fields of a streamed LLM response
  may read a total that grows with the stream; past it the stream is stopped
  where a check redacts or blocks, and the overflow is recorded where all only
  detect.

### Security

- Some text made the personal-data detectors fail, which ended the request
  that carried or returned it.
- With output checks on, a streamed LLM response could cost far more CPU than
  its size.
- The leaked-password check did not run for a password sent without a user
  name.
- A client's parameter name could add lines to a suggested WAF exclusion.

## [0.2.1] - 2027-01-01

A security release: everyone running 0.2.0 should upgrade. It also carries
performance work and a few fixes. Most setups need no configuration change;
check the gRPC and `[[udp]]` items below before upgrading.

### Changed behaviour

- Bot and proof-of-work clearances are asked for once again: each is now
  bound to the site that issued it.
- A request whose regular-expression search ends without an answer (the
  match limit) is refused with 400, as ModSecurity's recommended settings do.
- A `GET` or `HEAD` with a body is passed to the application and is not
  served from, or stored in, the response cache.
- Forwarding, client-certificate and authentication headers that a client
  sends, names that request header rules set or remove, and the `origin_auth`
  and `upstream_auth` headers are removed in both spellings (`-` and `_`).
- Response header rules and CORS are applied to every response served from
  the cache, with that request's values, not stored with the entry.
- Antivirus: `fail_open` now applies only when the scanner cannot be reached.
  A body the scanner does not pass, or does not answer for in time, is
  refused (so are uploads over clamd's `StreamMaxLength`); uploads of more
  than 100 files are refused (`max_parts`).
- A login that fails is counted even when its credentials cannot be read.
- On gRPC calls every message is judged, not only the first ones; custom
  rules that count matches count later messages too.
- gRPC, where the WAF blocks and `api.grpc` is on (even only detecting): a
  call with a message the WAF cannot read is now refused; 0.2.0 forwarded it.
  That is a message over 256 KiB (`max_message_bytes`), over 1,000 fields, or
  nested deeper than 16; one that is not protobuf (including
  `application/grpc+json`, Thrift and FlatBuffers codecs); compression other
  than gzip; or a truncated frame. For protobuf, raise the limits under
  `[sites.<name>.api.grpc]`; for another codec, put the WAF in `detect` on
  that route, or `api.grpc` off (the WAF then reads no gRPC messages).
- Tokens whose header declares critical extensions (`crit`) are refused.
- Request bodies on the LLM API and bodies read for plugins with
  `request_body = true` count against `max_buffered_body_bytes` (503 with
  `Retry-After` when it is full), and a site's own `max_body_bytes` applies to
  its LLM routes.
- API protection also reads the body of operations that declare only path or
  query parameters, and flags invalid or conflicting JSON (refused in
  `block`). With the WAF off, such an upload must arrive within
  `body_read_timeout_ms`.
- HTTP/3 connections now have a JA4 fingerprint (`q…`), so JA4 deny lists,
  bans, rules and rate-limit keys apply to them; a connection that changes
  address must reconnect.
- The challenge and threat-intelligence endpoints count against the
  per-address budget (429).
- A full UDP session table evicts an old session that never got past one
  reply instead of refusing new clients.
- DNS blocklist answers cover a client's IPv6 /64; API quotas count IPv6
  clients by their /64.
- A ban, patch or policy removed by hand in Redis is written back; remove it
  through the admin API. After the upgrade, the first start applies the
  published policy version once more. During a rolling upgrade, removals
  made by 0.2.0 instances are not recorded, and a 0.2.1 instance can write
  back one of their unbans.
- `waf update-crs`, `rollback` and `version` use the configuration's `[waf]
  crs` directory; a custom directory needs `ReadWritePaths=` in a drop-in of
  the updater's unit.
- A refused upload now receives its refusal: the server reads and discards
  the rest for a bounded time (`[edge] lingering_close_ms`, default 5000).

### Security

- Memory or CPU exhaustion by a remote client through: bot and DNS blocklist
  lookups, network bans, API parameter checks, login and abuse tables, UDP
  sessions, plugins that buffer bodies, LLM request bodies and gRPC streams.
- Protections that could be skipped: the WAF body phase on answers that read
  no body, later gRPC messages, HTTP/3 fingerprint rules, the response cache,
  antivirus scanning, regular-expression limits, shared state after Redis
  loses data, and a policy file edited after a published version.
- Authentication and identity: browser sign-in could replace a caller's LLM
  quotas and model list; some client headers naming the client or the user
  reached the application; challenge clearances worked across sites; API
  quotas could be avoided within an IPv6 prefix.
- The response cache could serve one request's header rule values (such as
  its request ID or client address) to other clients.
- The XDP filter stopped when one of its tables was full.

### Fixes

- A reload no longer fails when a `[[udp]]` proxy is configured. Upgrading
  from 0.2.0 with `[[udp]]` needs a restart, not a reload: 0.2.0 does not hand
  over its UDP socket.
- HTTP/3 uploads are no longer cut after `body_read_timeout_ms` while they
  keep moving.

### Performance

- Refused requests and WAF requests cost about what they did in 0.1.0 again;
  plain proxying takes fewer instructions than in 0.2.0.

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
