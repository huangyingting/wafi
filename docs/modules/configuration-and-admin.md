# Configuration, administration and observability

This document describes how a WaFi gateway is configured, how it changes
its configuration while serving, how operators manage it, and what it
reports. The user manual, [gateway.md](../gateway.md), lists every setting;
this document explains how the code behind them works.

## 1. What it does and for whom

It is for operators who run a gateway and for automation that drives it:

- read and check two configuration files, refusing anything unknown;
- apply changes without dropping connections;
- version the security policy, try it on some instances first, roll it back;
- offer an admin API and a small web console, with roles and an audit trail;
- write request and security logs, expose Prometheus metrics, and export
  metrics, logs and traces over OpenTelemetry (OTLP).

Out of scope here: what each protection does (the WAF, API protection, LLM
protection and edge security have their own documents), and how several
instances share state ([shared-state.md](shared-state.md)).

Terms used below:

| Term | Meaning |
| --- | --- |
| site | a set of host names served one way, with a unique `name` |
| route | a path prefix of a site with its own handler or settings |
| scope | what a protection setting applies to: everything, a site, or a route |
| profile | a named set of protection settings |
| floor | the minimum protection no scope may go below |
| preset | a variant of the compiled WAF rules for one distinct set of WAF settings |

## 2. Where the code is

| Path | What is there |
| --- | --- |
| `crates/wafi-core/src/config.rs`, `config/` | gateway.toml types, parsing, validation (`validate.rs`) |
| `crates/wafi-core/src/config_diff.rs` | the setting-by-setting diff of `check --against` |
| `crates/wafi-core/src/cli.rs` | commands, start-up, signals, drain |
| `crates/wafi-core/src/handoff.rs` | reload and upgrade with listener hand-over |
| `crates/wafi-core/src/security/mod.rs`, `tasks.rs` | policy load, hot reload, applying versions |
| `crates/wafi-core/src/security/policy.rs` and `policy/`, `profiles.rs`, `waf_tuning.rs` | policy model, scope resolution, generated WAF presets |
| `crates/wafi-core/src/security/distribution.rs` | policy versions, canary, rollback |
| `crates/wafi-core/src/admin.rs`, `admin_events.rs` | admin API handlers |
| `crates/wafi-core/src/admin_auth.rs`, `admin_tokens.rs` | roles, sessions, tokens |
| `crates/wafi-auth/src/admin.rs` | console sign-in through an identity provider (OpenID Connect) |
| `crates/wafi-core/ui/` | the web console (plain HTML, CSS and JavaScript, compiled into the binary) |
| `crates/wafi-core/src/reqlog.rs` | request log |
| `crates/wafi-core/src/security/audit.rs`, `analytics.rs`, `export.rs` | security log, 24-hour analytics, SIEM exporters |
| `crates/wafi-core/src/metrics.rs` | metric definitions |
| `crates/wafi-core/src/otlp.rs`, `trace.rs` | OTLP export and tracing |
| `crates/wafi-core/src/health.rs` | the health endpoint |

## 3. Architecture

```mermaid
flowchart LR
    gt["gateway.toml: what serves a request"] --> cfg["Config load and validate"]
    st["security.toml: how it is protected"] --> pol["Policy compile"]
    cfg --> pol
    cfg --> app["App: sites, listeners, upstreams"]
    pol --> live["Live policy and WAF, swappable"]
    app --> req["Request path"]
    live --> req
    req --> rl["Request log"]
    req --> al["Security audit log"]
    req --> met["Metrics registry"]
    req --> tr["Trace spans"]
    al --> siem["SIEM exporters"]
    al --> an["Last 24 hours, in memory"]
    rl --> otlp["OTLP exporter"]
    met --> otlp
    tr --> otlp
    adm["Admin listener: API and console"] --> live
    adm --> an
    met --> adm
    ver["Policy versions: Redis or state directory"] --> live
    adm --> ver
```

The split between the two files is deliberate. gateway.toml decides
listeners, sites, routes, handlers and upstreams, and changing it starts a
new process. security.toml decides protection and is replaced inside the
running process.

## 4. Key flows

### Reload or binary upgrade

`systemctl reload` runs `wafi-gateway reload --pid <pid>`, which sends
`SIGUSR2`. The running process starts a successor from the same path, so a
newly installed binary takes effect the same way as a new configuration.

```mermaid
sequenceDiagram
    participant C as reload command
    participant O as Old process
    participant N as New process
    participant S as systemd
    C->>O: SIGUSR2
    O->>S: RELOADING=1
    O->>O: write bans to the state directory
    O->>N: exec with listening sockets and a pipe
    N->>N: load configuration, rules and models
    alt the new process fails or takes over 120 s
        N-->>O: pipe closes or time limit
        O->>O: kill it and keep serving
        O-->>C: failed, with the reason (status file)
    else the new process is ready
        N->>O: one byte on the pipe
        O->>S: MAINPID of the new process
        O-->>C: ok (status file)
        O->>O: stop accepting, drain, exit
    end
```

The sockets handed over are the public listener (a group with one socket
per CPU, bound with `SO_REUSEPORT`), the admin, health, HTTP-redirect,
HTTP/3, `[[tcp]]` and `[[udp]]` listeners. Because the kernel keeps queueing
connections on an inherited socket, none is refused during the switch.
UDP sessions are not handed over.

Draining is bounded by `[timeouts] shutdown_drain_ms`. A separate thread
ends the process 5 s after the longest drain bound (`hard_stop_after`), so
a stuck task cannot keep an old process alive.

### Admin request

```mermaid
sequenceDiagram
    participant C as Caller
    participant M as require_admin
    participant H as Handler
    participant A as Audit log
    C->>M: request with bearer token or session cookie
    M->>M: address locked out? answer 429
    M->>M: match admin token, scoped token, provider token or cookie
    alt nothing matches
        M-->>C: 401, failure counted for the address
    else matched
        M->>M: role high enough, site allowed, CSRF header for cookie writes
        M->>H: request with the operator attached
        H-->>M: response
        M->>A: record, for writes only
        M-->>C: response
    end
```

### Publishing a policy version

```mermaid
sequenceDiagram
    participant Op as Security admin
    participant A as Instance taking the call
    participant V as Version store
    participant B as Other instances
    Op->>A: POST policy, stage all or canary
    A->>A: validate (rules, lists, geo, WAF load)
    A->>V: store version and move the stage pointer
    A->>B: announce over Redis pub/sub
    A->>A: apply if this instance takes the stage
    B->>V: read pointers and version
    B->>B: validate and apply
    B->>V: report version and result
    Op->>A: POST promote
    A->>V: canary pointer becomes the pointer for all
    A->>B: announce
```

An instance applies a version once and records it, so a later hand edit of the
policy file survives a restart or reload until another version is published.

## 5. Important algorithms and data structures

### Loading gateway.toml

`Config::load` reads the file, parses it and validates it.

- Settings that belong to optional modules (authentication, the LLM API,
  plugins) are lifted out of the root, site and route tables first; each
  module reads its own with the same strictness (`Config::parse`,
  `Config::section`).
- Everything else is deserialised with unknown keys refused. Errors carry
  the line and column.
- A site or route that names no handler kind gets the product default
  (`resolve_kinds`).
- `validate` (`config/validate.rs`) checks cross-field rules: unique site
  names, route paths, upstream URLs, secret files that exist, listeners
  that do not collide, and so on.

`wafi-gateway check` does all of this, compiles the policy and loads the
WAF rules and plugins without serving. `--explain <host> <path>` prints a
request's scope and every effective setting with the layer it came from.
`--against <old file>` prints each setting added, removed or changed,
matching list entries by `name` or `path` and hiding secret values
(`config_diff::diff`).

### Resolving protection for each scope

Protection settings are layers merged in order, the later one winning
(`profiles::resolve`):

```mermaid
flowchart TD
    a["built-in profile of the handler kind: web, static, llm"] --> b["[defaults]: its profile, then its keys"]
    b --> c["[sites.NAME]: its profile, then its keys"]
    c --> d["[sites.NAME.routes.PATH]: its profile, then its keys"]
    d --> e{"below the floor, or names an unknown site, route or profile?"}
    e -- yes --> f["refuse the whole policy, keep the old one"]
    e -- no --> g["one WAF preset per distinct effective WAF profile"]
```

- Tables merge key by key. Scalars and lists replace, except
  `waf.disable_rules`, `waf.exclusions`, `waf.rule_actions`, `llm.patterns`
  and `api.endpoints`, which append (`profiles::APPENDED`).
- A profile may start from another profile (`profile = "..."`).
- `[floor]` defaults to protecting only the body-parsing error rules
  (200002 to 200016) from being disabled.
- `[limits]` caps the cost: at most 64 WAF presets and 8 LLM protections by
  default, and 500,000 keys in each rate-limit or counter table.

The edge guard resolves a request's scope once. The WAF, API protection,
LLM protection and the handler all use that result, so they cannot disagree
about which route a request is on.

The WAF settings of each scope are turned into generated rules
(`security/waf_tuning.rs`). Scopes with equal settings share one preset, and
the map from scope to preset is part of the generated text, so rules and map
are compared and swapped together.

### Hot reload of the policy

```mermaid
stateDiagram-v2
    [*] --> Serving
    Serving --> Compiling : a watched file changed, SIGHUP, admin call or new version
    Compiling --> Serving : success, swap policy and WAF
    Compiling --> Rejected : parse, floor, list, database or rule error
    Rejected --> Serving : keep the old policy and WAF
```

- Every 2 s the modification time and length of the policy file and the
  files it names are compared (`tasks.rs`, `spawn_tasks`).
- Compilation runs on a blocking thread. The WAF is rebuilt only when the
  generated rules differ, or when forced (`SIGHUP`, which also rereads the
  `[waf] rules` files, and `POST /admin/v1/security/reload`).
- On success the new policy and WAF are put in place with
  `wafi_common::current::Current`, which readers pick up on their next
  request without a lock shared between cores.
- On failure nothing changes, an audit event and
  `security_reloads_total{result="error"}` record it, and the same broken
  files are not retried until they change again. A reload failure therefore
  keeps the last good protection.

Site API protection objects whose settings and files are unchanged are
carried over, so their learned state survives a reload.

### Policy versions

`distribution.rs` keeps versions with author, comment, SHA-256 and stage.
With `[security.redis]` they live in Redis; otherwise, with a `state_dir`,
in `state_dir/policy-versions/`. There are two stage pointers, `all` and
`canary`. An instance with `[security] policy_channel = "canary"` follows
the canary pointer when set. Instances apply announcements at once and check
the pointers periodically (every `resync_secs` with Redis, every 30 s
without). Applying a version validates it and reloads the policy with it.
Rolling back publishes an older text as a new version.

A policy that arrives over HTTP is trusted less than the file the host
administrator wrote: it may not name new local files or secret files, send a
bearer token to a new URL, fetch feeds from private addresses, or change
the antivirus daemon or extension endpoints (`validate_remote_submission`).
The origin of an API-written file is remembered (a SHA-256 beside it), so a
restart does not turn it into a trusted file.

`promote_rule` turns one rule's `dry_run` off by editing only those bytes,
keeping comments and layout, and publishes the result.

### Admin authentication

| Credential | Role | Notes |
| --- | --- | --- |
| admin token (`admin_token_file`) | security_admin | compared in constant time; the file is reread when it changes; deleting or emptying it revokes the token |
| `[[admin_tokens]]` | as configured | at least 16 characters, optional expiry, optional list of sites |
| identity provider access token (`[admin_auth]`) | from the role claim | Microsoft Entra ID or any OpenID Connect provider |
| console session cookie | from sign-in | HMAC-SHA256 signed, expires after `session_hours`, revocable by sign-out |

Roles are ordered: `reader`, `operator`, `security_admin`. Every `GET` and
`HEAD` needs `reader`. Writes need `security_admin` unless the route is on a
short list of operational actions (bans, throttles, flagged networks,
under-attack mode, login protection, cache purge), which need `operator`
(`admin_auth::required_role`). A route added later is therefore closed to
operators until listed.

A site-limited token is allowed only on routes that name exactly one of its
sites. An address that presents 20 wrong credentials in a minute gets 429
for the rest of that minute. Writes
made with the cookie need the `X-WaFi-CSRF` header, which another origin
cannot send without a CORS preflight.

### The web console

The console is three static files served under `/admin/ui/` without
authentication; they contain no data. Every call they make goes to the admin
API. The responses carry a strict Content-Security-Policy (own script and
style only, no framing). It shows an overview, reputation, enforcement,
analytics, security events, rule hits and exclusion suggestions, the policy
editor with versions, virtual patches and discovered APIs.

### Logging without stalling requests

```mermaid
flowchart LR
    p["request task"] -->|try_send| q{"queue full?"}
    q -- yes --> d["drop and count"]
    q -- no --> w["writer task: batch and append"]
    w --> f["JSON lines file, reopened after rotation"]
    w --> x["exporters"]
```

| Queue | Capacity (records) | Writer |
| --- | --- | --- |
| request log | 65,536 | batches of up to 1,024 |
| security audit | 16,384 | batches of up to 512, then exporters |
| OTLP logs | 16,384 | batches of 512 or every 2 s |
| trace spans | 8,192 | batches of 512 or every 2 s |

- The request log writes its JSON by hand (`write_record_json`) to avoid the
  cost of generic serialisation; a test checks it against the generic writer.
- `request_log_sample` drops only unremarkable requests: completed, status
  below 400, no WAF match and no security refusal.
- `[security.redact]` and a built-in list of secret names are applied to the
  security log, exporters, request log and trace paths.
- The security log also keeps the latest 1,000 events in memory for the
  console.

### Analytics for the last 24 hours

`analytics.rs` counts events per minute by action, source, rule, path prefix
(first two segments) and country, per site, and keeps a random sample of up
to 20 events a minute. Everything is bounded: 50 distinct values per site,
dimension and minute (the rest count as `(other)`), 200,000 counts in
total, and 20,000 sampled events or 32 MiB. It is per instance and is lost
on restart; the audit log and exporters keep every event.

### Tracing

`trace.rs` continues a client's W3C `traceparent` (when `accept_incoming`),
keeping its sampling decision, or starts a trace kept with probability
`sample_ratio`. It records a server span per sampled request, ending when the
response body ends, and a client span per upstream attempt. Upstreams always
receive a `traceparent`, sampled or not. Span URLs have their query removed
and secrets in paths redacted.

## 6. Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:8080` | public listener, HTTPS when `[tls]` is set |
| `admin_listen` | `127.0.0.1:9101` | admin API, console, `/metrics` |
| `[admin_tls]` | none (plain HTTP) | certificate for `admin_listen`, optionally requiring client certificates (`src/admin_tls.rs`) |
| `admin_token_file` | required | the admin token |
| `health_listen` | none | `GET /health` for traffic managers |
| `request_log` | none | JSON lines file |
| `request_log_sample` | 1.0 | share of unremarkable requests logged |
| `[timeouts] shutdown_drain_ms` | 30,000 | drain bound at stop and reload |
| `[security] policy_file` | none | security.toml |
| `[security] audit_log` | none | security events |
| `[security] state_dir` | none | bans, versions, session key, downloaded lists |
| `[security] policy_channel` | `all` | `canary` applies canary versions first |
| `[admin_auth] session_hours` | 8 | console session lifetime |
| `[otlp] metrics_interval_secs` | 60 | metric export period |
| `[tracing] sample_ratio`, `accept_incoming` | 1.0, `true` | trace sampling |

Logging of the process itself goes to standard output. `RUST_LOG` takes
`level`, `target` and `target=level`; `WAFI_LOG_FORMAT=json` writes one JSON
object per line (`wafi_common::logging`).

## 7. Observability

**Admin endpoints** (all on the admin listener, all needing a credential
except the console files and sign-in):

| Path under `/admin/v1` | Purpose |
| --- | --- |
| `whoami` | the caller's identity and role |
| `security/policy`, `policy/validate`, `policy/versions`, `policy/rollback/{n}`, `policy/promote`, `policy/status`, `security/reload`, `security/rules/{name}/promote` | policy management |
| `security/bans`, `throttles`, `ja4_bans`, `asn_flags`, `reputation`, `under_attack`, `login_protection` | enforcement |
| `security/patches` | virtual patches |
| `security/overview`, `events`, `analytics`, `rules/stats`, `waf/suggestions`, `enforcement`, `enforcement/stream` | visibility; the stream feeds the XDP packet filter |
| `api/inventory`, `api/openapi`, `api/contract`, `api/endpoints` | API protection |
| `cache` | purge |
| `debug/upstreams`, `debug/runtime`, `debug/tcp` | live state of upstreams, memory and descriptor budgets, overload, DNS cache, TCP listeners |

`/metrics` is Prometheus text. Names start `wafi_gateway_`. Labels are
limited to bounded sets such as site, rule and status; per-client analysis
belongs in the logs. Useful ones for this module:
`security_reloads_total{result}`, `security_exported_total{exporter,result}`,
`trace_spans_dropped_total{reason}`, and the dropped-record counters for the
request and audit logs.

**Health** (`health.rs`): 200 unless the process is draining or a proxy site
with upstreams has none usable. A failed policy reload does not make it
unhealthy.

## 8. Testing

- Unit tests beside each file: configuration refusals (`config.rs`),
  layering and floor (`profiles.rs`), roles and sessions (`admin_auth.rs`),
  version store (`distribution.rs`), socket groups (`handoff.rs`), redaction
  (`audit.rs`), OTLP shapes.
- Integration tests in `crates/wafi-gateway/tests/it/`: `admin_auth.rs`,
  `admin_contract.rs`, `scopes.rs`, `shutdown.rs`, `export.rs`, `shipped.rs`
  (the shipped example files parse), `shared_state.rs` (versions across
  instances).
- `scripts/test/console-smoke.sh` renders every console tab in headless
  Chrome.
- The YAML, JSON and OTLP building blocks are covered in
  [runtime.md](runtime.md).

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| Reload without dropping connections | nginx and HAProxy hand sockets to new processes; Envoy has hot restart and xDS | socket hand-over to a new process, old one drains |
| Run-time changes to routes and upstreams | Envoy xDS, Caddy JSON API, nginx Plus upstream API | not offered for gateway.toml; DNS discovery for upstreams, and LLM backends through `PUT /admin/v1/nodes` |
| Declarative, checked configuration | `nginx -t`, `caddy validate`, `envoy --mode validate` | `check`, with `--explain` and `--against` |
| Per-route security policy | Azure Application Gateway per-listener and per-path WAF policies, F5 NGINX App Protect per location, Kong plugins per route | profiles attached by site and route, with a floor |
| Staged policy rollout | cloud WAFs offer count or preview modes; staged rollout is usually done by the deployment tool | built-in versions with a canary channel, promote and rollback |
| Admin access control | cloud IAM; Kong and APISIX role-based access (editions differ) | three roles, OpenID Connect sign-in, scoped tokens |
| Admin transport security | Kong's admin API can listen on TLS; Caddy's remote admin has TLS with client identities; Envoy's admin interface is plain | optional TLS with client certificates; plain HTTP is meant for localhost |
| Metrics | Prometheus and OTLP are common | both |
| Tracing | Envoy supports several tracers and tail sampling is done in the collector | OTLP/HTTP JSON, head sampling |
| Long-term analytics | Cloudflare and other cloud WAFs keep days to months of events | 24 hours in memory per instance; export to a SIEM for more |
| Configuration as code | Terraform providers and Kubernetes Gateway API are common | files in version control; no provider or CRD |

## 10. Not done yet and known limitations

- gateway.toml has no versions, canary or run-time API. Decided against: a
  reload hands over to a new process, the service unit keeps `/etc`
  read-only, version control keeps history, and DNS discovery covers
  changing upstreams.
- No tenants or approval workflow for policy changes. Deferred until a
  second team uses one deployment
  ([decisions.md](../development/decisions.md)).
- The admin listener speaks plain HTTP unless `[admin_tls]` is set; on a
  non-loopback address use it, or TLS in front. Its client CA is read at
  start only.
- Analytics, recent events and rule statistics are per instance and in
  memory; there is no merged view across instances in the console.
- Request logs have one format for all sites; sampling is global.
- OTLP is HTTP with JSON only, not gRPC or protobuf.
- The console's history is limited to those 24 hours.
