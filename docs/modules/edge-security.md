# Edge security

Everything the gateway does to decide whether a client gets in at all, before
and around the WAF rules: packet filtering in the network driver, connection
limits, the per-request "edge guard", rate limits, bans, reputation, bot
checks and challenges, threat feeds, upload scanning, overload protection and
the client-side script inventory.

## 1. What it does, and for whom

It is for operators who put WaFi on a public address and want abusive traffic
refused as early and as cheaply as possible, with no external service needed.

In scope:

- The kernel packet filter (XDP) and volumetric-flood detection.
- Connection caps, handshake refusals and slow-client timeouts.
- The edge guard: the ordered checks every public HTTP request passes.
- Rate limits, bans, reputation, the under-attack mode and behaviour detectors.
- Bot checks: browser challenge, crawler verification, TLS and HTTP/2
  fingerprints, client consistency.
- IP sets and threat feeds, and sharing your own list with other gateways.
- Upload antivirus, overload protection, client-side script inventory, and the
  account protections for declared login pages.

Out of scope (documented elsewhere):

- The WAF rule engine and semantic analysis (`docs/waf/`).
- API contract enforcement and authentication (the guard calls them; their
  rules are described with those modules).
- TLS certificates and the HTTP protocol drivers.
- Layer-4 (TCP and UDP) proxies: [layer4.md](layer4.md).
- A flood larger than the machine's network link. No software on the machine
  can absorb that; see `docs/security/ddos-runbook.md`.

Two terms used throughout:

- **Client key**: what a limit, ban or score is kept under. An IPv4 address as
  it is, or the /64 network of an IPv6 address (one subscriber usually holds a
  whole /64). See `client_key` in `security/ipset.rs`.
- **Policy**: the security policy file (`security.toml`), reloaded while the
  gateway runs. Listener settings live in `gateway.toml`.

## 2. Where the code is

All paths are under `crates/wafi-core/`.

| Part | Path |
| --- | --- |
| Edge guard (order of checks, fast path) | `src/edge_guard.rs`, `src/edge_guard/` |
| Security state and decisions | `src/security/mod.rs`, `src/security/enforcement.rs` |
| Policy file, rules and conditions | `src/security/policy.rs` and `policy/` (`file.rs`, `rules.rs`, `compile.rs`, `trust.rs`), `src/security/profiles.rs` |
| Rate limits (token buckets) | `src/ratelimit.rs` |
| Bans, throttles, counters, under-attack state | `src/security/state.rs` |
| Sharing between instances (Redis) | `src/security/shared.rs` |
| Reputation, under-attack trigger, volumetric watch | `src/security/reputation.rs`, `under_attack.rs`, `volumetric.rs` |
| Browser challenge | `src/security/challenge.rs`, `src/edge_guard/challenges.rs` |
| Crawlers, DNS blocklists, JA4, consistency, client address | `src/security/bots.rs`, `ja4.rs`, `consistency.rs`, `client_ip.rs` |
| IP sets, downloaded feeds, geo databases | `src/security/ipset.rs`, `feeds.rs`, `geo.rs` |
| Behaviour detectors | `src/security/behavior.rs`, `observation.rs` |
| Logins, credential stuffing, leaked passwords | `src/security/logins.rs`, `stuffing.rs`, `leaked.rs` |
| Antivirus | `src/security/antivirus.rs`, `src/site_proxy/body_checks.rs` |
| Client-side scripts | `src/security/client_scripts.rs`, `src/security/client_scripts/` |
| Connection limits and handshake refusals | `src/edge.rs`, `src/edge/limits.rs`, `src/http3.rs` |
| Overload and memory watermarks | `src/overload.rs`, `src/memory_pressure.rs`, `src/site_proxy/shed.rs`, `src/bulkhead.rs` |
| XDP filter and its loader | `xdp/xdp_guard.c`, `src/xdp.rs` |
| Audit, exporters, alerts | `src/security/audit.rs`, `export.rs`, `alerting.rs`, `analytics.rs` |

## 3. Architecture

```mermaid
flowchart TB
    Net["Packets from the network"] --> XDP["XDP filter in the network driver, loaded by its own process"]
    XDP --> Kernel["Kernel TCP and UDP stack"]
    Kernel --> Conn["Listener admission: overload, bans, connection caps, fd budget"]
    Conn --> TLS["TLS or QUIC handshake, HTTP parsing and time limits"]
    TLS --> Guard["Edge guard: checks on the request head"]
    Guard -->|"refused"| Refuse["Refusal or challenge page"]
    Guard -->|"allowed"| Handler["Site handler"]
    Handler --> Body["Body checks: WAF body phase, antivirus, login checks"]
    Body --> Up["Upstream or static files"]

    subgraph State["Shared security state"]
        Bans["Bans, throttles, flagged networks, under-attack mode"]
        Limits["Token buckets and event windows"]
        Rep["Reputation scores"]
    end
    Guard <--> State
    Conn <--> State
    State <-->|"optional"| Redis["Redis, shared by several gateways"]
    State -->|"enforcement stream"| Loader["XDP loader"]
    Loader --> XDP

    Policy["Policy file, IP feeds, geo databases"] --> Guard
    Tasks["Background tasks: reload, feeds, sweeps, attack watch"] --> State
    Admin["Admin API"] --> State
    Guard --> Audit["Audit log, SIEM exporters, alerts"]
```

The state is in memory in the gateway process. With `[security.state_dir]`
set, bans, throttles, JA4 bans, flagged networks and the under-attack mode are
written to JSON files and restored at start. With `[security.redis]`, several
gateways share them.

## 4. Key flows

### A request through the guard

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Edge guard
    participant S as Security state
    participant W as WAF
    participant H as Site handler
    C->>G: request head
    G->>G: reject duplicate Host or Content-Type
    G->>G: find client address, site and route
    G->>S: banned? rules? throttled? under attack? score?
    S-->>G: pass, deny or challenge
    G->>S: take one request from the per-address budget
    G->>G: client certificate, CORS preflight, authentication, API contract
    G->>W: inspect request line and headers
    W-->>G: verdict
    alt refused
        G->>S: audit, reputation signal, strike
        G-->>C: refusal or challenge
    else allowed
        G->>H: request (body still to be inspected)
        H-->>C: response
        G->>S: observe response for behaviour detectors
    end
```

### A ban spreading

```mermaid
sequenceDiagram
    participant G as Edge guard
    participant S as Security state
    participant R as Redis (optional)
    participant L as XDP loader
    participant K as XDP program
    G->>S: blocked request, count a strike
    S->>S: strikes reach the threshold, ban the client key
    S->>S: many bans in one network, ban the network
    S-->>R: publish the change to other gateways
    S-->>L: server-sent event on the enforcement stream
    L->>K: add the prefix to the deny table
    Note over K: later packets from it are dropped in the driver
```

The loader also reads a full snapshot every 30 seconds, and whenever the stream
is down, so a missed event is repaired.

### Solving a browser challenge

```mermaid
sequenceDiagram
    participant B as Browser
    participant G as Gateway
    B->>G: GET /page (no clearance cookie)
    G-->>B: 403 with a proof-of-work page and a signed token
    B->>B: find a number so that SHA-256 of token and number has N leading zero bits
    B->>G: POST /.wafi/challenge with token, number, return path
    G->>G: check signature, expiry, client binding, work
    G-->>B: 303 to the return path, Set-Cookie wafi_clearance
    B->>G: GET /page with the cookie
    G-->>B: the page
```

## 5. Algorithms and data structures

### 5.1 The order of checks

`guarded_inner` in `edge_guard.rs` runs, in this order:

```mermaid
flowchart TD
    A["Strip gateway-owned identity headers"] --> B{"More than one Host or Content-Type?"}
    B -->|"yes"| R400["400"]
    B -->|"no"| C["Resolve client address, site and route"]
    C --> D["Client consistency check (signal only)"]
    D --> F{"Required proxy header present?"}
    F -->|"no"| R403["403 origin"]
    F -->|"yes"| G["Bans, then virtual patches, then rules in order"]
    G --> H["Enforcement: throttle, flagged network, under attack, reputation ladder"]
    H --> I["Per-address request budget"]
    I --> J["Client certificate, CORS preflight, gRPC allowed"]
    J --> K["Authentication"]
    K --> L["API contract, sequence and object-access checks"]
    L --> M["WAF on the request line and headers"]
    M --> N["Pass to the handler"]
```

Details that matter:

- The gateway's own endpoints (intelligence export, challenge answer, script
  report) are answered by the guard, not passed to a site. The intelligence
  export and the challenge answer are charged to the per-address budget first.
- An `allow` rule ends rule evaluation and also skips the enforcement checks,
  the request budget and the WAF.
- Rules are evaluated top to bottom. The first `allow`, `block`, `rate_limit`
  (when over), `ban` or `challenge` (when not cleared) decides. `log` rules and
  `dry_run` rules are recorded and evaluation continues.
- Rule paths are matched against a normalised path (percent-decoded once,
  backslashes as slashes, `.` and `..` resolved, `;` parameters removed).
- Requests without a body are judged completely by the WAF here. For a request
  with a body, only the head is judged and the handler is marked as owing the
  body phase (`WafBodyPending`).
- A mirrored ("tap") request goes through the same checks, but nothing is
  refused or counted.
- A gRPC refusal is sent in gRPC's format.
- When the request target carries an authority (absolute form, HTTP/2,
  HTTP/3), it replaces `Host`, so routing, rules, WAF and upstream agree.

**The fast path.** Most requests on a simple site need none of this machinery.
`try_guard_fast` runs the same checks synchronously, without building a
request context, only when all of these hold: no request log, no under-attack
mode, no gRPC, no gateway endpoint, a policy without rules, patches, client
checks, geo databases, intelligence export or behaviour detectors, and a site
without client certificates, API rules, authentication, custom handler,
redirects, CORS preflight or script inventory. With the WAF on, only bodyless
requests qualify. Anything else, including any refusal, returns the request
unchanged to the full guard, and a budget unit already taken is refunded.

### 5.2 The client's address

The connection's address is the socket's peer or, with
`edge.accept_proxy_protocol`, the one a trusted L4 proxy's PROXY header
gives (`src/edge/limits.rs`), which bans, connection caps and JA4 then use.
`ClientIp::resolve` uses the connection's address unless it belongs to
`trusted_proxies`. For a trusted proxy it reads the configured header
(default `x-forwarded-for`) from right to left and returns the first address
that is not itself trusted. Left-hand entries written by the client cannot
change the result, and an unreadable entry stops the walk. With
`require_header`, requests lacking the expected value are refused (so the
origin cannot be reached around a CDN).

### 5.3 Rate limits

All rate limits are **token buckets**, stored as the single number of the GCRA
algorithm: the time at which the bucket would be full again.

```mermaid
flowchart LR
    A["Request arrives, cost = window / requests"] --> B["new = max(full_at, now) + cost"]
    B --> C{"new - now greater than burst x cost?"}
    C -->|"yes"| D["Refuse, Retry-After = the excess, nothing taken"]
    C -->|"no"| E["full_at = new (compare-and-swap), allow"]
```

Because a bucket refills continuously, a client cannot double its rate by
sending just before and just after a window boundary.

- Table (`Buckets`): an S3-FIFO cache bounded by `limits.counter_keys`
  (500 000). When full, keys used least go first, so a flood of new keys does
  not push out a client that is being limited. Keys longer than 128 bytes are
  stored as a prefix plus their SHA-256. Full buckets are swept every 10 s.
- Per-address budget: `edge.requests_per_minute_per_ip` (1 200; 0 disables).
  Under attack each request costs `1 / budget_factor` as much. Requests to
  `/.wafi/challenge` and `/.wafi/intel` count too.
- Rule limits: `rate_limit` rules have `requests`, `window_secs`, `burst` and a
  key (`ip`, `host`, `path`, `method`, `country`, `asn`, `ja4`, a header).
- With Redis, one Lua script per check does the same on Redis's clock. If Redis
  does not answer within `timeout_ms` (250), the instance counts locally.
- Counting for strikes and detectors uses windows: the current window plus the
  part of the previous one still within `window_secs` (a sliding estimate).

### 5.4 Bans, escalation, throttles

```mermaid
flowchart TD
    B["Request refused that counts as a strike"] --> S{"[auto_ban] set, client not a trusted proxy"}
    S -->|"yes"| C["Count in a sliding window per client key"]
    C --> T{"count at threshold?"}
    T -->|"yes"| BAN["Ban the client key for ban_secs"]
    BAN --> E{"[reputation.escalation] set?"}
    E -->|"yes"| P{"bans in the /24 or /48 at the limit?"}
    P -->|"yes"| NB["Ban the network (never one holding a trusted proxy)"]
    E -->|"yes"| A{"bans in one autonomous system at the limit?"}
    A -->|"yes"| FL["Flag the AS: challenge or rate-limit its clients"]
```

Strikes come from: blocking rules, WAF blocks (including WebSocket messages),
refused credentials, infected uploads, wrong challenge solutions, wrong
intelligence tokens and `[[tcp]]` listeners' refusals ([5.16](#516-layer-4-refusals)).
Default
`[auto_ban]`: 20 strikes in 60 s ban for 1 h. It is off unless the section is
present.

Bans can also be set by a `ban` rule action, by the reputation ladder, by the
admin API, and for TLS fingerprints (`ja4_bans`). A **throttle** slows a client
without banning it: so many requests per second at the guard, and so many new
connections per second in the XDP filter.

A client ban is kept by client key; a network ban covers every address inside
the network. Both have an expiry and are removed by a periodic
sweep.

### 5.5 Reputation

With `[reputation]`, each client key has one score. Signals add points and the
score halves every `half_life_secs` (600).

| Signal | Points | Signal | Points |
| --- | --- | --- | --- |
| `waf_block` | 5 | `auth_failure` | 2 |
| `waf_detect` | 1 | `challenge_failed` | 3 |
| `rule_block` | 3 | `ja4_refused` | 5 |
| `rate_limited` | 1 | `client_mismatch` | 4 |
| `api_violation` | 3 | `bola_suspect` | 8 |
| `antivirus` | 10 | `schema` | 2 |
| `l4_refused` | 3 | `l4_auth_failure` | 2 |

A behaviour detector adds its own points, and there are further signals for the
account protections and API checks. Points can be changed or set to 0 in
`[reputation.signals]`.

API protection's findings in the upstream's answer are recorded but score no
one, as the client did not write it: a response outside its API contract
(status, `Content-Type`, `writeOnly`, schema, authentication posture) and a
response its inspection refuses. Two findings in an answer do score. A match
of the WAF's response rules counts, as a block does toward auto-ban, because
the client's probe often provokes the error they find. `api:excessive_data`
scores, as a far larger response than usual is as often a client harvesting.

The **ladder** is a list of score steps, each with a response:

```mermaid
stateDiagram-v2
    [*] --> Clean
    Clean --> Challenged: score reaches a challenge step
    Clean --> RateLimited: score reaches a rate_limit step
    Challenged --> Throttled: score reaches a throttle step
    RateLimited --> Throttled: score reaches a throttle step
    Throttled --> Banned: score reaches a ban step
    Challenged --> Clean: score decays
    RateLimited --> Clean: score decays
    Throttled --> Clean: throttle expires
    Banned --> Clean: ban expires
```

Challenge and rate-limit steps are computed from the current score on each
request. Throttle and ban steps are applied once, when a step is first reached.
A challenge step gives browsers the proof-of-work page and other clients the
step's rate. `seed_ip_sets` starts a client found in a named list with points.
At most `max_clients` (1 000 000) scores are kept, in the shared bounded cache:
a new client in a full table takes the place of one seen least (S3-FIFO), so a
flood of new clients does not push out those still coming. Decayed scores are
dropped every few seconds.

### 5.6 Under-attack mode

One switch for a large application-layer attack.

```mermaid
stateDiagram-v2
    [*] --> Off
    Off --> On: operator (admin API)
    Off --> OnAuto: request rate or refused share held for for_secs
    Off --> OnAuto: network link over threshold (volumetric)
    On --> Off: operator, or its time ends
    OnAuto --> Off: calm for calm_secs, or its time ends
```

While on:

- A client without a valid clearance cookie: a browser page load gets the
  challenge; anything else is limited to `api_requests_per_minute` (60).
- Every per-address budget shrinks to `budget_factor` (0.25) of its size.
- The XDP filter multiplies its SYN, QUIC and UDP rates by `syn_factor` (0.5).

The automatic trigger runs once a second on this instance's own counts. It only
turns off a mode it turned on.

### 5.7 The browser challenge

Proof of work (`challenge.rs`): the browser finds a number whose SHA-256, joined
to a token, starts with `difficulty` zero bits (16 by default, about 65 000
hashes).

- Token and cookie are **stateless**: an expiry plus an HMAC-SHA-256, with a key
  kept in `state_dir/challenge.key` (mode 0600). Tokens live 5 minutes; a
  clearance `ttl_secs` (1 h).
- Both are bound to the site that issued them, the client's network (IPv4
  /24, IPv6 /64) and a hash of the User-Agent.
- With `max_difficulty` set, clients with a higher reputation score are asked
  for more bits (one per `score_per_bit` points).
- The page carries a strict Content-Security-Policy with a script nonce. The
  return path must be same-origin.
- Only page loads (`sec-fetch-mode: navigate`, or `Accept` naming HTML) get the
  page. API and script clients get a 403 JSON refusal with
  `x-wafi-challenge-required: pow`.

It raises the cost of scripted clients. It does not identify headless browsers,
which can solve it.

### 5.8 Bots and client identity

**Crawler verification.** A catalogue of search-engine and AI crawlers matches
User-Agent strings. A claim is proven by the operator's published addresses
(an `ip_set`) or by reverse DNS followed by forward confirmation:

```mermaid
flowchart TD
    U["User-Agent claims a crawler"] --> I{"address in the crawler's ip_set?"}
    I -->|"yes"| V["Verified"]
    I -->|"no"| P["Reverse DNS of the address"]
    P --> D{"name ends in the crawler's domain?"}
    D -->|"no"| N["Not verified"]
    D -->|"yes"| F{"name resolves back to the same address?"}
    F -->|"yes"| V
    F -->|"no"| N
```

A lookup is made only for a rule that needs the answer, and answers are
cached. Each cache holds 100,000 answers and at most 256 lookups run at once;
a check that gets no place within 1.5 s goes without an answer (not verified,
not listed). The `dnsbl` condition treats answers in `127.255.255.0/24` as errors,
not listings.

**JA4** is a fingerprint of the TLS ClientHello (split records are
reassembled; a malformed or oversized one closes the connection). It is usable
in rules and rate-limit keys. `ja4_deny` and JA4 bans can close a connection
before the server does any signing work. Over HTTP/3 the QUIC ClientHello is
fingerprinted the same way; that fingerprint begins with `q` instead of `t`.

**Client consistency** (`[client_checks]`, or a `client_mismatch` rule): a
User-Agent claiming a current browser is checked against its TLS fingerprint
(TLS 1.3, ALPN, number of ciphers and extensions), its headers
(`sec-fetch-mode`, `sec-ch-ua`) and its HTTP/2 settings. A mismatch is a
signal, not by itself a refusal.

### 5.9 IP sets and threat feeds

- `IpSet`: CIDRs merged into sorted, non-overlapping ranges, so membership is a
  binary search whatever the list size.
- A set may be inline, a file, or a URL (refreshed every `refresh_secs`, a day
  by default; kept on disk so a restart does not depend on the feed). A list
  over 32 MiB, empty or with a bad line is refused and the previous one stays.
  `ttl_secs` makes a stale download stop matching.
- A JSON-lines entry may carry a `category` (shown in the audit log) and an
  `expires_at`. Nested entries are flattened into disjoint segments.
- A feed URL introduced through the policy API (not present on disk) must be
  HTTPS, resolve only to public addresses, and is fetched with the address
  pinned and no redirects.
- `[intel]` publishes this gateway's bans and high-scoring clients at
  `/.wafi/intel` (bearer token), for other gateways to use as a feed. Trusted
  proxies are never listed.

### 5.10 Behaviour detectors and account protection

`[[behavior]]` detectors count what a client's **responses** show: a threshold
of matching path, method and status in a window (failed logins, 404 bursts), or
a number of distinct paths (scraping). A firing adds reputation points and an
audit event, once per window.

For login pages declared per site (`[[sites.<name>.logins]]`), the gateway also
detects logins and their outcome, credential stuffing and password guessing
per account, address and site (`stuffing.rs`), and passwords found in data
breaches (`leaked.rs`, local table or Have I Been Pwned's range API where only
the first five digits of the SHA-1 leave). Accounts are never locked: an attack
is answered with a challenge or a short growing delay, and a refusal names only
an address that has itself failed. User names are stored as a keyed hash.

### 5.11 Upload antivirus

For sites with `scan_uploads`, bodies that are not JSON, text or URL-encoded
forms are sent to ClamAV (`clamd`, `INSTREAM`).

```mermaid
flowchart TD
    B["Request body"] --> C{"scannable content type, or header missing or malformed?"}
    C -->|"no"| OK["Continue"]
    C -->|"yes"| P["Send the content to clamd, multipart unpacked"]
    P --> R{"result"}
    R -->|"clean"| OK
    R -->|"infected"| F["403, strike"]
    R -->|"no verdict"| E{"fail_open?"}
    E -->|"no (default)"| U["503"]
    E -->|"yes"| OK
```

### 5.12 Connection limits, overload and memory

At accept time, before any TLS work, a connection is dropped if the gateway is
refusing new connections, the address is banned, the file-descriptor budget is
used up, or the connection caps are reached (`max_connections` 20 000,
`max_connections_per_ip` 256; trusted proxies are exempt from the per-address
cap). HTTP/3 applies the same rules and, above half the connection cap, makes
a new client prove its address first (QUIC Retry).

Slow clients are bounded by handshake, header, body, idle and send timeouts
and a minimum HTTP/2 send rate. The request bodies the reverse proxy buffers
are reserved from a shared budget (`max_buffered_body_bytes`, 256 MiB).
Per-route bulkheads cap requests in flight.

**Overload manager** (`[edge.overload]`, off unless present). Once a second it
reads CPU pressure (Linux PSI, else process CPU time), descriptor use,
connection use and memory pressure. Each signal becomes normal, high or
critical, and a level is left only when the value falls 10% below where it
began. The worst signal sets the level.

```mermaid
flowchart LR
    S["CPU, descriptors, connections, memory"] --> L{"level"}
    L -->|"high"| H["shorter timeouts, close keep-alive connections, shed low-priority sites and routes"]
    L -->|"critical"| C["also refuse new HTTP/2 and HTTP/3 requests"]
```

These are the defaults; each action can be set to `off`, `high` or `critical`.
`stop_accepting` and `shed_normal` are off by default. Sites and routes carry a
`priority`; `high` is never shed by priority.

**Memory watermarks** work without the overload manager
(`rss_soft_limit_bytes`, `rss_hard_limit_bytes`, both off by default). At the
soft limit response caches are evicted; at the hard limit requests get 503 and
new TCP proxy connections are dropped. GET and HEAD health checks are exempt.

### 5.13 The XDP filter

An eBPF program on the public interface, loaded by `wafi-gateway xdp run` (a
separate service with `CAP_BPF` and `CAP_NET_ADMIN`, so the gateway itself stays
unprivileged). It only drops what the gateway would refuse or a flood, and
answers some SYNs with the kernel's own SYN cookies.

```mermaid
flowchart TD
    P["IPv4 or IPv6 packet"] --> A{"source in allow table?"}
    A -->|"yes"| PASS["pass"]
    A -->|"no"| D{"source in deny table?"}
    D -->|"yes"| DROP["drop"]
    D -->|"no"| T{"what is it?"}
    T -->|"TCP SYN"| CP{"port open? (if drop_closed_ports)"}
    CP -->|"no"| DROP
    CP -->|"yes"| SR{"within the source's SYN rate, or its throttle rate?"}
    SR -->|"no"| DROP
    SR -->|"yes"| SC{"listener queue full?"}
    SC -->|"yes"| CK["answer with a SYN cookie"]
    SC -->|"no"| PASS
    T -->|"QUIC long header to the HTTP/3 port"| QR{"within rate?"}
    QR -->|"no"| DROP
    QR -->|"yes"| PASS
    T -->|"UDP to a UDP proxy port"| UR{"within rate?"}
    UR -->|"no"| DROP
    UR -->|"yes"| PASS
    T -->|"anything else"| PASS
```

- Tables: longest-prefix-match tries for the allow and deny lists, LRU hash
  tables of per-source GCRA state for SYN, QUIC and UDP, and a throttle table.
  IPv6 sources are counted per /64. Up to six IPv6 extension headers are
  followed.
- The deny table holds the gateway's bans, chosen `ip_sets`, countries and AS
  numbers. The allow table holds `xdp.allow`, the trusted proxies and Azure's
  platform address.
- Rates per source are approximate (CPUs can race on one bucket).
- The program is attached through a BPF link: it is removed together with the
  loader, and traffic then flows as without it. While the loader
  cannot read the gateway's enforcement it keeps its tables as they are.

### 5.14 Volumetric detection

With `[volumetric]`, the gateway reads its interface's counters every second.
When the incoming share of `capacity_mbps` stays over `threshold` (0.8) for
`for_secs` (3), it audits `volumetric_suspected` (at most every 10 minutes) and,
by default, turns the under-attack mode on. It detects; it cannot absorb a full
link.

### 5.15 Client-side script inventory

With `client_scripts.mode = "detect"`, HTML responses get a report-only
Content-Security-Policy that allows no script and no connection. Browsers then
report what they load and connect to, and nothing is blocked.

```mermaid
flowchart LR
    R["HTML response gets report-only CSP"] --> B["Browser"]
    B -->|"POST /.wafi/csp-report"| I["Bounded inventory per site, counting reporting addresses"]
    I --> F["Fetch https scripts and report new or changed contents"]
    I --> T["Check destinations against threat lists"]
    R --> H["Watch security headers for changes"]
    F --> A["Audit events and 31-day change log"]
    T --> A
    H --> A
```

Reports are untrusted input: bodies are at most 16 KiB, each address may send
300 a minute, sizes are bounded (2 048 entries per site), and entries reported
by fewer than 3 addresses are flagged and are the first dropped. Only scripts
that at least 3 addresses reported are fetched, over HTTPS, from public
addresses, without credentials, at most 5 MiB, with few redirects.
Enforcement (`mode = "block"`) is not available.

### 5.16 Layer-4 refusals

What `[[tcp]]` and `[[udp]]` listeners refuse counts as refused HTTP requests
do (`src/tcp/refusals.rs`). Each refusal is a security event with source `l4`
and rule `<protocol>:<reason>`, at most 20 a second per listener; signals and
strikes are not bounded by that. A TCP client's refusal then counts by what it
was:

| Refusal (`reason`) | Signal | Strike |
| --- | --- | --- |
| Policy: `not_allowed`, `tls_required`, `no_client_cert`, `refused_by_filter` (a plugin), and what a protocol inspector refuses: a command, statement, topic, user, database or a protocol violation (`protocol_blocked` and the inspectors' own reasons) | `l4_refused` | yes |
| The server refused the login (`auth_failed`: PostgreSQL, MySQL, Redis, MongoDB, MQTT), or the listener's limit of failed logins was reached (`auth_failures`) | `l4_auth_failure` | yes |
| Limits: `rate_limited`, `limit` | `rate_limited` | no |
| Recorded only: `banned`, `no_route`, `bad_proxy_protocol`, `untrusted_proxy_protocol` | none | no |

One read from a client counts at most 16 inspector refusals. UDP refusals are
only recorded: a datagram's source address may be forged.

Recorded with no signal or strike: a connection turned away because the
listener is full (`max_connections`; over `max_connections_per_ip` still
counts), an SSH client silent until the banner timeout, and what the server did
(`bad_upstream_frame`, an unsafe session setting of its own). A client gone
before it said anything is not recorded. A Redis or MongoDB error that judged
no credentials is no failed login.

### Failure behaviour

| If this fails | The gateway |
| --- | --- |
| Policy reload (bad file) | keeps the previous policy, audits and counts the error |
| Redis | counts and enforces locally, writes changes again later; a Redis that comes back without data lifts nothing |
| IP feed download | keeps the previous list (with `ttl_secs`, it stops matching when stale) |
| DNS for bot verification | treats the crawler as not verified; a blocklist as not listed |
| ClamAV unreachable | refuses uploads (503) unless `fail_open` |
| ClamAV does not pass a body | refuses the upload (403), whatever `fail_open` says |
| Leaked-password lookup | lets the request through unmarked and counts it |
| XDP loader | filter detaches; the gateway's own checks still apply |

## 6. Configuration

`gateway.toml`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `edge.requests_per_minute_per_ip` | 1200 | per-address budget (0: none) |
| `edge.max_connections` / `max_connections_per_ip` | 20000 / 256 | connection caps |
| `edge.tls_handshake_timeout_ms` / `header_read_timeout_ms` / `body_read_timeout_ms` | 10000 / 10000 / 30000 | slow-client limits |
| `edge.idle_timeout_ms` / `send_timeout_ms` | 60000 / 60000 | idle and slow-read limits |
| `edge.trusted_proxies`, `client_ip_header` | none, `x-forwarded-for` | proxies in front |
| `edge.accept_proxy_protocol` | false | read their PROXY header; refuse other peers |
| `edge.require_header` | none | refuse requests not from your CDN |
| `edge.max_buffered_body_bytes` | 256 MiB | budget for bodies the proxy buffers |
| `edge.rss_soft_limit_bytes` / `rss_hard_limit_bytes` | 0 / 0 | memory watermarks |
| `[edge.overload]` | absent | overload actions |
| `[xdp]` | absent | `syn_per_second` 50, `syn_burst` 100, `quic_per_second` 50, `udp_per_second` 0, `syn_cookies` true, `drop_closed_ports` false, `sync_secs` 2 |
| `[volumetric]` | absent | interface, capacity, threshold |
| `security.policy_file`, `audit_log`, `state_dir`, `redis`, `exporters`, `redact` | none | policy, audit, persistence, sharing |

`security.toml`: `[[rules]]`, `[ip_sets.*]`, `[geo]`, `[auto_ban]`,
`[challenge]` (`difficulty` 16, `ttl_secs` 3600), `[[bots]]`, `ja4_deny`,
`[reputation]`, `[under_attack]` (`budget_factor` 0.25, `syn_factor` 0.5,
`api_requests_per_minute` 60, `default_secs` 3600, optional `[under_attack.auto]`),
`[[behavior]]`, `[client_checks]`, `[intel]`, `[antivirus]` (`timeout_ms`
15000, `fail_open` false), `[account]`, `[limits] counter_keys` (500000). The
user manual (`docs/gateway.md`, "Security policy") gives examples.

## 7. Observability

Metrics (prefix `wafi_gateway_`):

- Decisions: `security_decisions_total`, `security_rule_matches_total`,
  `rejected_total`, `enforcement_total`, `enforcement_entries`,
  `reputation_signals_total`, `reputation_clients`, `under_attack`,
  `counter_evictions_total`.
- Connections and overload: `connections_rejected_total`,
  `connections_closed_total`, `fd_budget_used`, `fd_rejected_total`,
  `overload_level`, `overload_reading_percent`, `overload_actions_total`,
  `bulkhead_rejected_total`, `process_rss_bytes`, `rss_pressure_level`.
- Network: `nic_rx_bits_per_second`, `nic_utilization_percent` and related,
  `xdp_packets_total{result}`, `xdp_attached`, `xdp_deny_entries`,
  `xdp_allow_entries`.
- Other: `security_reloads_total`, `security_audit_dropped_total`,
  `security_exported_total`, `security_redis_errors_total`,
  `csp_reports_total`, `logins_total`, `leaked_passwords_total`.

**Audit log.** One JSON line per decision, written through a bounded queue (full:
dropped and counted, never slowing requests). Credentials and secret-named
values are not written. Exporters send events to Azure Monitor, Splunk, HTTP or
syslog, and an `alert_webhook` sends signed, aggregated alerts. The last 24 h
are summarised in memory for the console.

**Admin API** (on the admin listener): `security/bans`, `throttles`,
`ja4_bans`, `asn_flags`, `reputation`, `under_attack`, `enforcement` and
`enforcement/stream`, `events`, `analytics`, `overview`, `intel`,
`policy` (with versions, validate, rollback, promote), `patches`,
`client_scripts`, `login_protection`, all under `/admin/v1/security/`, plus
`/admin/v1/debug/runtime`. `sudo wafi-gateway xdp status` prints the filter's
counters.

## 8. Testing

- Unit tests live beside the code (token bucket edges and flood bounds,
  sliding windows, client-address walking, reputation decay and caps,
  challenge tokens, IP sets, antivirus parsing with a fake `clamd`, DNS checks
  with a static resolver).
- Integration tests: `crates/wafi-core/tests/it/` (`overload.rs`, `tap.rs`,
  `leaked.rs`, `logins.rs`, `stuffing.rs`, `client_scripts.rs`,
  `client_uploads.rs`) and `crates/wafi-gateway/tests/it/` (`edge.rs`,
  `edge_security.rs`, `security.rs`, `shared_state.rs`, `redis_replica.rs`).
- `scripts/test/xdp.sh` runs the XDP guard end to end in a network namespace
  (deny, SYN floods including IPv6 with extension headers, cookies, QUIC and UDP
  floods, bans reaching the driver, reload, detach).
- Fuzz targets (`fuzz/fuzz_targets/`): `csp_report`, `login_fields`,
  `proxy_protocol`, `mmdb`, `resp`.
- Benchmarks: `scripts/perf/xdp/`.

## 9. Industry comparison

| Capability | Common practice | WaFi |
| --- | --- | --- |
| Kernel-level dropping | Cloudflare L4Drop (XDP), Katran for load balancing | XDP program fed by the gateway's bans, lists, countries and SYN rates |
| SYN flood defence | Linux SYN cookies, XDP cookie helpers, upstream scrubbing | cookies sent from XDP when the queue is full |
| Rate limiting | nginx `limit_req` (leaky bucket), Envoy local and global rate limit service, HAProxy stick tables | GCRA buckets, bounded table, optional Redis |
| Overload protection | Envoy overload manager (resource monitors and actions) | CPU, descriptor, connection and memory levels with actions and site priority |
| Automatic bans | fail2ban (reads logs), Cloudflare and AWS WAF rate-based rules | in-process strikes, escalation to networks and ASNs, driver-level enforcement |
| Reputation | Cloudflare bot and threat scores, CrowdSec shared blocklists | local decaying score with a response ladder; share via `/.wafi/intel` |
| Bot challenge | Cloudflare Turnstile and managed challenge, AWS WAF CAPTCHA, Anubis (proof of work) | proof of work only |
| Bot detection | Cloudflare and commercial products use browser telemetry and machine learning | UA catalogue, DNS verification, JA4, header and HTTP/2 consistency |
| Fingerprinting | JA4 in Cloudflare and others | JA4 in rules, limits and pre-handshake refusal |
| Client-side scripts | Cloudflare Page Shield, Akamai Page Integrity Manager | inventory and change alerts, no enforcement |
| Upload scanning | ICAP antivirus gateways; cloud malware scanning | ClamAV `INSTREAM` |
| Volumetric DDoS | cloud scrubbing (AWS Shield, Azure DDoS Protection, Cloudflare) | detection only; the switch-on steps are in the DDoS runbook |

Descriptions of other products are general; check their current documentation
before relying on a difference.

## 10. Not done yet and known limitations

- **No browser-side telemetry, headless-browser detection or CAPTCHA.** Decided
  against for now: it injects scripts into customers' pages and needs continual
  adversarial maintenance.
- **Script inventory has no approval workflow, enforcing CSP or PCI DSS report.**
  Deferred until a customer with payment pages needs it.
- **No volumetric scrubbing.** Paid Azure DDoS IP Protection is not enabled by
  default (cost); see `docs/development/decisions.md`.
- **State is per instance unless Redis is configured.** The under-attack
  trigger always judges each instance's own traffic.
- **Reputation and the request budget are keyed by address.** Clients behind one
  NAT share them; attackers with many addresses spread their load. Network and
  AS escalation, JA4 rules and account protections narrow this gap.
- **AI crawlers are identified by their claim** unless you give their published
  address list as an `ip_set`.
- **XDP** needs clang at build time and Linux with BPF; on Azure native mode
  requires LRO off (the loader tries it). Without it, the gateway's own checks
  remain.
