# Layer-4 proxies (TCP and UDP)

The gateway can forward connections and datagrams that are not HTTP: databases,
message brokers, SSH, DNS, game servers, or TLS services it should not decrypt.
For some protocols it reads the conversation and enforces a policy.

## 1. What it does, and for whom

For operators who want one front door, with the same bans, caps and reload
behaviour, for the non-HTTP services behind the gateway.

In scope:

- `[[tcp]]` listeners: plain, TLS terminated, or TLS passed through and routed
  by server name (SNI); load balancing, health checks, failover, PROXY
  protocol, limits.
- Protocol inspection for PostgreSQL, MySQL, Redis, MongoDB, MQTT and SSH.
- `[[udp]]` listeners: sessions, limits, DNS query checks.

Out of scope:

- HTTP, gRPC and WebSocket (the HTTP proxy handles them).
- Connection pooling, query routing or rewriting, read/write splitting.
- Identity-aware access to SSH or databases (recorded sessions, just-in-time
  access). This was decided against.
- Kernel-level packet filtering, which protects these ports too: see
  [edge-security.md](edge-security.md).

## 2. Where the code is

All paths are under `crates/wafi-core/src/`.

| Part | Path |
| --- | --- |
| TCP listener, upstream pools, relay, PROXY v2 output | `tcp.rs` |
| TCP active health checks | `tcp/health.rs` |
| Refusals to the security log, reputation and auto-ban | `tcp/refusals.rs` |
| PostgreSQL and MySQL TLS negotiation | `tcp/starttls.rs` |
| UDP listener and sessions | `udp.rs` |
| Inspector framework and policy | `l4_protocols/mod.rs` |
| PostgreSQL, MySQL, Redis | `l4_protocols/postgres.rs`, `mysql.rs`, `redis.rs` |
| MongoDB, MQTT, SSH, DNS | `l4_protocols/mongodb.rs`, `mqtt.rs`, `ssh.rs`, `dns.rs` |
| SQL statement verbs | `l4_protocols/sql_lex.rs` |
| Strict frame-format checks | `l4_wire.rs` |
| Inbound PROXY protocol reader | `proxy_proto.rs` |
| Settings | `config/tcp.rs`, checks in `config/validate.rs` |
| SNI and ClientHello reading | `security/ja4.rs` |

## 3. Architecture

```mermaid
flowchart TB
    C["Client"] --> A["Accept: overload, memory and file-descriptor limits"]
    A --> PP["Optional inbound PROXY header from a trusted proxy"]
    PP --> G["Bans, allow list, rate and connection caps"]
    G --> T{"tls mode"}
    T -->|"none"| I
    T -->|"terminate"| TT["TLS handshake at the gateway (PostgreSQL: on SSLRequest; MySQL: after the server's greeting)"] --> I
    T -->|"passthrough"| SNI["Peek the ClientHello for the server name"] --> F
    I{"protocol"} -->|"raw"| F
    I -->|"postgres, ssh"| PRE["Check the opening handshake before any upstream is contacted"] --> F
    I -->|"mysql, redis, mongodb, mqtt"| F
    F["Optional Proxy-Wasm stream filters"] --> P["Pick an upstream pool and order its members"]
    P --> D["Dial: DNS, connect, optional PROXY v2 and TLS"]
    D --> R["Relay, with the protocol inspector in the path"]
    R --> U["Upstream"]
```

Each accepted connection is one task. Upstream state (active connections,
failures, circuit, health) is shared by all connections of a listener, and by
the listener's routes that name the same upstream.

## 4. Key flows

### A database session with a blocked statement

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant DB as PostgreSQL
    C->>G: SSLRequest
    G-->>C: N (policy set, stay in the clear)
    C->>G: StartupMessage with user and database
    G->>G: check user, database, startup parameters
    G->>DB: connect, send the StartupMessage
    DB-->>C: authentication exchange, ReadyForQuery (through the gateway)
    C->>G: Query DROP TABLE t
    G->>G: lex the statement, DROP is blocked
    G-->>C: ErrorResponse and ReadyForQuery
    Note over C,DB: the session stays usable
    C->>G: Query SELECT 1
    G->>DB: forwarded
    DB-->>C: result
```

### A database login with TLS on both sides

PostgreSQL and MySQL begin in the clear and upgrade, so the gateway answers
and sends SSLRequest itself (`tcp/starttls.rs`) and the inspector reads the
plaintext in between. A MySQL server speaks first, so its client-side
handshake happens after the upstream is connected; when only one side has
TLS, the packet numbers of the login differ by one and are translated.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant DB as MySQL
    G->>DB: connect
    DB-->>G: greeting (offers TLS)
    G->>DB: SSLRequest, TLS handshake
    G-->>C: greeting (offers TLS under tls = terminate)
    C->>G: SSLRequest, TLS handshake
    C->>G: login
    G->>G: check user and database
    G->>DB: login
    DB-->>C: method switch, result (through the gateway)
    C->>G: statements, inspected as below
```

For PostgreSQL the gateway answers the client's SSLRequest before connecting
upstream, and sends its own to the upstream after connecting (a server that
answers `N` is not used). A client's bytes after its SSLRequest are left to
the TLS handshake, so plaintext cannot be slipped in before it.

### TLS passed through by name

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant U as Upstream for the name
    C->>G: TLS ClientHello with SNI
    G->>G: read the name without consuming the bytes
    G->>G: exact route, else one-label wildcard, else default list
    G->>U: connect
    C->>U: the same ClientHello and everything after it, encrypted
```

### A DNS query over UDP

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant S as DNS server
    C->>G: query datagram
    G->>G: allow list, ban, rate limit, query format
    alt ANY or zone transfer
        G-->>C: REFUSED
    else one standard query
        G->>S: forwarded on the client's session socket
        S-->>G: reply
        G->>G: too large, cut to the question with the TC bit
        G-->>C: reply
    end
```

## 5. Algorithms and data structures

### 5.1 Admission

In order (`connection` in `tcp.rs`):

1. The overload manager may stop accepting; above the hard memory watermark new
   connections are dropped; two file descriptors are taken from the shared
   budget (client and upstream).
2. With `accept_proxy_protocol`, a peer outside `edge.trusted_proxies` is
   dropped; the header's client address is used from here on.
3. Banned addresses and networks are dropped (trusted proxies are never
   banned); then the allow list; then `connections_per_minute_per_ip`; then
   `max_connections` and `max_connections_per_ip` (IPv6 counted per /64).

Refusals close the connection, are counted by outcome and go to the security
log (`tcp/refusals.rs`).

### 5.2 Choosing an upstream

```mermaid
flowchart TD
    A["Pool members"] --> X["Drop those whose circuit is open"]
    X --> G1["First: healthy and below their connection cap"]
    G1 --> G2["Then: healthy but at their cap"]
    G2 --> G3["Last: failing health checks"]
    G3 --> O["Within each group, order by the lb policy"]
    O --> D["Try in order until one connects"]
```

| `lb` | Order |
| --- | --- |
| `round_robin` (default) | rotates for each connection |
| `least_conn` | fewest active connections, counting dials in progress |
| `ip_hash` | rendezvous hashing of client address and upstream name, so removing one upstream moves only its clients |
| `first` | listed order |

`max_upstream_connections` is a bulkhead per upstream. If every candidate is
full the connection ends as `upstream_saturated`, if none answers as
`upstream_unavailable`.

**Passive circuit breaker** (connect failures only):

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open: consecutive connect failures reach the threshold
    Open --> HalfOpen: the open time has passed
    HalfOpen --> Open: a probe fails
    HalfOpen --> Closed: a probe connects
```

**Active health checks** (`[tcp.health_check]`) connect on a schedule (with TLS
and a PROXY `LOCAL` header when the listener uses them), optionally send bytes
and compare the start of the reply. `fails` failures in a row mark an upstream
down; `passes` successes bring it back and close its circuit. A down upstream
is still tried when nothing else is left.

### 5.3 The relay

- **No filters or inspector:** two concurrent copies, one per direction, with a
  fixed buffer each (`relay_buffer_bytes`, 4 to 256 KiB). When one side sends
  end-of-stream, only that direction is shut down (half close).
- **Limits** apply around the whole relay: a write that does not complete in
  `write_timeout_ms`; `idle_timeout_secs` without a byte either way (a watchdog
  that reads one timestamp instead of resetting a timer per chunk);
  `max_session_secs` in total.
- **With an inspector**, one loop reads from either side and passes each chunk
  through the protocol state machine, which returns bytes to forward, an
  optional reply to the client, and whether to close. When the inspector has
  nothing left to inspect (an encrypted SSH session, say), the relay switches to
  the direct path.
- Sockets get TCP keepalive and Linux `TCP_USER_TIMEOUT` to reap dead peers.

### 5.4 Protocol inspectors

Common rules:

- They read the wire format incrementally and hold at most 1 MiB of one frame
  (MongoDB reads a client message whole, up to `mongodb_max_message_bytes`).
  Large values such as `COPY` data and blobs stream through.
- A refusal uses the protocol's own error so the session can continue, and is
  placed between two whole server messages, never inside one. A frame that does
  not parse closes the connection.
- Without a `protocol_policy`, PostgreSQL and MySQL still refuse malformed
  client frames.

| Protocol | Checked |
| --- | --- |
| PostgreSQL | startup user, database and parameters; SQL verbs of Simple and Extended Query; `read_only`; session settings that would change how text is read; database-name routing (`[tcp.routes]`) |
| MySQL | login user and database, including `COM_CHANGE_USER` and `USE`; SQL verbs; no pipelining during authentication; TLS, compression and unsafe character sets removed or refused under a policy |
| Redis | commands and subcommands (RESP2 and RESP3); `read_only`; scripts refused while `blocked_commands` is set (unless `allow_scripts`); failed `AUTH` count; Pub/Sub and `MONITOR` streams |
| MongoDB | server-side JavaScript refused unless `allow_scripts`; commands, databases, users; compression not negotiated; nesting depth 100 |
| MQTT 3.1.1 and 5.0 | CONNECT first; user name; publish and subscribe topic filters (MQTT 5 topic aliases followed); `read_only` |
| SSH | the client's version banner (at most 255 bytes) before any upstream is contacted; version 2, allow and block lists, optional tarpit delay |

PostgreSQL's connection state, simplified:

```mermaid
stateDiagram-v2
    [*] --> Opening
    Opening --> Rejected: bad startup, user, database or parameter
    Opening --> Passthrough: no policy and SSL requested
    Opening --> Authenticating: StartupMessage accepted
    Authenticating --> Ready: server sends ReadyForQuery
    Ready --> Ready: allowed statement forwarded, blocked one answered
    Ready --> Closed: malformed frame
```

**SQL verbs** (`sql_lex.rs`) are found by lexing, not by substring search:
comments, quoted and dollar-quoted strings and multiple statements are handled,
including writing statements hidden in CTEs or `EXPLAIN ANALYZE`. Where servers
read a query differently (backslash escapes, MySQL version comments), every
reading is checked, up to a bounded number. With a policy, an unterminated
literal or comment is refused. With `read_only`, only an explicit list of
reading and transaction verbs is allowed.

**Limits of inspection.** The gateway must see plaintext. With a PostgreSQL
policy it answers the client's TLS request with "no"; the inspectors cannot be
combined with `tls = "passthrough"`.

### 5.5 PROXY protocol

Inbound (`proxy_proto.rs`): version 1 (at most 107 bytes) or 2 (at most 4 KiB),
read exactly to the header's end so nothing of the client's data is consumed.
Only from trusted proxies, within the handshake timeout. Outbound:
`proxy_protocol = true` sends a version 2 header so the upstream learns the
client's address.

### 5.6 UDP sessions

UDP has no connections, so the gateway keeps one session per client address and
port, each with its own upstream socket, which is how replies find their way
back.

```mermaid
flowchart TD
    D["Datagram"] --> A{"admitted? allow list, ban, per-source rate"}
    A -->|"no"| X["drop and count"]
    A -->|"yes"| DNS{"protocol = dns and not a valid query?"}
    DNS -->|"yes"| X
    DNS -->|"no"| S{"session for this client?"}
    S -->|"yes"| F["forward on its socket"]
    S -->|"no"| L{"below max_sessions and the source's cap?"}
    L -->|"no"| X
    L -->|"yes"| N["open a socket to the next upstream, start a reply task"]
    N --> F
    F --> I["session ends after idle_timeout_secs of silence"]
```

- Idle sessions hold no receive buffer (replies are read into a per-thread
  buffer), and each source (IPv6 per /64) may hold only
  `max_sessions_per_source`.
- Per-source rate: a token bucket in a bounded table; a throttled client gets
  the lower of the two rates.
- A full session table closes the oldest session whose client never sent again
  after a reply (counter `evicted`); sessions that did hold at most three
  quarters of it.
- Upstream names are looked up beside the traffic, never while a datagram
  waits.
- **Amplification.** A forged source address makes a UDP reply go to a third
  party. With `protocol = "dns"`: exactly one standard query with well-formed
  records passes, `ANY` and zone transfers are answered `REFUSED`, and replies
  over `max_response_bytes` (1232) are cut with `TC` set so a real client asks
  again over TCP.

### Failure behaviour

- A connection the policy cannot understand is closed (fail closed).
- A failed upstream dial moves to the next candidate.
- The Proxy-Wasm filters of a listener may refuse a connection.
- A reload hands TCP and UDP listeners to the new process and lets open TCP
  connections go on for `drain_secs`. UDP sessions are not handed over: a
  client's next datagram opens one in the new process.

## 6. Configuration

`[[tcp]]`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `name`, `listen`, `upstreams` | required | listener and targets (`host:port`) |
| `tls` | `none` | `terminate` (with `hosts`, `require_client_cert`) or `passthrough` (with `routes`) |
| `upstream_tls` | off | `true`, or certificate, key and CA files; TLS starts right after connect, for PostgreSQL and MySQL after the protocol's SSLRequest |
| `lb` | `round_robin` | see above |
| `proxy_protocol`, `accept_proxy_protocol` | false | PROXY protocol out and in |
| `allow` | everyone | client addresses |
| `max_connections` / `max_connections_per_ip` | 10000 / 100 | caps |
| `connections_per_minute_per_ip` | 0 (off) | new connection rate |
| `max_upstream_connections` | 0 (off) | per upstream |
| `connect_timeout_ms` / `write_timeout_ms` | 5000 / 30000 | |
| `idle_timeout_secs` / `max_session_secs` | 600 / 0 | |
| `tcp_keepalive_secs` / `tcp_user_timeout_ms` | 60 / 30000 | |
| `circuit_open_ms` / `circuit_consecutive_failures` | 10000 / 3 | |
| `relay_buffer_bytes` | 32768 | per direction |
| `drain_secs` | `[timeouts] shutdown_drain_ms` | on reload or stop |
| `protocol` | `raw` | `postgres`, `mysql`, `redis`, `mongodb`, `mqtt`, `ssh` |
| `[tcp.protocol_policy]` | empty | `allowed_users`, `allowed_databases`, `blocked_commands`, `read_only`, `allow_scripts`, `slow_command_ms`, `max_auth_failures`, SSH and MQTT lists |
| `[tcp.health_check]` | none | interval 10 s, timeout 2 s, `fails` 2, `passes` 2 |

`[[udp]]`: `name`, `listen`, `upstreams`, `idle_timeout_secs` (60),
`max_sessions` (100 000), `max_sessions_per_source` (64),
`packets_per_second_per_source` (0), `allow`, `protocol` (`raw` or `dns`),
`[udp.dns]` (`refuse_any` true, `max_response_bytes` 1232).

## 7. Observability

Metrics (prefix `wafi_gateway_`):

- `tcp_connections_total{listener,outcome}`, with outcomes such as `completed`,
  `banned`, `not_allowed`, `rate_limited`, `limit`, `protocol_blocked`,
  `upstream_unavailable`, `idle_timeout`.
- `tcp_active_connections`, `tcp_bytes_total`, `tcp_session_duration_seconds`,
  `tcp_upstream_healthy`, `tcp_upstream_trips_total`.
- `protocol_commands_total`, `protocol_blocked_total` (with the reason),
  `protocol_errors_total`, `protocol_slow_commands_total`.
- `udp_packets_total{listener,result}`, `udp_sessions`.

Refusals and accepted database and SSH sessions are written to the process log.
`GET /admin/v1/debug/tcp` lists listeners, pools and each upstream's health and
load.

Each refusal is also a security audit event (source `l4`, rule
`<protocol>:<reason>`), at most 20 a second per listener. For TCP it adds the
reputation signal `l4_refused`, `l4_auth_failure` (the server refused the
login) or `rate_limited`, and the first two are `[auto_ban]` strikes. The
inspectors report through their `blocked` counter handle and `auth_failed`
(`ProtocolMetrics::take_refusals`), at most 16 per read. UDP refusals are
recorded only, since a datagram's source may be forged.

Only what the client did is held against it. A client gone before it said
anything (`PreConnectOutcome::Gone`) is not recorded. A full listener
(`ConnectionLimiter` reports which cap refused), a silent SSH client, and
what the server did (`Block::inc_unscored`, `MysqlClient::Unscored`) are
recorded with no signal; a PostgreSQL 28000 (`login_refused`) and a Redis or
MongoDB error that judged no credentials are no `auth_failed`.

## 8. Testing

- Integration tests in `crates/wafi-core/tests/it/`: `tcp.rs` (half close,
  failover, PROXY protocol, SNI, TLS termination, circuit breaker, health
  checks, limits), `udp.rs`, `postgres_policy.rs`, `mysql_policy.rs`,
  `redis_policy.rs`, `redis_limits.rs`.
- Unit tests beside each inspector.
- Fuzz targets: `l4_postgres`, `l4_mysql`, `l4_redis`, `l4_mongodb`,
  `l4_mqtt`, `l4_ssh`, `proxy_protocol`, `udp_dns`, `sql_lex`.

## 9. Industry comparison

| Capability | Common practice | WaFi |
| --- | --- | --- |
| TCP and TLS proxy, SNI routing | nginx `stream`, HAProxy, Envoy `tcp_proxy`, caddy-l4 | yes |
| PROXY protocol in and out | nginx, HAProxy, Envoy | yes |
| Health checks and outlier ejection | HAProxy checks (including database ones), Envoy health checking and outlier detection | connect, send and expect checks; connect-failure circuit breaker |
| Connection limits and bans | nginx `limit_conn`, HAProxy stick tables, Envoy local rate limit | caps, rate, shared bans, driver filter |
| Database protocol awareness | Envoy PostgreSQL, MySQL and MongoDB filters (mostly statistics and routing); ProxySQL and database firewalls (query rules) | verb, user and database policy with protocol errors |
| Connection pooling and multiplexing | PgBouncer, ProxySQL | none |
| Negotiated TLS for databases (SSLRequest) | PgBouncer, ProxySQL on both sides | PostgreSQL and MySQL, on both sides |
| Redis | Envoy `redis_proxy` (routing and command splitting) | policy only |
| UDP | nginx `stream` UDP, Envoy UDP proxy with a DNS filter | sessions, per-source limits, DNS checks |
| Kafka | Envoy broker filter | none |

Descriptions of other products are general; check their current documentation
before relying on a difference.

## 10. Not done yet and known limitations

- **Logins are passed on, not performed**, which costs two things with TLS:
  PostgreSQL clients need `channel_binding=disable` when both sides are TLS,
  and MySQL `caching_sha2_password` with TLS on one side only fails its full
  authentication.
- **An SSH login that fails is not seen**: the session is encrypted, so only
  the banner and admission refusals count.
- **Throttles, JA4 refusals and under-attack mode do not act on `[[tcp]]`.**
  Bans do; throttles also apply to UDP.
- **No pooling, multiplexing or query routing** (other than PostgreSQL's
  database name).
- **MongoDB operator injection is not detected**: it cannot be told apart from
  the application's own queries. The HTTP-side analysis covers it.
- **No Kafka inspector** until someone exposes Kafka through the gateway.
- **SSH is checked only at the banner.** The session is encrypted end to end.
- **UDP** has no health checks, one upstream per session chosen in turn, and
  a reload does not work with them (see above).
