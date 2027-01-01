# Shared state between gateway instances

Several WaFi gateways in front of the same sites should agree on who is
banned, how much of a limit a client has used and which policy is in force.
This document explains the Redis-based layer that does that, what stays
local, and what happens when Redis is slow or gone. Deployment layouts are
described in [high-availability.md](../architecture/high-availability.md).

## 1. What it does and for whom

It is for operators running more than one gateway. With one `[security.redis]`
section, instances share enforcement (bans, throttles, limits, counters,
reputation), detection state, policy versions and virtual patches.

Design rules:

- Redis is optional. Without it, everything works on one instance.
- Ban checks never wait for the network.
- When Redis fails, the gateway keeps serving and counts on its own.

Out of scope: Redis itself (installation, persistence, backups), replication
between regions (Redis can do it, WaFi does not), and proxying Redis for
clients (that is the layer-4 Redis inspector, a different feature).

## 2. Where the code is

| Path | What is there |
| --- | --- |
| `crates/wafi-core/src/redis.rs` | Redis client: protocol parser, pipelined connection, pub/sub |
| `crates/wafi-core/src/redis/discovery.rs` | finding the primary: address list or Sentinel |
| `crates/wafi-core/src/security/shared.rs` | what is shared, Lua scripts, outbox of unwritten changes |
| `crates/wafi-core/src/security/tasks.rs` | subscription and periodic resynchronisation (`spawn_sync`) |
| `crates/wafi-core/src/security/state.rs` | local enforcement state and limiters with shared fallback |
| `crates/wafi-core/src/security/collections.rs` | the WAF's persistent collections |
| `crates/wafi-core/src/security/distribution.rs` | policy versions |
| `crates/wafi-llm/src/usage.rs` | LLM usage totals |
| `crates/wafi-auth/src/dpop.rs` | replay protection for DPoP proofs |

## 3. Architecture

```mermaid
flowchart TB
    subgraph gw["One gateway process"]
        req["request path"]
        local["local copy: bans, throttles, flags, reputation"]
        out["outbox: changes Redis has not taken"]
        cmd["command connection, shared and pipelined"]
        sub["subscription connection"]
        sync["sync tasks"]
    end
    redis[("Redis primary")]
    req -->|"ban check, no network"| local
    req -->|"limit or counter, one round trip"| cmd
    req -->|"change"| cmd
    cmd -.->|"refused or timed out"| out
    sync -->|"retry"| out
    sync -->|"full read"| cmd
    sync --> local
    cmd <--> redis
    redis -->|"announcements"| sub
    sub --> local
```

## 4. Key flows

### A ban spreading to all instances

```mermaid
sequenceDiagram
    participant A as Gateway A
    participant R as Redis
    participant B as Gateway B
    A->>A: add to local ban list
    A->>R: HSET bans, then PUBLISH
    alt Redis takes it
        R-->>B: ban message
        B->>B: add to local ban list
    else unreachable or read-only
        A->>A: keep in the outbox
        A->>R: write again at the next sync step
    end
    B->>R: every resync_secs, read all shared tables
    R-->>B: snapshot
    B->>B: update the local copy, keeping its own unwritten changes
```

### Start-up

```mermaid
sequenceDiagram
    participant G as Gateway
    participant S as Sentinel or address list
    participant R as Redis primary
    G->>S: who is the primary (all tried at once)
    S-->>G: address
    G->>R: connect, AUTH, SELECT, ROLE
    G->>R: SUBSCRIBE on a second connection
    G->>R: read everything shared
```

A connection that fails stays failed, and the next operation opens a new
one through discovery. A reply of `READONLY` or `MASTERDOWN` (with somewhere
else to go) marks the connection as demoted, so the next operation looks for
the new primary.

## 5. Important algorithms and data structures

### What is shared and how

| State | Redis form | How instances learn of changes |
| --- | --- | --- |
| Address and network bans, throttles, JA4 (TLS fingerprint) bans, flagged networks | hashes `bans`, `throttles`, `ja4_bans`, `asn_flags` | pub/sub, and full read every `resync_secs` |
| Under-attack mode | key with expiry | same |
| Rate limits of policy rules and API quotas | token bucket per key (Lua) | read on each use |
| Auto-ban strikes, escalation, behaviour detector counts | sliding window per key (Lua) | read on each use |
| Reputation score | hash with decaying value (Lua) | crossing a step is published |
| Login detection (failures, flagged names and addresses) | keys with expiry | read on each use |
| Distinct objects for broken-object-authorisation detection | HyperLogLog of hashes | read on each use |
| API sequence steps (`x-wafi-requires`) and issued object IDs (provenance) | set and bit string with expiry | read only when the local state cannot answer |
| WAF collections (`IP`, `SESSION`, `USER`, ...) | one hash per record | batched every `collections_sync_ms` |
| Policy versions and stage pointers | hash, counter, pointer key | published, and polled |
| Virtual patches | hash `patches` | published, and compared on resync |
| API contracts changed through the admin API | hashes | published, and re-read periodically |
| Script inventory and watched-script history | per-instance hashes merged on read | read on demand, one instance claims each fetch |
| LLM usage totals | hashes per window | flushed every second |
| Used DPoP proofs | `SET NX` with expiry | checked on each use |

Every key begins with `key_prefix` (default `wafi:`). All announcements use
one channel, `<prefix>bans:events`, as JSON messages.

Kept per instance: throttle, flagged-network, under-attack and
reputation-step request budgets, the pre-authentication budget per address,
LLM per-key quotas, analytics and recent events, rule statistics, API
inventory, the LLM response cache, and UDP sessions.

### Atomic limits and counters

Each is a single Lua script, so concurrent instances cannot interleave.

- **Token bucket** (`BUCKET`): stores the time at which the bucket will be
  full again (the GCRA method), on Redis's own clock so that instance clocks
  do not matter. It writes on both outcomes, so a read-only replica refuses
  the script and the instance falls back to its own bucket instead of
  deciding from copied data.
- **Sliding window** (`SLIDING`): counts the current window and reads the
  previous one from the same key; the result weighs the previous window by
  how much of it is still inside the period.
- **Score** (`SCORE`): applies half-life decay, adds the points and sets an
  expiry of ten half-lives.

Scripts run by their SHA-1 (`EVALSHA`) and are loaded again if the server
answers `NOSCRIPT`.

### Outbox: changes made while Redis is unavailable

```mermaid
stateDiagram-v2
    [*] --> Applied : change made locally
    Applied --> Shared : Redis accepted it
    Applied --> Waiting : Redis refused or timed out
    Waiting --> Shared : a later retry succeeds
    Waiting --> Dropped : expired, or a newer change from elsewhere
```

The outbox is keyed by what the change is about (for example one address's
ban), so the latest change wins. It holds at most 65,536 entries. A resync
shows waiting changes on top of what it read, so it cannot undo them; a
newer entry written by another instance replaces them. The outbox is in
memory and is lost if the process restarts. Policy versions and virtual
patches are not queued: publishing them fails with 503 instead.

Full reads are repeated (up to three times) if a local change happened while
Redis was being read (`State::settled`).

### WAF collections

Rules such as `initcol:ip=%{REMOTE_ADDR}` keep counters per client across
requests. Requests use the instance's own records and never wait. Every
`collections_sync_ms` the changed records are sent as operations (set, add,
delete), applied by one script, and the merged record is read back. Each
instance numbers its batches, so a batch sent twice counts once. A record
is capped at a maximum number of variables and expires after
`SecCollectionTimeout`. Instances therefore agree within about one interval;
a threshold can be overshot by what arrives within it.

### The Redis client

An in-house client for the subset needed (RESP2 protocol).

- One connection serves all tasks. A single task writes the waiting requests
  together (batches of up to 16 KiB) and matches replies in order, so
  concurrent commands share round trips.
- Replies are parsed with limits: 64 MiB per string, 2^20 array items,
  8 levels of nesting, 64 KiB per line. A hostile or broken server cannot
  make the gateway allocate without bound. The parser is fuzzed.
- A connection with requests waiting and no reply for four command timeouts
  (at least 1 s) is dropped.
- TLS (`rediss://`) verifies the server against the system's roots, or the CAs
  in `ca_file`, and presents the client certificate in `cert_file`/`key_file`.
- Authentication: password, user and password, or a Microsoft Entra token of
  a managed identity (the connection is renewed after 45 minutes).

Finding the primary (`Endpoint`): one address is used as is; several are
asked `ROLE` at once and the first primary wins; with
`redis-sentinel://...#name` each Sentinel is asked for the primary, and the
answer is checked with `ROLE`. Redis Cluster is not spoken.

### Failure behaviour

| Situation | Behaviour |
| --- | --- |
| Redis refuses connections | operations fail at once; each instance counts locally |
| Redis does not answer | operations wait up to `timeout_ms` (default 250 ms) before falling back; after 3 in a row, none waits until a probe is answered |
| Read-only replica | limits and counters are local; bans wait in the outbox |
| Announcement missed | repaired by the next full read |
| Redis comes back without data | bans, flags and patches that instances hold stay and are written back; lifts are recorded for 7 days, so lift through the admin API |

Limits fail open in the sense that a client may get each instance's full
limit while Redis is down. While reads fail, each instance keeps enforcing
the bans it knows. The error counter
`wafi_gateway_security_redis_errors_total` counts failures, and one warning
is logged per 10 s.

### Two regions

Use one Redis per region, so no request depends on a link between regions.
Bans, limits, reputation and published policies stay inside their region.
A region's Redis can instead replicate another's as a warm standby; an
operator promotes it by hand. The measured behaviour of that layout is in
[high-availability.md](../architecture/high-availability.md#two-regions).

## 6. Configuration

`[security.redis]` in gateway.toml:

| Setting | Default | Meaning |
| --- | --- | --- |
| `url` | required | `redis://`, `rediss://`, a comma list, or `redis-sentinel://...#master` |
| `password_file` | none | password or access key |
| `sentinel_password_file` | none | password of the Sentinels |
| `ca_file` | system's roots | CAs for `rediss://` servers and Sentinels |
| `cert_file`, `key_file` | none | client certificate for them |
| `managed_identity_object_id`, `managed_identity_client_id` | none | Entra authentication (not with `password_file`) |
| `key_prefix` | `wafi:` | separates deployments sharing one Redis |
| `timeout_ms` | 250 | per operation, then local fallback |
| `resync_secs` | 30 | full re-read (1 to 3600) |
| `collections_sync_ms` | 100 | WAF collections (0 keeps them local, else 10 to 10,000) |

Related: `[security] state_dir` keeps bans across restarts of one instance;
instances that should accept each other's challenge clearances need the same
`challenge.key` file, and login detection needs the same account key.

## 7. Observability

| Metric (prefix `wafi_gateway_`) | Meaning |
| --- | --- |
| `security_redis_errors_total` | failed or timed-out operations |
| `security_redis_circuit_open` | 1 while Redis is not waited for (`src/security/circuit.rs`) |
| `security_redis_unshared_changes` | changes waiting in the outbox |

`GET /admin/v1/security/policy/status` lists each instance, its channel, the
version it runs and any error applying it. Instances silent for a day are
removed. `GET /admin/v1/security/enforcement` shows what this instance
enforces.

## 8. Testing

| Test | Covers |
| --- | --- |
| `crates/wafi-gateway/tests/it/shared_state.rs` | two gateways sharing limits, bans and versions through a real Redis |
| `crates/wafi-gateway/tests/it/redis_replica.rs` | a second Redis as replica: refused writes, cut link, promotion |
| `crates/wafi-core/tests/it/shared_bola.rs` | two instances counting one client's objects |
| `crates/wafi-core/tests/it/redis_limits.rs` | limits of the reply reader, and replies split across reads |
| `crates/wafi-core/src/redis/discovery_tests.rs` | URL forms, discovery and failover with real Sentinel |
| unit tests in `shared.rs`, `collections.rs`, `redis.rs` | outbox, overlay, batches, parser limits |
| `fuzz/fuzz_targets/resp.rs`, `tools/compare/tests/resp.rs` | reply parser, fuzzed and compared with a reference |

Tests that need a server read `WAFI_TEST_REDIS_URL` and are skipped without
it, except in strict mode.

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| Global rate limits | Envoy calls an external rate limit service backed by Redis; Kong's plugins offer local, database or Redis counting | in-process Redis calls, token bucket or sliding window |
| Sharing without an external store | nginx Plus zone synchronisation and HAProxy peers replicate tables between instances | not offered; Redis is needed |
| Cheap global limits | Kong's advanced limiter and several CDNs count locally and synchronise periodically, trading accuracy for latency | one round trip per decision (collections alone are synchronised periodically) |
| Behaviour when the store fails | Envoy and Kong make open or closed selectable | always falls back to local counting |
| Avoiding repeated waits on a dead store | client libraries and proxies commonly use circuit breaking or back-off | circuit opens after 3 timeouts in a row; a background probe closes it |
| Redis topologies | mature clients (Lettuce, redis-rs) support Sentinel and Cluster | Sentinel and address lists; no Cluster |
| Multi-region | Redis Enterprise offers active-active replication; CDNs count per location | one Redis per region, manual standby |

## 10. Not done yet and known limitations

- **Redis Cluster** is not supported, by decision, until a user needs it.
  With Azure Managed Redis, use the Enterprise clustering policy.
- **LLM per-key quotas** and the per-address and throttle budgets are per
  instance, so a caller behind N gateways can use up to N times the limit.
  Shared LLM quotas were deferred.
- Nothing replicates state between two Redis servers in different regions.
- The failure mode is fixed to local fallback; there is no "refuse when the
  store is down" option for strict limits.
- The subscription connection has no ping of its own; a silently dead one is
  covered by the periodic full read, while reputation steps published
  meanwhile are missed.
