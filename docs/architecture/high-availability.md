# High availability

One gateway is one point of failure: every site behind it goes down with
it. Two or more gateways, sharing their security state, remove it. This
document is for operators who run more than one gateway: what the
instances share and how, how several gateway VMs are laid out on Azure,
and how clients reach them.

The state sharing works for any set of gateways (`[security.redis]` in the
gateway's configuration file,
[gateway.md](../gateway.md#several-instances-siem-cdns)). The Azure layouts
are general; the deployment tooling that creates them from an environment
file, a `scripts/deploy.py` and its Bicep templates, belongs to
[spotkeeper](https://github.com/huangyingting/spotkeeper) (Azure Spot
capacity management, which deploys the gateway in front of its Spot VM
pools), and the commands below are its.

```mermaid
flowchart LR
    clients(["clients"]) --> entry{"DNS with every address, or an Azure Standard Load Balancer"}
    entry --> gw1["gateway 1"]
    entry --> gw2["gateway 2"]
    gw1 <-->|"counters, bans, pub/sub announcements"| redis[("Redis")]
    gw2 <-->|"counters, bans, pub/sub announcements"| redis
    gw1 --> origin["origins"]
    gw2 --> origin
```

## What the gateways share

With `[security.redis]`, instances share everything that decides a
request's fate (`crates/wafi-core/src/security/shared.rs`):

| Shared | How |
| --- | --- |
| Bans, network bans, throttles, JA4 bans (by TLS client fingerprint), flagged networks | Redis hashes, announced to every instance over pub/sub (`crates/wafi-gateway/tests/it/shared_state.rs`) |
| Rate limits of `rate_limit` rules and API quotas | one Redis token bucket per key |
| LLM requests and tokens per minute per caller (not its concurrency limit) | one Redis hash of both buckets per caller (`crates/wafi-llm/src/quota.rs`) |
| Auto-ban strikes, behaviour detector counts | one Redis counter per window |
| Reputation scores | summed in Redis (an atomic decay-and-add) |
| Login detection (`account.detection`): failure counts, flagged accounts and addresses, known addresses, login protection mode | Redis keys with expiry; instances need the same `account.key_file` |
| The under-attack mode | a Redis key, announced |
| Policy versions (canary, then all) | Redis, announced; each instance reports its version |
| Virtual patches | Redis, announced |
| API contracts replaced through the admin API | Redis, announced |
| The script inventory (`client_scripts`) | each instance writes its own Redis hash; readers merge them |
| Watched scripts' contents | one instance fetches each script per interval; the history is a Redis hash |
| Script and header alerts | each instance detects, one audits (a Redis claim); the change log is a Redis list; header baselines are each instance's own |

Each instance keeps a local copy of the bans, so ban checks never wait for
the network. Every `resync_secs` (30 by default) it reads everything shared
again, virtual patches and API contracts included, so a missed announcement
stays missed no longer than that.
Each XDP packet filter follows its own gateway's enforcement stream, so a
ban made on one instance reaches every instance's network driver within
moments.

Kept per instance: per-second throttle and under-attack budgets, distinct
path counts (scraping), API inventories, rule statistics, UDP sessions,
the console's recent events (the audit log and SIEM export have them all).

```toml
[security.redis]
url = "rediss://wafi-state.japaneast.redis.azure.net:10000"   # Azure Managed Redis
managed_identity_object_id = "<the gateway VM's principal id>"  # Entra auth, no keys
key_prefix = "wafi:"
# resync_secs = 30    # how often everything shared is read again
```

When Redis is unavailable each instance falls back to local state and
keeps serving. A ban, unban, throttle, under-attack switch or contract that
Redis does not take (it is unreachable, or a read-only replica) stays in
force on that instance, is not undone by a resync, and is written again
until Redis takes it (`wafi_gateway_security_redis_unshared_changes` counts those
waiting; they are lost if the process restarts first). Publishing a virtual
patch or a policy version is refused with 503 instead.

A Redis that comes back without data (restarted without persistence,
flushed, or failed over to a server behind) lifts nothing. Every removal
(unban, unthrottle, a flag cleared, the mode turned off, a patch deleted) is
recorded in Redis for 7 days; an entry an instance holds that Redis lacks
without such a record stays in force there and is written back. So lift
through the admin API: a key deleted by hand comes back.

## Deploying several gateways

spotkeeper's environment file's `gateway` object takes:

```json
"gateway": {
  "instances": 2,
  "zones": ["1", "2"],
  "load_balancer": "none"
}
```

`scripts/deploy.py ENV.json infra` creates the VMs (`<name>`,
`<name>-1`, ...). `configure` installs the same bundle on every one (through
Azure run-command). The first instance keeps the single gateway's resource
names, so an existing deployment grows without being recreated.

**Zones** spread VMs over availability zones (separate datacentres within
a region). They apply to new VMs only: an existing VM without a zone cannot
move into one.

## Getting clients to them

| | `none` (default) | `standard` |
| --- | --- | --- |
| Entry | one public IP per VM; a DNS name with all of them (A records), or a DNS-based traffic manager | one public IP (the load balancer's), health probe on TCP 443 every 5 s |
| Failover | clients retry another address; DNS TTL bounds the switch | seconds: a failed probe takes a VM out |
| Client address | preserved | preserved (a layer-4 balancer) |
| Cost | nothing more | Standard Load Balancer: at list prices about US$0.025 an hour for the first five rules (about US$18 a month) plus US$0.005 per GB processed; check the Azure pricing page for the region |

With `standard`, the load balancer's IP takes the DNS label; the VMs get
`<label>-<i>`. Moving an existing gateway behind a load balancer moves its
label: deploy once with the new layout under a temporary label, switch DNS,
then rename. The VMs keep their own public IPs for outbound traffic and
administration. The XDP filter always lets Azure's health probes (from
168.63.129.16) through.

Azure Managed Redis adds its own cost (the smallest Balanced tier is a few
tens of US dollars a month). A Redis on one of the gateways is cheaper but
is again a single point of failure for the shared state; the gateways still
serve without it.

**Health probes.** Set `health_listen` and point a traffic manager's HTTP
probe at `GET /health` on it: it answers 503 while the gateway drains or a
site has no usable upstream, which a probe of TCP 443 does not see
([gateway.md](../gateway.md#operations)). Allow the probes' source addresses
only.

## Two regions

Gateways in two regions sit behind a DNS-based traffic manager (Azure
Traffic Manager, Route 53, any global load balancer) that probes each one's
health endpoint and answers DNS with the address of a healthy region. Each
region has its own gateways, its own Redis and usually its own origins.

```mermaid
flowchart TB
    clients(["clients"]) -->|DNS query| tm{"traffic manager<br/>probes GET /health"}
    clients -->|connect| a
    clients -.->|when A is unhealthy| b
    tm -.->|probe| a
    tm -.->|probe| b
    subgraph A["region A"]
        a["gateways"] <--> ra[("Redis")]
        a --> oa["origins"]
    end
    subgraph B["region B"]
        b["gateways"] <--> rb[("Redis")]
        b --> ob["origins"]
    end
```

**Probe.** HTTP `GET /health` on the `health_listen` port. A gateway answers
503 while it drains for a shutdown (`systemctl stop` or a restart; a
`reload` hands over without a 503) and while any proxy site with upstreams
has none usable, by its `health_check` or an open circuit. Give proxy sites a
`health_check`, so that a region whose origins are down is taken out before
clients' requests fail. LLM model pools and TCP/UDP upstreams do not count,
and neither does Redis: a gateway whose Redis is unreachable keeps serving
with local state.

**How long a failover takes.** About the gateway's own detection
(`health_check` `interval_secs` × `fails`), plus the traffic manager's probe
interval × failure threshold, plus the DNS record's TTL (and clients that
keep an answer longer). Use a short TTL (Azure Traffic Manager allows 0 s;
30 to 60 s is common) and fast probing (for example every 10 s, 3 failures).
A DNS switch does not move open connections: HTTP keep-alive, HTTP/2,
HTTP/3, WebSocket and LLM streaming connections stay on the old region until
they close. A draining gateway finishes requests in flight within
`[timeouts] shutdown_drain_ms` and closes idle connections; a region that
only lost its origins keeps its connections, and its answers are errors until
clients reconnect. TLS session tickets are per gateway, so the first
connection to the other region does a full handshake. A real traffic
manager's failover time has not been measured here; the gateway side is
tested with two processes and a stand-in probe
(`crates/wafi-gateway/tests/it/failover.rs`).

**State.** Gateways share what [`[security.redis]`](#what-the-gateways-share)
points at. With a Redis per region, bans, counters, reputation, the
under-attack mode, policy versions and virtual patches stay within their
region: a ban, patch or policy published through one region's admin API
must also be published to the other, and a client limited or banned in A
starts afresh in B. Nothing in WaFi replicates one Redis's state to another
(Redis replication can, see below). Pointing both regions at one Redis works
too, but then every shared counter crosses the regions, and while the link
is down each region counts on its own.

**Keys and files.** Give every gateway, in both regions, the same
`challenge.key` (in `[security] state_dir`), so that a browser that passed a
challenge in one region is not challenged again in the other; where logins
are declared, the same `account.key` (or `[account] key_file`), so that a
user's HMAC is the same everywhere; the same API keys file, policy and rules; and `[security.redis]` pointing at its own
region's server.

**A replica as the second region's Redis.** Region B's Redis can instead
replicate region A's (`replicaof`), as a warm standby that already holds
A's bans when A is lost. Measured with two gateways and two `redis-server`
7.0 processes on one machine (`crates/wafi-gateway/tests/it/redis_replica.rs`,
`resync_secs = 2`):

| | What region B does |
| --- | --- |
| A bans, patches, publishes a policy or a contract, turns on under-attack | applies it within a second: pub/sub messages reach a replica |
| B's rate limits and auto-ban counts | counted per instance: a replica refuses writes |
| B bans, unbans, auto-bans, takes a contract | applies it locally; written once B's Redis takes writes |
| B publishes a virtual patch or a policy | 503 |
| The replication link is cut | keeps what it had; after it returns, the changes made meanwhile arrive, at the latest with the next resync when Redis needed a full resync (which replays no announcement) |
| Region A is lost | keeps serving with A's bans; once its Redis is promoted (`REPLICAOF NO ONE`) its waiting changes are written, within `resync_secs` or 5 s |
| A returns, its Redis replicating B's | A gets every ban, B's included; a ban B lifted stays lifted |

The promotion is an operator's step: the gateway does not do it. (Where one
Redis deployment has Redis Sentinel, Sentinel promotes, and gateways given a
`redis-sentinel://` URL follow the new primary; see
[gateway.md](../gateway.md).) Never
start the returned Redis as a primary while B's also is one (two sets of
bans that do not merge): make it a replica of B's first. To fail back, once
it has synced, `REPLICAOF NO ONE` on A's Redis and `REPLICAOF` A on B's.
Replication is asynchronous, so a change made on A in the moments before it
died may be missing on B. With a replica, region B's rate limits are per
instance while region A lives, where with a Redis of its own they are
shared within the region.

**Certificates.** Each gateway with `[tls] mode = "acme"` obtains its own.
The CA checks `tls-alpn-01` and `http-01` on whichever gateway the DNS
answer gives it, which for a standby region is never the one asking: use
`challenge = "dns-01"` with `[tls] dns` (Azure DNS or Cloudflare), or manage
one certificate elsewhere and deploy it to every gateway
(`mode = "files"`). Gateways answering dns-01 for the same name at the same
moment keep each other's records; an `exec` hook must do the same, adding
and removing only the value it is given.

## Checking a layout without deploying

In a spotkeeper checkout:

```bash
az deployment group what-if -g <rg> --template-file infra/gateway/main.bicep \
  --parameters name=<name> dnsLabel=<label> sshPublicKey=... adminSourceCidrs='[...]' \
               instanceCount=2 loadBalancer=standard zones='["1","2"]'
```

What-if is free: it lists what would be created, changed or left alone.
