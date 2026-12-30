# Architecture of the Fleet LLM service

Fleet is one deployment of the WaFi gateway: a service that serves
OpenAI-compatible LLM APIs from Azure Spot VMs in several Asian regions and
several Microsoft Entra tenants. It is where WaFi started, but it is not
part of the gateway product: the gateway runs anywhere
([gateway.md](../gateway.md)), and Fleet adds a control plane, GPU nodes and
Azure automation around it. This document explains how Fleet's parts fit
together; operating it is in [fleet/operations.md](operations.md).
The gateway's own internals are in
[architecture/http.md](../architecture/http.md),
[performance/architecture.md](../performance/architecture.md) and
[extensions.md](../architecture/extensions.md).

Spot VMs are cheap because Azure can take them back ("evict" them) with
about 30 seconds' notice when it needs the capacity. Fleet keeps each model
at its replica target by draining evicted nodes and starting replacements
elsewhere.

Status: the GPU part is not built yet. Today the nodes are small CPU VMs
that run `wafi-mock-llm`, an OpenAI-compatible simulator with vLLM's
streaming, usage and abort behaviour, in place of vLLM
([azure-vm-sizes.md](azure-vm-sizes.md#model-nodes) lists what is missing).

## Components

```mermaid
flowchart LR
    clients(["clients"]) -- "HTTPS :443" --> gw
    subgraph gwvm["gateway VM: on-demand, fixed public IP"]
        gw["wafi-gateway: TLS, WAF, auth, quotas, routing, SSE"]
        ctl["wafi-controller: capacity planner"]
        hub["WireGuard hub 10.77.0.1, UDP 51820"]
    end
    subgraph node["Spot node, per tenant and region"]
        agent["wafi-node-agent :9100"]
        backend["model backend :8000: vLLM, today wafi-mock-llm"]
    end
    node -- "WireGuard tunnel, dialled by the node" --> hub
    gw -- "requests over the tunnel" --> backend
    agent -- "heartbeats" --> ctl
    ctl -- "desired power states, HTTPS + function key" --> act
    act["wafi-actuator Azure Function, one per tenant"] -- "managed identity: ARM start, deallocate" --> node
```

| Component | Runs on | Responsibility |
| --- | --- | --- |
| `wafi-gateway` | gateway VM | The WaFi gateway: TLS (ACME), WAF (OWASP CRS), API keys, per-key and per-IP limits, request validation, backend selection, streaming, metrics, request log. Built from `wafi-core` (proxy, WAF, edge protection) with the `wafi-auth`, `wafi-llm` and `wafi-wasm` modules ([extensions.md](../architecture/extensions.md)) |
| `wafi-controller` | gateway VM | Desired capacity per model, eviction handling, region and quota backoff, replacement, the node table it gives the gateway, the desired power state it gives the actuators |
| `wafi-actuator` (`fleet/actuator/`) | Azure Function, one per tenant | The only principal that changes VM power state in its tenant, using the Function's managed identity |
| `wafi-node-agent` | every node | Watches Azure Scheduled Events (where eviction notices arrive), probes the local backend, sends heartbeats to the controller |
| `wafi-mock-llm` | every node, for now | OpenAI-compatible simulator with vLLM's streaming, usage and abort behaviour |

Why an actuator per tenant: managed identities are bound to their tenant
and some tenants forbid app registrations, so no central process can
control every VM. The controller therefore decides and each tenant's
actuator executes.

## Request path

A request to the LLM API passes the gateway's usual stages
([extensions.md](../architecture/extensions.md#the-request-path) gives the full order),
then the LLM module's own:

1. TCP accept: global and per-IP connection caps; TLS handshake timeout.
2. HTTP: header read timeout, header size limit, HTTP/2 stream limit.
3. Edge guard: per-IP request budget and policy rules, then authentication
   (API key lookup by SHA-256, with a per-IP lockout after repeated
   failures), then the WAF on the request line and headers (requests
   without a body are evaluated completely here).
4. Content type and query checks, body read with size and time limits, WAF on
   the body (prompt fields excluded from injection rules), structural
   validation and bounds on cost-driving parameters, the prompt-injection
   classifier.
5. Per-key request, token and concurrency limits; global concurrency cap.
6. Backend choice (`crates/wafi-llm/src/nodes.rs`): power-of-two-choices on
   in-flight requests among `ready` nodes (pick two at random, use the less
   busy); nodes with recent failures are avoided.
7. Streams are forwarded event by event. Retries happen only before any byte
   reaches the client. A client disconnect closes the backend connection,
   which makes vLLM abort the generation.
8. One metrics update and one request-log record per request.

## Capacity control

The controller ticks every second (`tick_ms`) and plans from:

* **heartbeats** from node agents (ready, backend health, eviction notice);
* **power states** from actuators (batched per subscription; every 60 s,
  `states_poll_secs`, or every 15 s while nodes are starting or stopping);
* **persisted memory**: which nodes are selected, draining, retiring, backed
  off, and region and quota backoffs.

Rules:

* Each model keeps `replicas` nodes selected. Selected nodes stay selected
  until they fail (no eager rebalancing).
* New capacity prefers regions with the fewest selected nodes, then priority.
* An eviction notice (`Preempt`) drains the node: removed from routing for new
  requests, left out of desired state so nothing deallocates it while it
  finishes, and its region enters an escalating, jittered backoff. A
  replacement starts in another region immediately.
* Start failures are classified by the actuator: capacity → region backoff,
  quota → backoff of that tenant's region, others → node backoff.
* A selected node that does not become ready within `boot_timeout_secs`
  (default 900), or stays unready for `unhealthy_timeout_secs` (default
  300), is replaced and backed off.
* A surplus ready node retires: it drains for `retire_grace_secs` (default
  60) before it is deallocated.

The timing settings and their defaults are in
`crates/wafi-controller/src/config.rs`.

### Fencing

Every controller start increments a persisted **epoch**; every change to an
actuator's desired state increments a persisted **generation**. Actuators
reject requests with an older epoch, or an older generation within the same
epoch, so a stale controller can never override a newer one. Node-table
versions embed the epoch, so a restarted controller always supersedes the
gateway's current table.

### When the controller is down

The gateway keeps routing with its last node table. Each actuator's timer
re-applies the last desired state every two minutes (`reconcileSchedule` in
`fleet/infra/actuator/main.bicep`), restarting evicted VMs that should run. After
`controller_silence_limit_seconds` (default one day) without controller
contact, the timer stops starting VMs but still deallocates, so an
abandoned deployment stops costing money.

## Actuator

* `GET /api/v1/states`: power states for the inventory (one
  `statusOnly` list per subscription) and the outcome of the last action.
* `PUT /api/v1/desired`: `{epoch, generation, vms: {name: running|deallocated}}`.
  Persisted to Blob storage (ETag concurrency) before any action; VMs absent
  from the map are left alone.
* Starts and deallocations are begun, never awaited. The async-operation URL
  is stored and resolved on later calls, which is how asynchronous Spot
  allocation failures are classified.
* Only VMs whose observed state differs from desired are touched. RunCommand
  is never used, so cost does not grow with VM count.

## Networking

* Gateway NSG (Azure network security group): 443 from the internet; UDP
  51820 (WireGuard) from the internet; SSH only from operator CIDRs;
  everything else denied. Host nftables mirror these rules. WireGuard does
  not answer packets without a valid peer key, so the open port is not
  discoverable; it cannot be restricted by source because node egress IPs
  change.
* Nodes: no public IP, NSG denies all inbound, egress through Azure default
  outbound access (no cost, no inbound path). A per-node public IP mode
  (`outbound_mode: "publicIp"`, NSG still deny-all) exists as a fallback.
  WireGuard is dialled from the node; the node firewall admits only the hub
  (10.77.0.1) to ports 8000 and 9100. The hub does not forward, so nodes
  cannot reach each other.
* Actuators: callable only from the gateway's public IP (access
  restrictions) with a function key; the deployment endpoint only from
  operator CIDRs.
* Actuator storage (`network_mode`):
  * `private` (default): the Function has its own VNet and VNet
    integration; its storage account has public network access disabled
    and is reached through a Blob private endpoint (about $7.8/month per
    tenant for the endpoint and its private DNS zone). Required in tenants
    whose governance policies disable storage public access, and used
    everywhere for consistency.
  * `public`: storage reachable over the internet with Microsoft Entra
    authorization only (shared keys disabled); no private endpoint cost.
    Only for tenants without such policies; `fleet/scripts/deploy.py` stops with
    an explicit error if a policy disabled public access anyway.

## Tunnel addressing

Node group *g* (1-based, in environment order) uses `10.77.g.0/24`; node *i*
of the group is `10.77.g.(10+i)`. The controller identifies a node by the
tunnel source address of its heartbeat, which WireGuard authenticates.
