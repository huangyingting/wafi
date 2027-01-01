# Module documentation

One document per functional module of the gateway, describing how it is
implemented: what it does and what it leaves out, where its code is, diagrams
of its parts and important flows, its algorithms and limits, its main
settings, what it reports, how it is tested, how it compares with other
products, and what it does not do yet.

They are written for someone who is new to the code. To install and run the
gateway, read the operator's manual, [gateway.md](../gateway.md); where a
module document and the code disagree, the code is right.

## How a request passes through the modules

```mermaid
flowchart TB
    C(["Client"]) --> XDP["Packet filter (edge security)"]
    XDP --> ADM["Connection admission: bans, caps, overload (edge security, layer 4)"]
    ADM -->|"TCP and UDP listeners"| L4["Layer-4 proxies"]
    ADM -->|"HTTP listeners"| TLS["TLS or QUIC, certificates"]
    TLS --> HTTP["HTTP/1.1, HTTP/2 and HTTP/3"]
    HTTP --> GUARD["Edge guard: site and route, bans, rules, rate limits"]
    GUARD --> AUTH["Authentication"]
    AUTH --> API["API protection: checks on the request head"]
    API --> WAF["WAF engine and semantic analysis: request head"]
    WAF --> PLUG["Plugins"]
    PLUG --> KIND{"Handler of the route"}
    KIND -->|"proxy"| PROXY["Reverse proxy: cache, body checks, load balancing"]
    KIND -->|"static"| FILES["Static files"]
    KIND -->|"llm"| LLM["LLM gateway: checks, quotas, guard, routing"]
    PROXY --> UP(["Upstream servers"])
    LLM --> MODELS(["Model servers and providers"])
    L4 --> UP
    PROXY --> OUT["Response checks and compression"]
    FILES --> OUT
    OUT --> C
    LLM --> C

    subgraph AROUND["Used throughout"]
        CFG["Configuration and administration"]
        STATE["Shared state between instances"]
        RT["Runtime: compute pool and data structures"]
    end
    CFG -.-> GUARD
    STATE -.-> GUARD
    RT -.-> WAF
```

The diagram is simplified: a refusal at any step answers the client at once,
body inspection happens in the handler after the checks on the head, and each
protection applies only where the security policy switches it on.

## The modules

| Module | What it covers |
| --- | --- |
| [HTTP stack and listeners](http.md) | Own HTTP/1.1, HTTP/2 and HTTP/3 servers and clients, connection limits, WebSocket |
| [TLS and certificates](tls.md) | TLS termination, automatic certificates, client certificates, kernel TLS |
| [Reverse proxy](proxy.md) | Routing, rewrites, load balancing, health checks, retries, upstream credentials |
| [Content handling](content.md) | Response cache, compression, static files, gRPC, refusal pages |
| [WAF engine](waf-engine.md) | SecLang rules and the OWASP Core Rule Set: loading, evaluation, speed, limits |
| [Semantic analysis](semantic.md) | Judging a value by parsing it as code in 13 attack languages |
| [API protection](api-protection.md) | OpenAPI contracts, object-level authorization abuse, sensitive data, GraphQL, gRPC, discovery |
| [Authentication and account protection](authentication.md) | API keys, tokens, browser sign-in; leaked passwords and credential stuffing |
| [Edge security](edge-security.md) | XDP filter, rate limits, bans, reputation, bot checks, overload |
| [Layer-4 proxies](layer4.md) | TCP and UDP forwarding with database, Redis, MQTT, SSH and DNS inspection |
| [LLM gateway](llm-gateway.md) | OpenAI-compatible API, quotas, routing, prompt and output protection |
| [Plugins](plugins.md) | Proxy-Wasm plugins for HTTP and TCP |
| [Configuration and administration](configuration-and-admin.md) | The two configuration files, reload, policy versions, admin API, logs and metrics |
| [Shared state](shared-state.md) | What several instances share through Redis and what happens when it is gone |
| [Runtime building blocks](runtime.md) | The compute pool, caches and other primitives, CPU kernels |
