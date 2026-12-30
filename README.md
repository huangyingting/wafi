# WaFi

WaFi is a gateway written in Rust: a **reverse proxy** (it receives clients'
HTTP requests and forwards them to the servers behind it) with a built-in
**web application firewall** (WAF: it inspects each request and blocks
attacks such as SQL injection or cross-site scripting). It is meant to sit in
front of web sites, APIs and LLM services as their only public entry point.

What it does:

- **Serving:** reverse proxy and static files over HTTP/1.1, HTTP/2 and
  HTTP/3, with automatic TLS certificates (ACME, as Let's Encrypt issues
  them), load balancing, WebSocket and server-sent events.
- **WAF:** a ModSecurity-compatible rule engine that runs the OWASP Core Rule
  Set (CRS, the standard open-source WAF rule set), plus WaFi's own semantic
  attack detectors (SQL, shell, XSS, path traversal, SSRF and more).
- **Edge protection:** rate limits, automatic bans, bot checks, and an XDP
  packet filter (code that runs in the network driver and drops banned
  sources before the kernel's network stack sees them).
- **Authentication:** API keys, OAuth / OpenID Connect, Microsoft Entra ID.
- **LLM API:** an OpenAI-compatible API in front of model servers, with
  per-key quotas, model routing and a prompt-injection classifier (a small
  DeBERTa model run on the gateway's CPU, in pure Rust).
- **Plugins:** proxy-wasm plugins (the WebAssembly plugin interface of
  Envoy and Istio).

The HTTP stack, the WAF engine and the parsers that read untrusted input are
WaFi's own code; the third-party crates they replaced are kept only for
differential tests ([testing](docs/development/testing.md)).

## The two gateway binaries

| Binary | Crate | What it is |
| --- | --- | --- |
| `wafi-gateway` | `crates/wafi-gateway` | The full gateway: reverse proxy, WAF, edge protection, authentication, plugins **and** the OpenAI-compatible LLM API. A configuration without any site serves the LLM API. |
| `wafi-edge` | `crates/wafi-edge` | The same gateway without the LLM API: reverse proxy, WAF, edge protection, authentication and plugins. |

Both are the same core (`wafi-core`) with a different list of compiled-in
modules; [extensions.md](docs/architecture/extensions.md) explains the module API. The
gateway runs on any Linux host as a stand-alone service (a Caddy or nginx
replacement): [gateway.md](docs/gateway.md) covers installing, configuring
and operating it. Release packages are fully static (musl) binaries built by
`scripts/release/package-gateway.sh`, with profile-guided optimisation by default
(8–26% less CPU per request in the 2026-12-29 measurement,
[performance/tuning.md](docs/performance/tuning.md) §27).

## Crates

| Crate | What it holds |
| --- | --- |
| `wafi-common` | In-house replacements of third-party crates: codecs (hex, Base64, percent-encoding, forms, zstd), JSON and JSON Schema, YAML, Unicode and IDNA, a bounded cache, metrics, per-request memory arenas, CPU instruction-set selection, and the types shared by the gateway, the controller and the node agent |
| `wafi-http-types` | The HTTP message model (request, response, URI, headers, method, status, version) and the body traits |
| `wafi-http` | HTTP/1.1, HTTP/2 and HTTP/3 codecs, servers and clients on one set of message rules and limits; the router, WHATWG URL parser, WebSocket and server-sent events ([architecture/http.md](docs/architecture/http.md)) |
| `wafi-grammar` | Declarative injection grammars: language specifications compiled to lexers and token-pattern automata ([waf/declarative-engine.md](docs/waf/declarative-engine.md)) |
| `wafi-semantic` | Semantic attack analysis in 13 languages (SQL, shell, XSS, path, SSRF, template, NoSQL, XML, LDAP, XPath, ...) behind the WAF operators `@detectSQLi2` … `@detectSemantic` ([waf/semantic-engine.md](docs/waf/semantic-engine.md)) |
| `wafi-inspect` | The request analysis model (each request is parsed once and inspected in stages) and the body parsers (forms, multipart, JSON, XML) the WAF uses |
| `wafi-modsec` | The WAF engine: the SecLang rule language, ModSecurity v3 semantics, operators, transformations, a libinjection port ([its README](crates/wafi-modsec/README.md)) |
| `wafi-runtime` | The compute pool that runs CPU-heavy checks off the network threads (priorities, per-client fairness, deadlines, admission control) |
| `wafi-core` | The gateway core: reverse proxy, static files, WAF integration (built-in rule files in `crates/wafi-core/waf/`), TLS and ACME, edge protection and XDP, security policy, the extension API |
| `wafi-auth` | Gateway module: API keys, OAuth / OpenID Connect, Entra ID, admin sign-in |
| `wafi-classifier` | Pure-Rust DeBERTa inference and tokenizer for the prompt-injection classifier, with per-CPU kernels |
| `wafi-llm` | Gateway module: the OpenAI-compatible LLM API, model routing, quotas, prompt protection |
| `wafi-wasm` | Gateway module: proxy-wasm plugins in a WebAssembly sandbox (Wasmtime) |
| `wafi-mem` | `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp` for the static release, in place of musl's slower ones |
| `wafi-gateway`, `wafi-edge` | The two gateway binaries (above), and the gateway's integration tests |
| `wafi-controller`, `wafi-node-agent`, `wafi-mock-llm` | The Fleet deployment's control plane, GPU node agent and local LLM simulator (below) |

How the main crates depend on each other (from their `Cargo.toml`; an arrow
points from a crate to one it uses; `wafi-common`, used by almost every
crate, and the dev-only dependencies are left out):

```mermaid
flowchart TD
    gateway["wafi-gateway"] --> llm["wafi-llm"]
    gateway --> wasm["wafi-wasm"]
    gateway --> auth["wafi-auth"]
    gateway --> mem["wafi-mem"]
    edge["wafi-edge"] --> wasm
    edge --> auth
    edge --> mem
    llm --> auth
    llm --> classifier["wafi-classifier"]
    llm --> core["wafi-core"]
    llm --> runtime["wafi-runtime"]
    wasm --> core
    auth --> core
    core --> modsec["wafi-modsec"]
    core --> inspect["wafi-inspect"]
    core --> runtime
    core --> http["wafi-http"]
    modsec --> inspect
    modsec --> semantic["wafi-semantic"]
    semantic --> grammar["wafi-grammar"]
    http --> types["wafi-http-types"]
```

Other directories:

| Path | Contents |
| --- | --- |
| `tools/compare` | Differential tests and benchmarks of WaFi's code against the crates it replaced (a Cargo workspace of its own, [README](tools/compare/README.md)) |
| `fuzz/` | cargo-fuzz targets for every parser and decoder that reads untrusted input ([README](fuzz/README.md)) |
| `third_party/coreruleset` | OWASP CRS v4.32.0, the rules the gateway ships (Apache-2.0) |
| `deploy/` | Installing and running the gateway: `deploy/standalone/` (any Linux host: install script and example configuration), `deploy/gateway/` (systemd units, log rotation, the default security policy) |
| `scripts/` | Scripts by purpose: tests, performance, WAF detection quality, the rig evaluation, release builds and the development machines ([README](scripts/README.md)) |
| `docs/` | Documents by area: architecture, security, WAF, performance, benchmarks, development, Fleet ([index](docs/README.md)) |
| `fleet/` | Everything of the Fleet deployment that is not a crate: its Azure Function, Bicep templates, node cloud-init and deployment scripts ([README](fleet/README.md)) |

## Fleet: the deployment WaFi started as

WaFi began as the gateway of **Fleet**, a service that serves open-source
LLMs from Azure Spot GPU VMs (cheap VMs Azure can take back at short notice)
across several Asian regions and Microsoft Entra tenants. Fleet is one
deployment of the gateway, not part of the gateway product: a fixed gateway
VM runs `wafi-gateway` and a controller (`wafi-controller`) that keeps each
model at its replica count; each GPU node runs a node agent
(`wafi-node-agent`) and the model server; a per-tenant Azure Function
(`fleet/actuator/`) starts and stops the VMs. Today the nodes run
`wafi-mock-llm`, an OpenAI-compatible simulator, in place of vLLM.

```mermaid
flowchart LR
    clients(["clients"]) -- HTTPS --> gw
    subgraph gwvm["gateway VM (on-demand)"]
        gw["wafi-gateway"]
        ctl["wafi-controller"]
        wg["WireGuard hub"]
    end
    subgraph node["Spot node, per tenant and region"]
        agent["wafi-node-agent"]
        model["model server: vLLM, for now wafi-mock-llm"]
    end
    node -- "WireGuard tunnel (the node dials out)" --> wg
    gw -- "requests over the tunnel" --> model
    agent -- heartbeats --> ctl
    ctl -- "HTTPS + function key" --> act["wafi-actuator Azure Function (per tenant)"]
    act -- "managed identity: start, deallocate" --> node
```

Fleet's design: [fleet/architecture.md](docs/fleet/architecture.md); how to
deploy and run it: [fleet/operations.md](docs/fleet/operations.md); several
gateways sharing state: [high-availability.md](docs/architecture/high-availability.md).

## Where to read next

| To ... | Read |
| --- | --- |
| install and configure the gateway | [gateway.md](docs/gateway.md) |
| understand the threats and the controls against them | [security/model.md](docs/security/model.md), [security/practices.md](docs/security/practices.md) |
| see how the HTTP stack is built | [architecture/http.md](docs/architecture/http.md) |
| write a gateway module | [extensions.md](docs/architecture/extensions.md) |
| understand the WAF engine | [crates/wafi-modsec/README.md](crates/wafi-modsec/README.md), [waf/feature-parity.md](docs/waf/feature-parity.md), [benchmarks/waf-engine.md](docs/benchmarks/waf-engine.md) |
| see how performance is measured and tuned | [performance/architecture.md](docs/performance/architecture.md), [performance/tuning.md](docs/performance/tuning.md), [benchmarks/proxy-results.md](docs/benchmarks/proxy-results.md) |
| test a change | [testing.md](docs/development/testing.md) |
| pick an Azure VM size | [azure-vm-sizes.md](docs/fleet/azure-vm-sizes.md) |
| work on the code (goals, rules, the full document index) | [AGENTS.md](AGENTS.md) |

## Development

```bash
cargo test --workspace                                   # every crate's tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
(cd actuator && python -m unittest discover -s tests)    # the Fleet actuator
python fleet/scripts/local-e2e.py   # Fleet end to end: gateway, controller, fake actuators, simulated nodes
```

The conformance suites, the CRS corpus, the differential tests and fuzzing
are described in [testing.md](docs/development/testing.md).
