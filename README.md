# WaFi

WaFi is a self-built gateway in Rust: a reverse proxy with a
ModSecurity-compatible WAF running the OWASP CRS, automatic TLS, edge
protection (rate limits, bots, an XDP packet filter), auth, an
OpenAI-compatible LLM API with a prompt-injection classifier, and
proxy-wasm plugins. Its HTTP/1.1, HTTP/2 and HTTP/3 stack, WAF engine and
the parsers on the request path are its own code.

It began as Fleet, which serves open-source LLMs from Azure Spot GPU VMs
across several Asian regions and Microsoft Entra tenants: a fixed gateway VM
terminates client traffic, routes requests to healthy nodes, records usage,
and restarts or replaces evicted Spot VMs. That deployment:

```
clients ── HTTPS ──▶ gateway VM (on-demand)
                     ├─ wafi-gateway      (Rust: TLS, WAF, security policy, auth, quotas, routing, SSE)
                     ├─ wafi-controller   (Rust control plane: replica targets, failover)
                     └─ WireGuard hub      (nodes dial out; no inbound on nodes)
                               │                         │ HTTPS + function key
                               ▼                         ▼
                 Spot nodes (per tenant/region)   wafi-actuator Function (per tenant,
                 ├─ wafi-node-agent              managed identity → ARM start/deallocate)
                 └─ vLLM (phase 1: wafi-mock-llm)
```

| Path | Contents |
| --- | --- |
| `crates/wafi-common` | In-house replacements of third-party crates (codecs, cache, metrics, YAML, Unicode, SIMD selection) and the types shared by gateway, controller and node agent |
| `crates/wafi-core` | Gateway core: reverse proxy and WAF glue (built-in rule files in `waf/`), TLS and certificates, edge protection, XDP, extension API |
| `crates/wafi-http-types`, `crates/wafi-http` | The HTTP message model; HTTP/1.1, HTTP/2 and HTTP/3 codecs, servers and clients, router, URL parser, WebSocket, SSE |
| `crates/wafi-modsec` | The WAF engine: SecLang, ModSecurity v3 semantics, libinjection port |
| `crates/wafi-inspect`, `crates/wafi-runtime` | Request analysis (parse once, inspect in stages); the compute scheduler for CPU-heavy checks |
| `crates/wafi-auth` | Gateway module: API keys, OAuth / OpenID Connect, Entra ID |
| `crates/wafi-llm` | Gateway module: OpenAI-compatible LLM API, model routing, quotas, prompt protection |
| `crates/wafi-wasm` | Gateway module: proxy-wasm plugins (Envoy / Istio ABI) in a WebAssembly sandbox |
| `crates/wafi-gateway` | The WaFi Gateway: core + auth + LLM + plugins (`wafi-gateway` binary, integration tests) |
| `crates/wafi-edge` | Reverse proxy and WAF with auth and plugins, without the LLM API (`wafi-edge` binary) |
| `crates/wafi-controller` | Capacity reconciler and actuator client |
| `crates/wafi-node-agent` | Eviction notices, readiness, heartbeats |
| `crates/wafi-semantic` | Semantic attack detection in 13 languages (SQL, shell, XSS, path, SSRF, ...) for the WAF's `@detectSemantic` |
| `crates/wafi-classifier` | Pure-Rust DeBERTa inference for the gateway's prompt-injection classifier |
| `crates/wafi-mock-llm` | OpenAI-compatible simulator used until vLLM is deployed |
| `tools/compare`, `fuzz/` | Differential tests and benchmarks against the replaced crates; fuzz targets |
| `actuator/` | Per-tenant Azure Function (Python) that owns all VM power actions |
| `infra/` | Bicep for the gateway, actuators, and Spot node groups |
| `deploy/` | Security policy, systemd units, node cloud-init, environments, standalone install |
| `scripts/` | Build and deployment orchestration |
| `docs/` | Architecture, security, and operations |
| `third_party/coreruleset` | OWASP CRS v4.32.0 rules (Apache-2.0) |

Documentation: [Fleet architecture](docs/fleet-architecture.md),
[security model](docs/security-model.md),
[Fleet operations](docs/fleet-operations.md), and the
[gateway guide](docs/gateway.md) — the gateway also runs standalone on any
Linux VM as a Caddy replacement (automatic HTTPS, WAF, reverse proxy, LLM API
with API key, OAuth / OpenID Connect and Entra ID auth, and model routing). Release package:
`scripts/package-gateway.sh` (static, built with profile-guided optimisation:
8–27% less CPU a request). How its performance was measured and tuned
against nginx and Caddy: [performance tuning](docs/performance-tuning.md).
Which Azure VM sizes to run on, and the CPU instructions each gives WaFi:
[choosing Azure VM sizes](docs/azure-vm-sizes.md). How the in-house code is
proved correct, safe and fast (conformance suites, differential tests,
fuzzing, quiet-VM benchmarks): [testing](docs/testing.md). Guidelines for
working on it and an index of the other documents: [AGENTS.md](AGENTS.md).

Development:

```bash
cargo test --workspace
(cd actuator && python -m unittest discover -s tests)
python scripts/local-e2e.py      # gateway + controller + fake actuators + simulated nodes
```
