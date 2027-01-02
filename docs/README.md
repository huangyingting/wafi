# Documents

The documents are grouped by area. If you are new, read the
[project README](../README.md) first, then [gateway.md](gateway.md) to run
the gateway and [security/model.md](security/model.md) to see what it
protects against.

```mermaid
flowchart TB
    readme["README.md (the project)"] --> gw["gateway.md: install, configure, operate"]
    readme --> arch["architecture/: how it is built"]
    arch --> mods["modules/: how each module works"]
    gw --> sec["security/: threats, controls, rules of security work"]
    gw --> waf["waf/: the WAF engine and its detection"]
    arch --> perf["performance/: how it is made fast"]
    waf --> bench["benchmarks/: what was measured and the results"]
    perf --> bench
    dev["development/: testing, machines, decisions, lessons"]
    dev --> lessons["records/lessons/: one file per incident"]
```

## Running the gateway

| Document | What it covers |
| --- | --- |
| [gateway.md](gateway.md) | The operator's manual: installing, the two configuration files (`gateway.toml`: what serves a request; `security.toml`: how it is protected), every setting, the commands. Shipped as the release package's README |

## Architecture

| Document | What it covers |
| --- | --- |
| [architecture/http.md](architecture/http.md) | The HTTP/1.1, HTTP/2 and HTTP/3 stack: one message model, three wire versions, the TLS front end |
| [architecture/extensions.md](architecture/extensions.md) | The extension API: handler kinds, policy parts, modules compiled into each binary |
| [architecture/high-availability.md](architecture/high-availability.md) | Several gateways sharing state through Redis |
| [modules/](modules/README.md) | One document per module: how it is implemented, its flows and limits, how it compares, what it lacks |

## Security

| Document | What it covers |
| --- | --- |
| [../SECURITY.md](../SECURITY.md) | Reporting a vulnerability privately, which versions get security fixes |
| [security/model.md](security/model.md) | Threats and controls: where each protection sits on a request's path and what it decides |
| [security/practices.md](security/practices.md) | The rules for security work, each with the defect that taught it |
| [security/findings.md](security/findings.md) | The register of security findings and the review log |
| [security/api-contract.md](security/api-contract.md) | API protection: the OpenAPI contract, BOLA and mass-assignment checks |
| [security/origin-lockdown.md](security/origin-lockdown.md) | Making an origin accept only requests that came through the gateway |
| [security/ddos-runbook.md](security/ddos-runbook.md) | What to do under a denial-of-service attack |

## WAF

| Document | What it covers |
| --- | --- |
| [waf/semantic-engine.md](waf/semantic-engine.md) | The semantic detection engine: 13 languages, budgets, its rules and how they combine with the CRS |
| [waf/declarative-engine.md](waf/declarative-engine.md) | The grammar-driven engine (a frozen pilot the gateway does not run) |
| [waf/request-bodies.md](waf/request-bodies.md) | The body processors and the rules that refuse malformed bodies |
| [waf/feature-parity.md](waf/feature-parity.md) | The WAF engine against ModSecurity v3 and Coraza, feature by feature |
| [waf/beyond-crs.md](waf/beyond-crs.md) | open-appsec and SafeLine, and what WaFi takes from them |
| [waf/azure-coverage.md](waf/azure-coverage.md) | Azure Application Gateway's WAF rules against WaFi's |

## Performance

| Document | What it covers |
| --- | --- |
| [performance/architecture.md](performance/architecture.md) | How the gateway is built for speed: threads, the compute pool, the hot path, the release build |
| [performance/practices.md](performance/practices.md) | What optimising WaFi taught, and how to measure without hardware counters |
| [performance/tuning.md](performance/tuning.md) | Every tuning question: method, result and decision, dated |
| [performance/component-results.md](performance/component-results.md) | Each in-house component against the crate it replaced |
| [performance/azure-vm-sizes.md](performance/azure-vm-sizes.md) | Choosing Azure VM sizes for the gateway, with the classifier's speed per CPU family |
| [performance/flamegraphs/](performance/flamegraphs/README.md) | CPU flame graphs of the gateway |

## Benchmarks and evaluation

| Document | What it covers |
| --- | --- |
| [benchmarks/evaluation.md](benchmarks/evaluation.md) | The evaluation: the data (wafi-datasets), the machines, every scenario and its results |
| [benchmarks/proxy-cases.md](benchmarks/proxy-cases.md) | The proxy benchmark's test cases |
| [benchmarks/proxy-results.md](benchmarks/proxy-results.md) | The proxy benchmark's results against nginx, HAProxy, Envoy and Caddy |
| [benchmarks/waf-engine.md](benchmarks/waf-engine.md) | The WAF engine against libmodsecurity and Coraza |
| [benchmarks/results/](benchmarks/results/README.md) | Raw results of the early Azure benchmarks and the XDP filter |
| `benchmarks/charts/` | Charts of evaluation runs |
| `benchmarks/locked-holdout-uses.log` | Every use of the locked holdout split outside a release (a release's use is in its notes; the rule: [evaluation.md](benchmarks/evaluation.md)) |

## Development

| Document | What it covers |
| --- | --- |
| [development/testing.md](development/testing.md) | Every test layer and how to run it |
| [development/issues.md](development/issues.md) | Working from issues: templates, labels, milestones, taking and closing an issue, private vulnerability reports |
| [development/releases.md](development/releases.md) | The branches (`dev`, `main`), CI, making a release, hotfixes, the dependency and licence rules |
| [development/machines.md](development/machines.md) | The machine scheduler: Azure Spot build, measuring, rig and fuzzing machines created on demand, their images, supervisor and reaper |
| [development/build-and-rigs.md](development/build-and-rigs.md) | The former build VMs and rigs (replaced by machines.md); the daily run; profile-guided builds |
| [development/agent-workloads.md](development/agent-workloads.md) | Running work with parallel agents on Spot VMs |
| [development/decisions.md](development/decisions.md) | Decisions, dated, with what each replaced |
| [development/engineering-lessons.md](development/engineering-lessons.md) | Lessons from security fixes, differential tests and shared branches |

## Moved out

The Spot VM capacity manager that WaFi started with ("Fleet": its
controller, node agent, Azure Function and deployment, with their
architecture and operations documents) is now its own project,
[spotkeeper](https://github.com/huangyingting/spotkeeper). The gateway's
side of it is the [dynamic backend pool API](gateway.md#dynamic-backend-pool-api).

Crate-level documents stay next to their crate, for example
[crates/wafi-modsec/README.md](../crates/wafi-modsec/README.md), and the
scripts are mapped in [scripts/README.md](../scripts/README.md).
