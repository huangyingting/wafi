# Scripts

The scripts are grouped by the question they answer. Each script's header
says what it does, how to call it and which document explains its results;
this page is the map.

```mermaid
flowchart LR
    subgraph correctness["Is it correct?"]
        test["test/"]
    end
    subgraph speed["Is it fast?"]
        perf["perf/"]
    end
    subgraph detection["Does the WAF catch attacks without blocking users?"]
        waf["waf/"]
    end
    subgraph whole["How does it compare, end to end, on real machines?"]
        eval["eval/"]
    end
    subgraph making["Building and the machines"]
        release["release/"]
        dev["dev/"]
    end
    dev -- "build VM, gates" --> test
    dev -- "rig leases" --> perf
    dev -- "rig leases" --> eval
    eval -- "WAF scenarios (eval/waf/)" --- waf
```

| Directory | What is in it | Start with |
| --- | --- | --- |
| [`test/`](test/) | Correctness beyond `cargo test`: the security audit suites, the OWASP CRS conformance gate, end-to-end tests of the real binary (proxy, XDP filter, ACME, console), the Redis servers the gated tests need, and the external test suites' download (`test/testdata/`) | `test/security-audit-tests.sh`, `test/crs-conformance.sh`, `test/testdata/fetch.sh` |
| [`perf/`](perf/) | Speed. `perf/proxies/`: the proxy comparison against nginx, HAProxy, Envoy and Caddy on leased rigs. `perf/profile/`: where the gateway's CPU time goes (per crate, callgrind, native CPU per request). `perf/micro/`: instruction counts of the `tools/compare` benchmarks. `perf/waf-engine/`: the WAF engine against libmodsecurity and Coraza. `perf/xdp/`: floods against the XDP filter. `perf/local.sh`: a before/after on one machine | `perf/profile/profile.sh`, `perf/micro/callgrind-check.sh`, `perf/proxies/README.md` |
| [`waf/`](waf/) | WAF detection quality, measured offline or against another WAF: the detection regression check of the gateway's default rule set against a committed baseline (`regression.sh`, `baseline.json`), the semantic engine's evaluation on the wafi-datasets splits (`semantic-eval.sh`, `semantic-ab.sh`), how the CRS and the semantic rules combine (`combo.py`), the comparison with Azure Application Gateway (`azure-appgw/`, `azure-coverage.py`), and the SecLang feature inventory against ModSecurity and Coraza | `waf/regression.sh`, `waf/semantic-eval.sh`, `waf/combo.py` |
| [`eval/`](eval/) | The evaluation on rigs: every scenario of [the evaluation](../docs/benchmarks/evaluation.md) through each proxy, one directory per axis — `perf/` (P), `resilience/` (R), `conformance/` (C), `waf/` (E), `llm/` (L), `ops/` (O) — with the shared helpers in `lib/` (`env.sh` is sourced by every scenario) | `eval/all.sh` (one rig), `eval/parallel.sh` (several rigs) |
| [`release/`](release/) | Release builds: the static (musl) release package and the profile-guided (PGO) build it uses | `release/package-gateway.sh` |
| [`dev/`](dev/) | The development machines: running the gates and any cargo command on the build VM, starting and stopping it, leasing benchmark rigs, running a measurement on a quiet Spot VM ([build-and-rigs.md](../docs/development/build-and-rigs.md)) | `dev/vm.sh`, `dev/vm-cargo.sh`, `dev/rig-lease.sh` |
| [`gen/`](gen/) | Generators of checked-in tables | — |

The WAF has scripts in two places on purpose: `waf/` measures detection on
its own (in process, on the datasets), `eval/waf/` measures it through each
proxy on a rig as part of the whole evaluation.

The scripts that deploy the gateway with its Spot VM pools on Azure (and
its end-to-end tests) moved with that deployment to
[spotkeeper](https://github.com/huangyingting/spotkeeper).
