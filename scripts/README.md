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
| [`test/`](test/) | Correctness beyond `cargo test`: the gate (`test/gate.sh`, which CI runs: every test under cargo-nextest, built with Cargo.toml's `gate` profile) and the check before a commit (`test/quick.sh`), the security audit suites, the OWASP CRS conformance gate, end-to-end tests of the real binary (proxy, XDP filter, ACME, console), the Redis servers the gated tests need, the line coverage of the workspace's tests (`test/coverage.sh`), the dependency policy (`test/deny.sh`, cargo-deny with `deny.toml`), and the external test suites' download and their Hugging Face mirror (`test/testdata/`) | `test/gate.sh`, `test/quick.sh`, `test/security-audit-tests.sh`, `test/crs-conformance.sh`, `test/testdata/fetch.sh`, `test/testdata/mirror.sh` |
| [`perf/`](perf/) | Speed. `perf/proxies/`: the proxy comparison against nginx, HAProxy, Envoy and Caddy, as rig jobs. `perf/profile/`: where the gateway's CPU time goes (per crate, callgrind, native CPU per request). `perf/micro/`: instruction counts of the `tools/compare` benchmarks. `perf/waf-engine/`: the WAF engine against libmodsecurity and Coraza. `perf/xdp/`: floods against the XDP filter (`xdp.py`, a rig job). `perf/local.sh`: a before/after on one machine | `perf/profile/profile.sh`, `perf/micro/callgrind-check.sh`, `perf/proxies/README.md` |
| [`waf/`](waf/) | WAF detection quality, measured offline or against another WAF: the detection regression check of the gateway's default rule set against a committed baseline (`regression.sh`, `baseline.json`), the semantic engine's evaluation on the wafi-datasets splits (`semantic-eval.sh`, `semantic-ab.sh`), how the CRS and the semantic rules combine (`combo.py`), the comparison with Azure Application Gateway (`azure-appgw/`, `azure-coverage.py`), and the SecLang feature inventory against ModSecurity and Coraza | `waf/regression.sh`, `waf/semantic-eval.sh`, `waf/combo.py` |
| [`eval/`](eval/) | The evaluation on rigs: every scenario of [the evaluation](../docs/benchmarks/evaluation.md) through each proxy, one directory per axis — `perf/` (P), `resilience/` (R), `conformance/` (C), `waf/` (E), `llm/` (L), `ops/` (O) — with the shared helpers in `lib/` (`env.sh` is sourced by every scenario) | `eval/all.sh` (one rig), `eval/parallel.sh` (several rigs) |
| [`release/`](release/) | Releases ([releases.md](../docs/development/releases.md)): setting the version and drafting the CHANGELOG section (`prepare.sh`, `changelog.py`), the checks a release passes (`check.sh`, with `nightly.py`: a green nightly run on the code; unit tests in `release/tests/`), the static (musl) release package with the profile-guided (PGO) build it uses, its software bill of materials (`sbom.py`), and the licences of the crates it links (`third-party-licenses.py`) | `release/prepare.sh`, `release/package-gateway.sh` |
| [`dev/`](dev/) | The development machines. `dev/machine` is the one command for the Azure Spot machines that build, measure and fuzz: it queues a job, creates a machine when none is free, copies the worktree, runs the job there and follows its log (`dev/machinelib/`, unit tests in `dev/machinelib/tests/`; the inventory is [`infra/machines.toml`](../infra/machines.toml); design and command reference in [machines.md](../docs/development/machines.md)). The daily run (`dev/daily.sh`: fuzzing, the differential tests, instruction counts, WAF detection) runs as a job on a fuzz machine. The earlier build-VM and rig-lease scripts are gone ([machines.md, migration](../docs/development/machines.md#migration-from-the-old-scripts)): the evaluation and the proxy comparison run as rig jobs. The tools every job needs, at pinned versions: `dev/install-tools.sh`, the one list that the machines' job image ([`docker/build/Dockerfile`](../docker/build/Dockerfile), built by `.github/workflows/images.yml`) and GitHub CI's setup steps both install ([machines.md, "How to add a tool"](../docs/development/machines.md#how-to-add-a-tool)). Also the repository's GitHub settings as code (`dev/github-settings.sh`) and the logic of the `dev-red` and `nightly-red` issues (`dev/red-issue.sh`) ([releases.md](../docs/development/releases.md)) | `dev/machine doctor`, `dev/machine run`, `dev/install-tools.sh`, `dev/daily.sh` |
| [`gen/`](gen/) | Generators of checked-in tables | — |

The WAF has scripts in two places on purpose: `waf/` measures detection on
its own (in process, on the datasets), `eval/waf/` measures it through each
proxy on a rig as part of the whole evaluation.

The scripts that deploy the gateway with its Spot VM pools on Azure (and
its end-to-end tests) moved with that deployment to
[spotkeeper](https://github.com/huangyingting/spotkeeper).

## Smoke mode: do the rig scripts still work?

The rig scripts (`eval/` and `perf/proxies/`) take hours and run only in
measurement campaigns, so a renamed file or a changed tool can break them
unnoticed until the next campaign. `SMOKE=1` runs them at the smallest
durations and counts that still go through every step of every scenario —
seconds per measurement, a handful of requests per set, two engines of
each kind — and writes the results as a real run does, so the report and
scorecard scripts are exercised too. It proves the scripts work; its
numbers are not measurements, and each report says so at its top.

| Command | What it runs | About |
| --- | --- | --- |
| `dev/machine run --class rig --env SMOKE=1 --results eval-results -- scripts/eval/all.sh` | every scenario of the evaluation on one rig, those normally asked for by name included (the soak as a one-minute run, the classifier, the prompt-injection sets, the HTTP Garden, the WAFs without the CRS), into the job's `eval-results/smoke-<date>/` | 50 minutes, and the build |
| `SMOKE=1 eval/parallel.sh` | the same through `parallel.sh`, on the development machine: one rig job per scenario, the rig set up and calibrated by its first, fed from the queue | 50 minutes (75 the first time on a rig: Docker, images, Python packages and the classifier model are installed) |
| `dev/machine run --class rig --env SMOKE=1 --results proxies -- scripts/perf/proxies/all.sh proxies` | the proxy comparison on one rig: set-up, every workload of every category, the CRS corpus and the attacks, then the report | 10 minutes, and the build |
| `SMOKE=1 perf/proxies/run.sh <out.jsonl> <category>` (in a rig job) | one category's workloads for 3 s each | 1 minute |

`dev/machine fetch <job id>` brings a job's results back. The knobs each
scenario shortens are listed in `eval/lib/env.sh` (one table, by script);
any knob set on the command line (`--env`) wins over the smoke value. A
rig job builds `wafi-gateway` and `wafi-mock-llm` from its tree; the
classifier's `latency` example is `CLASSIFIER_LAT`; external
tools are downloaded as in a real run. Details: [the evaluation's "Running
it"](../docs/benchmarks/evaluation.md#running-it) and
[`perf/proxies/README.md`](perf/proxies/README.md).
