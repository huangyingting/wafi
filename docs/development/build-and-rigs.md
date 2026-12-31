# Building on the build VM, measuring on leased rigs

How WaFi is built, gated and measured since 2026-12-27. This is for anyone
(a developer, or one of several agents working in parallel) who needs to
run the full test gate or a benchmark. Two kinds of Azure Spot VM do the
work:

- two large **build VMs** that start on demand and stop when idle; they run
  the builds, the test gate ([testing.md](testing.md#layer-1-the-gate-before-every-push)),
  instruction counts and, by hand, the slow checks of the
  [daily run](#the-daily-run);
- a pool of **rigs**, each three VMs (proxy, client, backend) that compare
  the gateway with other proxies; whoever measures leases one and releases
  it after.

Code is edited on the **development machine**, a shared 8-core VM in the
same virtual network, which runs the scripts below. The scripts are in
`scripts/dev/`; their state (leases, activity marks, logs) lives outside the
repository in `$WAFI_CI_STATE` (default `~/wafi-work/ci`).

```mermaid
flowchart LR
    subgraph vnet["AgentOS-vnet, 10.0.0.0/16, southeastasia"]
        dev["development machine: worktrees, scripts/dev"]
        build["build VM 1: build-sea, 10.0.0.5, Spot D48ds_v5"]
        build2["build VM 2: build-sea-2, 10.0.0.6, Spot D48ds_v5"]
        subgraph rig["rig n: wafi-bench-sea n"]
            proxy["proxy 10.0.0.n0: D4s_v5"]
            client["client 10.0.0.n1: D16s_v5"]
            backend["backend 10.0.0.n2: D8s_v5"]
        end
    end
    dev -- "vm.sh: rsync and SSH" --> build
    dev -- "vm.sh --vm 2" --> build2
    dev -- "rig-lease.sh acquire, SSH" --> rig
    client --> proxy --> backend
```

## Why

- The development machine has 8 cores and is shared: a full gate run took
  1–1.5 h there and its timings are noisy.
- Public SSH is closed by governance, and `az vm run-command` returns early
  on long scripts and re-uploads the tree every run. A VM in the
  development machine's own virtual network (`AgentOS-vnet`, 10.0.0.0/16)
  is reached by SSH and rsync on its private address: incremental copies,
  live output.
- On the 48-core build VM the full gate (strict tests with every
  dependency, the suites, the CRS corpus, e2e, clippy, fmt) took about 45
  minutes on 2026-12-30, with a second gate running beside it; the strict
  `test` step alone about 23 minutes.
- Cost (southeastasia Spot prices, 2026-12): a build VM bills about
  $0.53/h and a rig about $0.31/h, only while running. Deallocated VMs
  still pay for disks and public IPs. The second build VM costs nothing
  while nobody uses it: it starts when a gate asks for it and is
  deallocated 20 idle minutes later, like the first.

## The build VMs

There are two identical build VMs. Until 2026-12-30 there was one, which
ran at most two gates at once, and five workers queued behind it.

| | VM 1 (the default) | VM 2 |
| --- | --- | --- |
| name, resource group | `build-sea`, `wafi-build-sea` (southeastasia) | `build-sea-2`, `wafi-build-sea` |
| size | Spot `Standard_D48ds_v5`, eviction policy **Deallocate** | the same |
| address | 10.0.0.5 on `AgentOS-vnet`/`default` | 10.0.0.6, the same subnet |
| network | a public IP for outbound only; its own network security group with no inbound rules (no public SSH) | the same |
| disks | OS disk 256 GB: toolchain, `~/persist/testdata` (with the guard model in `testdata/guard-model`), `~/persist/guard-model`, `~/persist/wafi-datasets-v2`, `~/persist/fuzz-corpus`; `/mnt`: fast temporary disk with the trees and target directories, wiped on deallocation | the same, without the fuzz corpora (the daily run uses VM 1) |

### Choosing a VM

Every script that uses a build VM takes its number from `BUILD_VM_N`
(default 1); `vm.sh` and `vm-cargo.sh` also take `--vm <n>` as their first
argument. `scripts/dev/vm-select.sh`, which they all source, maps the
number to the VM: 1 is `build-sea` at 10.0.0.5, any other `n` is
`build-sea-<n>` at 10.0.0.(4+n). `BUILD_VM` (`user@host`), `BUILD_VM_IP`,
`BUILD_VM_NAME` and `BUILD_VM_RG` still override one part each.

    scripts/dev/vm.sh <label> <worktree>                # VM 1
    scripts/dev/vm.sh --vm 2 <label> <worktree>         # VM 2
    scripts/dev/vm.sh --vm any <label> <worktree>       # the first free slot of either
    BUILD_VM_N=2 scripts/dev/vm.sh <label> <worktree>   # the same as --vm 2
    scripts/dev/vm-cargo.sh --vm 2 <worktree> -- test --release -p wafi-http
    BUILD_VM_N=2 scripts/test/quick.sh --vm             # quick.sh through vm-cargo.sh

- **Slots per VM.** Each VM runs at most `VM_SLOTS` (2) gates at once, so
  two VMs run four. A gate that finds its VM's slots taken waits for one
  of that VM's slots; it does not move to the other VM by itself.
- **`--vm any`** takes the first free slot of the VMs in `BUILD_VMS`
  (default `1 2`), trying first the VM this worktree's last gate ran on
  (`$WAFI_CI_STATE/vm-last-<name>`), because its tree and target directory
  are warm there. A worktree's first gate on a VM, and the first after the
  VM was deallocated (which wipes `/mnt`), builds from scratch (the first
  full gate on VM 2, alone on it, took about 28 minutes, the `test` step
  13 of them). A worker who stays on one VM gets faster gates than one who
  alternates.
- **Which to pick.** Keep a worktree on one VM. When several people or
  agents work at once, give about half of them VM 2; otherwise `--vm any`
  spreads the load. The daily run (`daily.sh`) stays on VM 1, where the
  fuzz corpora are.
- **Per-VM state.** Gate slots, activity marks, the start lock, the
  worktree locks and the idle log are per VM, so the two VMs neither share
  slots nor keep each other awake: VM 1's in `$WAFI_CI_STATE`
  (`~/wafi-work/ci`) as before, VM n's in `$WAFI_CI_STATE/vm<n>/`.
- **Reports** come back to `~/wafi-work/verify/<VM name>/<label>/`
  (`build-sea` or `build-sea-2`); `vm-cargo.sh --fetch` copies artifacts
  to `~/wafi-work/verify/build-sea/bin/<name>/` from either VM.

### Creating, starting and stopping a VM

- `scripts/dev/build-vm-up.sh` creates and provisions one
  (`BUILD_VM_N=2 scripts/dev/build-vm-up.sh` for VM 2): build packages,
  clang, Rust with clippy, rustfmt and `wasm32-wasip1`, the tools of the
  gate and of the [daily run](#the-daily-run) (`scripts/dev/build-vm-provision.sh`,
  [below](#the-gate)), and in `~/persist` the test data and the guard
  model, copied from this machine (`~/wafi-work/testdata`,
  `~/models/deberta-v3-base-prompt-injection-v2`). With `BUILD_VM_FROM=<n>`
  it copies `~/persist`'s `testdata`, `guard-model` and `wafi-datasets-v2`
  (the slices `scripts/waf/regression.sh` reads) from running build VM n
  instead, streamed through this machine; VM 2 was made that way:
  `BUILD_VM_N=2 BUILD_VM_FROM=1 scripts/dev/build-vm-up.sh`. While it runs
  it marks the VM active, so the idle job does not deallocate a VM half
  provisioned. (The first build VM used the Delete eviction policy and
  lost everything to an eviction on 2026-12-28.)
- `scripts/dev/vm-ensure.sh` starts the chosen VM if deallocated (about a minute),
  waits for SSH and restores `/mnt/build/testdata` from `~/persist`. It is
  serialised by a lock, so several callers may run it at once. When Spot
  capacity refuses the start it says so: build locally then.
- `scripts/dev/vm-idle.sh`, from cron every 5 minutes, one line per VM,
  deallocates a VM after 20 idle minutes. Busy means a live caller
  (`<VM state>/active/<label>.<pid>` with that process alive), activity
  within the last 20 minutes (`<VM state>/last-active`) or a load average
  over 2 on the VM (someone working there by hand).

What runs there:

| Script | Use |
| --- | --- |
| `scripts/dev/vm.sh [--vm <n>\|any] <label> <worktree> [step]...` | the gate of a worktree ([below](#the-gate)): with no step all of `test`, `suites`, `crs`, `e2e`, `clippy`, `fmt`; also `compare:<t1,t2>`, `bench:<name>:<filter>` (defined in `scripts/dev/gates.sh`); report in `~/wafi-work/verify/<VM name>/<label>/report.txt`, logs beside it. At most `VM_SLOTS` (2) gates run at once per VM and the rest wait (five at once took the VM to a load of 230 and made each gate three times as long); one gate at a time per worktree |
| `scripts/dev/vm-cargo.sh [--vm <n>] <worktree> [--fetch <path>]... -- <cargo args>` | any cargo command; `--fetch release/wafi-gateway` copies artifacts back to `~/wafi-work/verify/build-sea/bin/<name>/` |
| `scripts/dev/build-bin.sh <label> <worktree> <out>` | a release `wafi-gateway` of a worktree |
| `scripts/perf/micro/cg.sh <label> <worktree> <bench> "<group/fn>\|<iters>"...` | callgrind instructions per iteration of `tools/compare` benchmarks, portable path (as `scripts/perf/micro/callgrind-check.sh`) |
| `scripts/dev/daily.sh [part]...` | the [daily run](#the-daily-run) by hand, on VM 1: fuzzing, differential tests, instruction counts and the WAF detection regression of the newest pushed commit; report in `~/wafi-work/reports/daily/<date>/` |
| `scripts/dev/fetch-result.sh <vm> <stamp>` | collect a `scripts/dev/verify-vm.sh` result blob when run-command returned early (`WAFI_BENCH_STORAGE`) |

`build-bin.sh`, `cg.sh` and `daily.sh` take the VM from `BUILD_VM_N`.

The **label** names one gate run and its report directory. Each worktree keeps its own tree and target directory
on each VM (`/mnt/build/src-<name>`, `target-<name>`, where `<name>` is the
worktree's directory name without its `wt-` prefix, and `main` for the main
tree), so a worktree's builds stay warm and two trees never share
artifacts. Tar and rsync keep modification times, and a stale artifact once
made an A/B comparison compare a binary with itself
([engineering-lessons.md](engineering-lessons.md) §3, item 10).

## The gate

The gate is the check every change passes: `test suites crs e2e clippy
fmt`. Its steps are defined once, in `scripts/test/gate.sh`, and run in two
places:

- **GitHub Actions**, on every push to `dev` (and to `hotfix/*`
  branches), on pull requests to `dev`, and by hand on any branch
  (`workflow_dispatch`): `.github/workflows/ci.yml` runs `lint` (fmt,
  clippy), `test` in four jobs side by side (one per group of crates,
  below), `suites`, `crs` and `e2e`, plus the differential tests, a build
  of the benchmarks and the dependency policy
  (`deny`); its last job, `ci-ok`, passes only when all of them did
  ([releases.md](releases.md)). Each gate job runs
  `scripts/test/gate.sh <step>` on a 4-vCPU runner, caches its target
  directory (saved by runs on `dev` only), the test data (keyed by the
  fetch scripts) and the guard model (keyed by the file that pins it), and
  uploads its logs when it fails. The jobs build the release profile
  without thin LTO and with 16 code-generation units
  (`CARGO_PROFILE_RELEASE_LTO`, `..._CODEGEN_UNITS`): the same code at the
  same optimisation level, built much faster. The report is also in the
  job's summary page.
- **The build VM**, the fast check before a push: `scripts/dev/vm.sh
  <label> <worktree>` with no step runs the whole gate there through
  `scripts/dev/gates.sh`, which provisions the VM, keeps a target directory
  per worktree and the fetched data on the OS disk, and adds the
  `compare:` and `bench:` steps. Steps can also be named one by one.

Both exit 0 only when every step passed, and the report says the same on
its last line (`== done: 0 failed`). `scripts/test/gate.sh` also runs on any
machine with the tools (listed in its header): `OUT` names the report
directory (default `target/gate`), `TESTDATA` the data directory.

```mermaid
flowchart LR
    deps["deps: test data, guard model, reference programs"] --> test
    redis["Redis: plain, AUTH, ACL, TLS"] --> test
    test["test (strict)"] --> suites["suites"] --> crs["crs"] --> e2e["e2e"] --> clippy["clippy"] --> fmt["fmt"]
```

| Step | What runs |
| --- | --- |
| `test` | `cargo test --workspace --release --no-fail-fast --features wafi-core/test-hooks`, strict and with every dependency (below); then `shared_state` against the Redis server with a password, `wafi-common` and `wafi-modsec` unit tests at `WAFI_SIMD=portable`, and the classifier's reference test at each `WAFI_CLASSIFIER_ISA` (`portable`, `x86-64-v3`, `x86-64-v4`) |
| `test:<group>` | the same for one group of crates, as CI splits it: `base` (wafi-common, wafi-http-types, wafi-http, wafi-mem, wafi-classifier), `waf` (wafi-modsec, wafi-semantic, wafi-inspect, wafi-grammar, wafi-runtime), `core` (wafi-core, wafi-auth, wafi-llm, wafi-wasm) and `rest` (every other crate, so a new crate is never left out); the extra runs go with the group of their crate |
| `suites` | every crate's `tests/ext_*.rs` conformance runners, one cargo run per crate, with `--nocapture` so the report shows each suite's counts |
| `crs` | `scripts/test/crs-conformance.sh`: the OWASP CRS regression corpus, exact pass count |
| `e2e` | a release build of `wafi-gateway`, then `scripts/test/proxy-e2e.py`, `scripts/test/console-smoke.sh` (headless Chrome), `scripts/test/acme-pebble-check.sh` (Pebble in Docker) and `scripts/test/xdp.sh` (a network namespace, sudo) |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `fmt` | `cargo fmt --all --check` |
| `compare:<t1,t2>`, `bench:<name>:<filter>` | build VM only, not part of the default run: the named `tools/compare` tests, or one `tools/compare` benchmark |

**Strict mode.** A test that needs something from outside the repository
(test data, a model, a service, a program, a kernel module) asks for it
through `wafi_common::test_env`: `require("<VAR>")` returns the variable's
value, and `missing("<what>")` reports anything else that is absent.
Without `WAFI_TEST_STRICT` such a test prints `...: skipping` and passes,
so `cargo test` works on any machine. The gate sets `WAFI_TEST_STRICT=1`,
and then the same test fails with `<VAR> is not set (WAFI_TEST_STRICT)`:
a green gate means every test really ran.

**Dependencies.** Before `test` and `suites`, the gate makes sure of each
one (a step `deps` in the report, logs in `logs/deps.log`) and sets the
variables that name them:

| Variable | What | Where it comes from |
| --- | --- | --- |
| `WAFI_TEST_DATA` | the conformance suites | `scripts/test/testdata/fetch.sh` into `TESTDATA` (`/mnt/build/testdata` on the build VM; idempotent: a suite already at its pin is skipped) |
| `WAFI_TEST_UCD`, `WAFI_TEST_JSON_SCHEMA` | Unicode 18 test files, JSON-Schema-Test-Suite | the same, `ucd18/` and `json-schema-test-suite/validation/` |
| `WAFI_TEST_CORAZA` | Coraza's engine test profiles | `fetch.sh coraza`, dumped with Go |
| `CRS_DIR` | the CRS release the corpus tests use, with `crs-setup.conf` | `fetch.sh crs` |
| `WAFI_TEST_GUARD_MODEL` | the prompt-injection model, about 740 MB | `fetch.sh guard_model`, at the revision and SHA-256s `crates/wafi-llm/src/guard/injection_model.rs` pins (`wafi-gateway guard fetch-model` fetches the same) |
| `WAFI_PCRE_REF`, `WAFI_SSDEEP_REF` | libpcre2 and libfuzzy behind small programs, the references of the regex matcher and ssdeep | `scripts/test/testdata/pcre-ref.sh`, `ssdeep-ref.sh`, built each run |
| `WAFI_TEST_REDIS_*` | Redis plain, with a password, with an ACL user and over TLS | `scripts/test/redis-servers.sh`, started for the run on ports of its own (from 16400, by the report directory, or `REDIS_BASE_PORT`) and stopped at its end |

On the build VM, what was fetched is copied to `~/persist/testdata` on the
OS disk, so a deallocated VM gets it back from there. wafi-core's `test-hooks` feature
is on in `test` and `suites`: without it `ext_protocols.rs`,
`redis_limits.rs` and the RESP and DNS hook tests compile to nothing, and
a unit test says so (and fails under strict mode).

**Tools on the VM.** `scripts/dev/build-vm-provision.sh` installs what the
steps need besides Rust, all on the OS disk: Redis, libpcre2 and libfuzzy
headers, Docker (for Pebble), Node.js (the challenge solver test, V8 as
regex oracle), Go (the Coraza profiles), Google Chrome (the console test),
and the kernel `tls` module, loaded now and at boot (the kernel TLS tests). It checks each one
before installing, so it takes a second when all is there. build-vm-up.sh
runs it on a new VM, and gates.sh before every run (under a lock), so a VM
provisioned by an older version catches up. GitHub's runners have most of
it already; the workflows add libpcre2, Redis and the `tls` module.

**e2e** scripts listen on fixed ports, so only one gate runs them at a
time on the VM (a lock; the report says when it waited). They use the
release gateway of the gate's own target directory.

**The report** (`~/wafi-work/verify/<VM name>/<label>/report.txt`) has a
line per step and sub-step with its exit status and time, the test totals
(`N passed, N failed, N ignored (N test binaries)`), failing tests,
panics, errors and any line ending in `: skipping`, and each conformance
suite's counts. The full output of each is in `logs/<step>.log`.

### Before a commit: scripts/test/quick.sh

`scripts/test/quick.sh` is the quick check before a commit: `cargo fmt
--all --check`, then clippy and `cargo test --release` of the crates the
branch changes, measured from its merge base with `origin/dev`
(committed and uncommitted changes and untracked files). A change to the
workspace's `Cargo.toml` or `Cargo.lock` takes the whole workspace.

    scripts/test/quick.sh                  # on this machine
    scripts/test/quick.sh --vm             # clippy and tests on the build VM (vm-cargo.sh)
    scripts/test/quick.sh --dependants     # also the crates that depend on the changed ones
    scripts/test/quick.sh --base <ref>     # changed against another base

It is not strict: tests that need external data skip, and the gate runs them.

### On a VM reached only through run-command

`gates.sh` also runs on a VM reached only through run-command
(`scripts/dev/verify-vm.sh`): as root it installs the toolchain and
re-runs itself as `azureuser`, because some tests check file permissions,
which root passes.

## The rig pool

A rig is three Spot VMs in their own resource group
(`scripts/perf/proxies/up.sh`; rig n is `wafi-bench-sea<n>`, except rig 2,
which is `wafi-bench-sea`): proxy D4s_v5 at 10.0.0.n0, client D16s_v5 at
n1, backend D8s_v5 at n2. Every rig carries every engine (WaFi, nginx,
HAProxy, Envoy, Caddy, the WAF variants), so any rig runs any scenario
([evaluation.md](../benchmarks/evaluation.md)).

- Rigs are needed only while measuring, not while writing code, so
  everyone shares a few running rigs instead of each keeping one.
- `scripts/dev/rig-lease.sh acquire <owner> [minutes]` prints a rig number:
  a running free rig first, a deallocated one started only if none is.
  `renew`, `release`, `list`; `hold <rig> <owner>` leases one given rig
  (up.sh and setup.sh hold the rig they build). A lease lasts 60 minutes
  unless renewed. `acquire` hands out a started rig once all three machines
  answer, not only the proxy.
- `scripts/dev/rig-idle.sh`, from cron every 2 minutes, never deallocates a
  leased rig; deallocates a released one 5 minutes after its release; and
  one used without a lease once its three VMs have been quiet (load under
  0.3) for about 10 minutes and up for more than 10.
- `scripts/eval/parallel.sh` leases `NRIGS` rigs itself, renews them
  while it runs and releases them however it ends; `STOP=1` deallocates
  them at the end. Its rigs take the scenarios from one queue, so none
  stands idle while another has work queued; `DRY=1` shows the schedule
  without a rig ([evaluation.md](../benchmarks/evaluation.md), "Running it").
- `SMOKE=1` runs the rig scripts (`scripts/eval/all.sh`, `parallel.sh`,
  `scripts/perf/proxies/all.sh`) for seconds per scenario on one leased
  rig, to check they still work after a change to them or to the rigs
  ([scripts/README.md](../../scripts/README.md), "Smoke mode").
- `RIG=n scripts/perf/proxies/up.sh down` deletes a rig when the whole
  effort is over.

Cron on the development machine (`crontab -l`) runs copies of the idle
scripts kept in `$WAFI_CI_STATE` (`~/wafi-work/ci`; `vm-idle.sh` with the
`vm-select.sh` it sources), so a checkout, rebase or half-finished edit in
a working tree never changes what cron runs; copy a script there again
after changing it. `vm-idle.sh` runs once per build VM:

    */5 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/azadmin /home/azadmin/wafi-work/ci/vm-idle.sh
    */5 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/azadmin BUILD_VM_N=2 /home/azadmin/wafi-work/ci/vm-idle.sh
    */2 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/azadmin /home/azadmin/wafi-work/ci/rig-idle.sh

## The daily run

The gate (`scripts/dev/vm.sh`) checks a change before it is pushed and has
to finish in minutes. Some checks need far longer, or only find something
when they try new inputs every time, so they run once a day instead, on
what was pushed:

| Part | What it does | Fails when |
| --- | --- | --- |
| `fuzz` | every target of both cargo-fuzz workspaces (`fuzz/` and `crates/wafi-http/fuzz`, [fuzz/README.md](../../fuzz/README.md)) for a bounded time each, from the corpora of the days before | a target crashes, runs out of memory, leaks, or hangs (over 10 s on one input) |
| `compare` | `tools/compare`'s differential tests (WaFi's code against the crates it replaced, [tools/compare/README.md](../../tools/compare/README.md)) with all their optional data, strict (`WAFI_TEST_STRICT=1`: missing data fails a test instead of skipping it), 20 times the usual number of inputs, and the date as the random seed, so every day tries other inputs | a test fails, or they do not build |
| `callgrind` | `scripts/perf/micro/callgrind-check.sh`: instructions per iteration of key benchmarks, counted by valgrind, against the committed `tools/compare/benches/callgrind-baseline.tsv` | WaFi's side takes over 15% more instructions than the baseline (and more relative to the replaced crate too) |
| `waf` | `scripts/waf/regression.sh`: the WAF's detection and false-positive rates on wafi-datasets' validation slices (fetched and checked by `--fetch` into `~/persist/wafi-datasets-v2` on the VM) against `scripts/waf/baseline.json` ([evaluation.md](../benchmarks/evaluation.md)) | a rate moved beyond its tolerance |

They run in two places:

- **Every night on GitHub**: `.github/workflows/nightly.yml`, at 02:17
  UTC and on demand (`workflow_dispatch`, with the seconds per fuzz target
  as input). Each part is a job of its own on a 4-core runner, the fuzz
  targets split into shards (6 of `fuzz/`, 2 of `crates/wafi-http/fuzz`;
  a target's shard is a checksum of its name, so it keeps its shard and
  its corpus when targets are added), 10 minutes per target. The corpora
  and the downloaded data are kept in the Actions cache; a failing fuzz
  input is uploaded as the run's artifact `fuzz-failures-<workspace>-<shard>`.
  The workflow also runs the timing test of constant-time comparison
  (`ct_eq_timing`, which needs a machine to itself).
- **By hand on the build VM**: `scripts/dev/daily.sh`, the same parts with
  48 cores, so it fuzzes every target for 30 minutes at once. Use it to
  fuzz longer than the nightly run, to check a branch before it is pushed,
  or when GitHub's results need a second look.

```mermaid
sequenceDiagram
    participant you as development machine
    participant daily as daily.sh
    participant vm as build VM
    you->>daily: scripts/dev/daily.sh [part...]
    daily->>daily: fetch, check out origin/dev in ~/wafi-work/wt-daily
    daily->>vm: vm-ensure.sh (start), provisioning, guard model, datasets
    daily->>vm: rsync the tree to /mnt/build/src-daily
    daily->>vm: daily-vm.sh
    par in the background, nice 19
        vm->>vm: fuzz: every target at once, 30 min
    and one after another, nice 10
        vm->>vm: compare
        vm->>vm: callgrind
        vm->>vm: waf
    end
    vm-->>daily: status lines, logs, failing inputs
    daily->>you: ~/wafi-work/reports/daily/<date>/summary.txt
```

How `daily.sh` runs:

- **The code it tests.** It fetches `origin/dev` and checks it
  out (detached) in a worktree of its own, `~/wafi-work/wt-daily`, which no
  one edits; `DAILY_REF` names another commit or branch (a local branch
  needs no push). The scripts it runs on the VM come from that tree.
- **The VM.** It starts the build VM with `vm-ensure.sh`, runs the shared
  provisioning (`scripts/dev/build-vm-provision.sh`: among the rest
  valgrind, the nightly toolchain, cargo-fuzz), copies what is missing of the guard model (the
  prompt-injection classifier's files, from
  `~/models/deberta-v3-base-prompt-injection-v2` on the development
  machine to the VM's `~/persist/testdata/guard-model`, where the gate
  reads it too), and copies the tree to
  `/mnt/build/src-daily`. Its build directories are
  `/mnt/build/target-daily-*`, so nothing it builds meets a gate's
  artifacts.
- **Next to the gates.** It does not take one of `vm.sh`'s gate slots: the
  fuzzers run at the lowest priority (nice 19), the other parts at nice
  10, so a gate started meanwhile gets the cores first. It holds `vm.sh`'s
  lock of the tree `daily` (`$WAFI_CI_STATE/vm-tree-daily.lock`), so one
  daily run runs at a time; a second one exits at once.
- **Which VM.** VM 1, where the fuzz corpora are; `BUILD_VM_N=2` runs it on
  VM 2 (whose corpora then start empty).
- **Idle shutdown.** While it runs, `$WAFI_CI_STATE/active/daily.<pid>`
  (VM 1's state) marks it active, and `vm-idle.sh` does not deallocate the VM.
- **Corpora.** The fuzzers' corpora live on the VM's OS disk,
  `~/persist/fuzz-corpus/fuzz/` and `~/persist/fuzz-corpus/wafi-http/`
  (the tree's `corpus/` links there), because `/mnt` is wiped when the VM
  is deallocated. Each run starts from what the runs before found.
  A corpus only grows (an input that reached new code stays even when
  later inputs reach the same code), so `fuzz/run.sh` minimises it before
  fuzzing: libFuzzer's `-merge=1` (what `cargo fuzz cmin` runs) keeps only
  the inputs that reach code the others do not. It does that on Sundays
  (UTC) for every corpus, on other days for one past 64 MB
  (`CORPUS_MAX_MB`); `DAILY_FUZZ_CMIN=always|auto|never` overrides. The
  nightly workflow does the same with its cached corpora. The summary's
  fuzz line says how many corpora were minimised.
- **Hangs under load.** A fuzzer at nice 19 on a busy VM can take more
  than 10 seconds on an input that takes milliseconds alone. Every failing
  input is therefore run again alone; a hang that passes alone is listed
  but does not fail the run. Crashes, out-of-memory and leaks always fail
  it.
- **Duration.** About an hour (measured 2026-12-30, on a VM shared with
  other gates). The differential tests at 20 times the inputs are the
  longest part (about 45 minutes); the fuzz part (building both
  workspaces with AddressSanitizer, 5 to 15 minutes, then 30 minutes of
  fuzzing) runs beside them; the instruction counts take about 6 minutes
  and the WAF regression about 2.

The report goes to `~/wafi-work/reports/daily/<date>/` (a second run on
the same day adds the time to the name; `latest` links to the newest):

| File | Contents |
| --- | --- |
| `summary.txt` | the commit, the VM's tool versions, one line per part (`<part>: ok \| REGRESSION \| ERROR \| not available - <detail>`), and the result |
| `logs/` | each part's full output; `logs/fuzz/<workspace>/<target>/run.log` per fuzz target |
| `fuzz/<workspace>/<target>/<input>` | each failing input, with the output of running it again (`<input>.txt`); `fuzz/inputs.txt` lists them with the command that reproduces each |

A summary of a run with 60 seconds per fuzz target (2026-12-30; the
findings were real and were reported):

```text
WaFi daily run, 2026-12-30T14:10:59Z
tree: 1db54b1 at 1db54b1 Merge branch 'test/detect' into HEAD
tools: valgrind 3.22.0, 1.103.0-nightly (69d1f356e 2026-12-27), cargo-fuzz 0.13.2, node v24.24.0
fuzz:      REGRESSION - 1 failing input(s): fuzz/inspect_ir crash-f5ee3c1bbf76539e3809edad7723694d46a8dc29 (fails again alone: yes); saved in fuzz/ (fuzz/inputs.txt); 58 runs x 60 s, 11199323 inputs executed, corpora 231M
compare:   REGRESSION - 78 passed, 3 failed, 0 skipped (COMPARE_SCALE=20 COMPARE_SEED=20261230): command_lines_agree documents_agree_with_quick_xml edited_documents_agree
callgrind: ok - 24 benchmarks, tolerance 0.15; 3 faster than the baseline (callgrind-check.sh --update)
waf:       ok - result: within tolerance
result: REGRESSION
finished: 2026-12-30T15:08:47Z; report: /home/azadmin/wafi-work/reports/daily/2026-12-30-141059
```

`daily.sh` exits 0 when every part is ok, 1 when a part regressed or could
not run (`ERROR`, for example a build failure), and 2 when the run itself
failed (the VM did not start, a copy failed).

```sh
scripts/dev/daily.sh                                  # everything
DAILY_FUZZ_SECONDS=60 scripts/dev/daily.sh            # a quick run of everything
scripts/dev/daily.sh compare callgrind                # some parts
DAILY_REF=my-branch scripts/dev/daily.sh fuzz         # another commit
```

`DAILY_COMPARE_SCALE` (20) changes the differential tests' scale.

What to do with a finding, from either place:

- **A fuzz input**: reproduce it with
  `cd fuzz && cargo +nightly fuzz run <target> <input>`
  (`crates/wafi-http/fuzz` for the HTTP workspace). Find which side is
  wrong (a differential target's assertion can be the harness's mistake),
  fix it with a regression test in the crate, and add the input to the
  target's seeds (`fuzz/seeds/<target>/`, named for what it found).
- **A differential test**: rerun it with the seed and scale it printed,
  `cd tools/compare && COMPARE_SEED=<date> COMPARE_SCALE=20 cargo test --profile compare --test <file>`.
- **The instruction counts**: a regression is a change that made the code
  slower; a benchmark reported as faster than the baseline asks for
  `scripts/perf/micro/callgrind-check.sh --update` in a commit of its own.
- **The WAF regression**: see [evaluation.md](../benchmarks/evaluation.md)
  for reading its report and updating the baseline after an intended
  change.

## Profile-guided builds (PGO, BOLT)

`scripts/release/pgo.sh <out> [work dir]` builds wafi-gateway with
profile-guided optimisation, PGO: an instrumented build runs a training
workload, and the compiler then lays out the code by the profile it
recorded ([performance/tuning.md](../performance/tuning.md) §27: 8–26% less
user CPU per request on Intel, AMD and Cobalt, 2026-12-29). `BOLT=1` adds
BOLT, a post-link optimiser (`llvm-bolt` and `merge-fdata`: Ubuntu's
`bolt-20` package, named by `LLVM_BOLT` and `MERGE_FDATA`). Release
packages are built with PGO by default (`scripts/release/package-gateway.sh`;
`PGO=0` for a quick build that is not a release).

- It runs where the binary will run: the instrumented binary is trained by
  `scripts/release/pgo-train.sh` on that machine, so an aarch64 build trains
  on an Arm VM. `PGO_TARGET` names another target of the same
  architecture (the release's `x86_64-unknown-linux-musl`).
- Training needs the CRS regression corpus
  (`crates/wafi-modsec/test-rules/crs`, from `scripts/test/crs-conformance.sh`),
  `python3` with PyYAML, `curl` and `openssl`.
- Cost on the build VM: the instrumented build as long as a release build
  (3–7 minutes, by load), 1.5–2.5 minutes of training, the optimised build
  3 minutes; BOLT adds a release build and another training run.
- The profile belongs to one commit and one set of flags: a build from
  another tree warns "hash mismatch" or silently uses less of it. Retrain
  per release.
- `PGO_STATUS_DIR=<dir> pgo-train.sh <binary> <unused> <work>` records the
  status of each corpus request; the same directory for two builds must
  match line for line (an optimised build changes no verdict).
- Measuring A/B: `scripts/perf/profile/gw-cpu.sh` (native CPU per request, one
  CPU) and `scripts/perf/profile/gw-cg.sh` (callgrind instructions and cache
  misses per request) take any number of binaries and alternate them.

## Rules that came from using it

- Every build and gate runs on the build VM; people or agents working in
  parallel each get their own worktree, their own crates, their own build
  label, and lease a rig only to measure ([decisions.md](decisions.md),
  2026-12-27/28).
- Never stop processes by pattern on the shared machine: a `pgrep -f … |
  xargs kill` once ended another run's jobs on five rigs
  ([engineering-lessons.md](engineering-lessons.md) §3, item 13).
- Spot quota: the Quota API answers with a spurious 429 error; raise
  `lowPriorityCores` by support ticket
  (`az support in-subscription tickets create`), auto-approved within a
  minute. southeastasia holds 240 Spot vCPUs, and deallocated VMs still
  count against it: the two build VMs take 96, so four rigs (28 each) fit
  beside them, five just (236).
- A rig deallocated during its first boot (by rig-idle.sh, before up.sh
  held a lease) came back with empty SSH host keys and an empty
  `/etc/sudoers.d/90-cloud-init-users`: SSH refused, setup failed on
  `sudo`. Repair with run-command (`ssh-keygen -A`, restart ssh, rewrite
  the sudoers line), then run setup.sh again; setup.sh now fails when a
  machine's installer fails instead of exiting 0.
- Rigs are Spot with eviction policy **Deallocate** (since 2026-12-29). With
  Delete, an eviction removed rig 2's client with its disk and setup.
  Azure cannot change the policy of an existing VM, so older rig VMs keep
  Delete until recreated. `RIG=n up.sh` recreates only the missing
  machines; then start the rig and run setup.sh.
- up.sh and setup.sh release the hold they take when they exit; a hold left
  behind once blocked a rig for 90 minutes.
- profile.sh refuses to run without its binary. A missing binary once made
  it profile whatever build the rig still had.
- Under zsh, brace a host before `:` in scp/rsync targets (`"${P}:path"`):
  `$P:w` is a zsh modifier ([engineering-lessons.md](engineering-lessons.md)
  §3, item 10).
