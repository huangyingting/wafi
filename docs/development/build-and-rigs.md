# Building on the build VM, measuring on leased rigs

How WaFi is built, gated and measured since 2026-12-27. This is for anyone
(a developer, or one of several agents working in parallel) who needs to
run the full test gate or a benchmark. Two kinds of Azure Spot VM do the
work:

- a large **build VM** that starts on demand and stops when idle; it runs
  the builds, the test gate ([testing.md](testing.md#6-the-gate-ci-and-the-build-vm))
  and instruction counts;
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
        build["build VM build-sea, 10.0.0.5: Spot D48ds_v5"]
        subgraph rig["rig n: wafi-bench-sea n"]
            proxy["proxy 10.0.0.n0: D4s_v5"]
            client["client 10.0.0.n1: D16s_v5"]
            backend["backend 10.0.0.n2: D8s_v5"]
        end
    end
    dev -- "vm.sh: rsync and SSH" --> build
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
- On the 48-core build VM the full gates take about 13 minutes.
- Cost (southeastasia Spot prices, 2026-12): the build VM bills about
  $0.53/h and a rig about $0.31/h, only while running. Deallocated VMs
  still pay for disks and public IPs.

## The build VM

| | |
| --- | --- |
| name, resource group | `build-sea`, `wafi-build-sea` (southeastasia) |
| size | Spot `Standard_D48ds_v5`, eviction policy **Deallocate** |
| address | 10.0.0.5 on `AgentOS-vnet`/`default`; a public IP for outbound only, no inbound rules |
| disks | OS disk 256 GB: toolchain, `~/persist/testdata`; `/mnt`: fast temporary disk with the trees and target directories, wiped on deallocation |

- `scripts/dev/build-vm-up.sh` creates and provisions it: build packages,
  clang, valgrind, Rust with clippy, rustfmt and `wasm32-wasip1`, and the
  test data copied to `~/persist`. (The first build VM used the Delete
  eviction policy and lost everything to an eviction on 2026-12-28.)
- `scripts/dev/vm-ensure.sh` starts it if deallocated (about a minute),
  waits for SSH and restores `/mnt/build/testdata` from `~/persist`. It is
  serialised by a lock, so several callers may run it at once. When Spot
  capacity refuses the start it says so: build locally then.
- `scripts/dev/vm-idle.sh`, from cron every 5 minutes, deallocates it after
  20 idle minutes. Busy means a live caller (`$STATE/active/<label>.<pid>`
  with that process alive), activity within the last 20 minutes
  (`$STATE/last-active`) or a load average over 2 on the VM (someone
  working there by hand).

What runs there:

| Script | Use |
| --- | --- |
| `scripts/dev/vm.sh <label> <worktree> <step>...` | the gates of a worktree: steps `test`, `suites`, `crs`, `clippy`, `fmt`, `compare:<t1,t2>`, `bench:<name>:<filter>` (defined in `scripts/dev/gates.sh`); report in `~/wafi-work/verify/build-sea/<label>/report.txt`, logs beside it. At most `VM_SLOTS` (2) gates run at once and the rest wait (five at once took the VM to a load of 230 and made each gate three times as long); one gate at a time per worktree |
| `scripts/dev/vm-cargo.sh <worktree> [--fetch <path>]... -- <cargo args>` | any cargo command; `--fetch release/wafi-gateway` copies artifacts back to `~/wafi-work/verify/build-sea/bin/<name>/` |
| `scripts/dev/build-bin.sh <label> <worktree> <out>` | a release `wafi-gateway` of a worktree |
| `scripts/perf/micro/cg.sh <label> <worktree> <bench> "<group/fn>\|<iters>"...` | callgrind instructions per iteration of `tools/compare` benchmarks, portable path (as `scripts/perf/micro/callgrind-check.sh`) |
| `scripts/dev/fetch-result.sh <vm> <stamp>` | collect a `scripts/dev/verify-vm.sh` result blob when run-command returned early (`WAFI_BENCH_STORAGE`) |

The **label** names one gate run and its report directory. Each worktree keeps its own tree and target directory
on the VM (`/mnt/build/src-<name>`, `target-<name>`, where `<name>` is the
worktree's directory name without its `wt-` prefix, and `main` for the main
tree), so a worktree's builds stay warm and two trees never share
artifacts. Tar and rsync keep modification times, and a stale artifact once
made an A/B comparison compare a binary with itself
([engineering-lessons.md](engineering-lessons.md) §3, item 10).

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
- `RIG=n scripts/perf/proxies/up.sh down` deletes a rig when the whole
  effort is over.

Cron on the development machine:

    */5 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME <repo>/scripts/dev/vm-idle.sh
    */2 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME <repo>/scripts/dev/rig-idle.sh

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
  count against it.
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
