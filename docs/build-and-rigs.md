# Building on the build VM, measuring on leased rigs

How all work is built, gated and measured since 2026-12-27: a large Spot
build VM that starts on demand and stops when idle, and a pool of
three-VM proxy rigs that workers lease while they measure. The scripts are
in `scripts/ci/`; their state (leases, activity marks, logs) lives outside
the repository in `$WAFI_CI_STATE` (default `~/wafi-work/ci`).

## Why

- The development machine has 8 cores and is shared: a full gate run took
  1–1.5 h there and its timings are noisy.
- Public SSH is closed by governance, and `az vm run-command` returns early
  on long scripts and re-uploads the tree every run. A VM in the
  development machine's own VNet (`AgentOS-vnet`, 10.0.0.0/16) is reached by
  SSH and rsync on its private address: incremental copies, live output.
- On the 48-core build VM the full gates take about 13 minutes.
- Cost: the build VM bills about $0.53/h and a rig about $0.31/h on Spot,
  only while running. Deallocated VMs still pay for disks and public IPs.

## The build VM

| | |
| --- | --- |
| name, resource group | `build-sea`, `wafi-build-sea` (southeastasia) |
| size | Spot `Standard_D48ds_v5`, eviction policy **Deallocate** |
| address | 10.0.0.5 on `AgentOS-vnet`/`default`; a public IP for outbound only, no inbound rules |
| disks | OS disk 256 GB: toolchain, `~/persist/testdata`; `/mnt`: fast temporary disk with the trees and target directories, wiped on deallocation |

- `scripts/ci/build-vm-up.sh` creates and provisions it: build packages,
  clang, valgrind, Rust with clippy, rustfmt and `wasm32-wasip1`, and the
  test data copied to `~/persist`. The first build VM used the Delete
  eviction policy and lost everything to an eviction on 2026-12-28.
- `scripts/ci/vm-ensure.sh` starts it if deallocated (about a minute),
  waits for SSH and restores `/mnt/build/testdata` from `~/persist`. It is
  serialised by a lock, so workers may call it at once. When Spot capacity
  refuses the start it says so: build locally then.
- `scripts/ci/vm-idle.sh`, from cron every 5 minutes, deallocates it after
  20 idle minutes. Busy means a live caller (`$STATE/active/<label>.<pid>`
  with that process alive), activity within the last 20 minutes
  (`$STATE/last-active`) or a load average over 2 on the VM (someone
  working there by hand).

What runs there:

| Script | Use |
| --- | --- |
| `scripts/ci/vm.sh <label> <worktree> <step>...` | the gates of a worktree: steps `test`, `suites`, `crs`, `clippy`, `fmt`, `compare:<t1,t2>`, `bench:<name>:<filter>` (`scripts/ci/gates.sh`); report in `~/wafi-work/verify/build-sea/<label>/report.txt`, logs beside it; at most `VM_SLOTS` (2) run at once, the rest wait (five at once took the VM to load 230 and each gate three times as long) |
| `scripts/ci/vm-cargo.sh <worktree> [--fetch <path>]... -- <cargo args>` | any cargo command; `--fetch release/wafi-gateway` copies artifacts back to `~/wafi-work/verify/build-sea/bin/<name>/` |
| `scripts/ci/build-bin.sh <label> <worktree> <out>` | a release `wafi-gateway` of a worktree |
| `scripts/ci/cg.sh <label> <worktree> <bench> "<group/fn>\|<iters>"...` | callgrind instructions per iteration of `tools/compare` benchmarks, portable path (as `scripts/bench/callgrind-check.sh`) |
| `scripts/ci/fetch-result.sh <vm> <stamp>` | collect a `scripts/bench/verify-vm.sh` result blob when run-command returned early (`WAFI_BENCH_STORAGE`) |

- Each worktree keeps its own tree and target directory on the VM
  (`/mnt/build/src-<name>`, `target-<name>`; `wt-mem` is `mem`, the main
  tree `main`): a worker's builds stay warm and two trees never share
  artifacts (tar and rsync keep mtimes; a stale artifact once made an A/B
  compare a binary with itself, see engineering-lessons.md §3).
- `gates.sh` also runs on a run-command VM (`scripts/bench/verify-vm.sh`):
  as root it installs the toolchain and re-runs itself as `azureuser`,
  because some tests check file permissions, which root passes.

## The rig pool

A rig is three Spot VMs in their own resource group
(`scripts/bench/proxies/up.sh`; rig n is `wafi-bench-sea<n>`, rig 2
`wafi-bench-sea`): proxy D4s_v5 at 10.0.0.n0, client D16s_v5 at n1, backend
D8s_v5 at n2. Every rig carries every engine (WaFi, nginx, HAProxy, Envoy,
Caddy, the WAF variants), so any rig runs any scenario.

- Rigs are needed only while measuring, not while writing code: workers
  share a few running rigs instead of each keeping one.
- `scripts/ci/rig-lease.sh acquire <owner> [minutes]` prints a rig number:
  a running free rig first, a deallocated one started only if none is.
  `renew`, `release`, `list`; `hold <rig> <owner>` leases one given rig
  (up.sh and setup.sh hold the rig they build). A lease lasts 60 minutes
  unless renewed.
- `scripts/ci/rig-idle.sh`, from cron every 2 minutes, never deallocates a
  leased rig; deallocates a released one 5 minutes after its release; and
  one used without a lease once its three VMs have been quiet (load under
  0.3) for about 10 minutes and up for more than 10.
- `scripts/bench/eval/parallel.sh` leases `NRIGS` rigs itself, renews them
  while it runs and releases them however it ends; `STOP=1` deallocates
  them at the end. Its rigs take the scenarios from one queue, so none
  stands idle while another has work queued; `DRY=1` shows the schedule
  without a rig (docs/evaluation.md, "Running it").
- `RIG=n scripts/bench/proxies/up.sh down` deletes a rig when the whole
  effort is over.

Cron (the development machine):

    */5 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME <repo>/scripts/ci/vm-idle.sh
    */2 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME <repo>/scripts/ci/rig-idle.sh

## Profile-guided builds (PGO, BOLT)

`scripts/build/pgo.sh <out> [work dir]` builds wafi-gateway with
profile-guided optimisation (performance-tuning.md §27: 8–26% less user CPU
per request on Intel, AMD and Cobalt); `BOLT=1` adds BOLT (`llvm-bolt`,
`merge-fdata`: Ubuntu's `bolt-20` package, named by `LLVM_BOLT` and
`MERGE_FDATA`). Release packages are built with PGO by default (`scripts/package-gateway.sh`; `PGO=0` for a quick build that is not a release).

- It runs where the binary will run: the instrumented binary is trained by
  `scripts/build/pgo-train.sh` on that machine, so an aarch64 build trains
  on an Arm VM. `PGO_TARGET` names another target of the same
  architecture (the release's `x86_64-unknown-linux-musl`).
- Training needs the CRS regression corpus
  (`crates/wafi-modsec/test-rules/crs`, from `scripts/crs-conformance.sh`),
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
- Measuring A/B: `scripts/profile/gw-cpu.sh` (native CPU per request, one
  CPU) and `scripts/profile/gw-cg.sh` (callgrind instructions and cache
  misses per request) take any number of binaries and alternate them.

## Rules that came from using it

- Every worker builds on the build VM; parallel workers get their own
  worktree, their own crates, their own build label and lease a rig only to
  measure (decisions.md, 2026-12-27/28).
- Never stop processes by pattern on the shared machine: a `pgrep -f … |
  xargs kill` once ended another run's jobs on five rigs
  (engineering-lessons.md §3, item 13).
- Spot quota: the Quota API answers a fake 429; raise `lowPriorityCores` by
  support ticket (`az support in-subscription tickets create`), auto-approved
  within a minute. southeastasia holds 240 Spot vCPUs, and deallocated VMs
  still count against it.
- A rig deallocated during its first boot (by rig-idle.sh, before up.sh
  held a lease) came back with empty SSH host keys and an empty
  `/etc/sudoers.d/90-cloud-init-users`: SSH refused, setup failed on
  `sudo`. Repair with run-command (`ssh-keygen -A`, restart ssh, rewrite
  the sudoers line), then setup.sh again; setup.sh now fails when a
  machine's installer fails instead of exiting 0.
- Rigs are Spot with eviction policy **Deallocate** (since 2026-12-29). With
  Delete, an eviction removed rig 2's client with its disk and setup.
  Azure cannot change the policy of an existing VM, so older rig VMs keep
  Delete until recreated. `RIG=n up.sh` recreates only the missing
  machines; then start the rig and run setup.sh.
- `rig-lease.sh acquire` hands out a started rig once all three machines
  answer, not only the proxy. up.sh and setup.sh release the hold they
  take when they exit; a hold left behind once blocked a rig for 90
  minutes.
- profile.sh refuses to run without its binary. A missing binary once made
  it profile whatever build the rig still had.
- Under zsh, brace a host before `:` in scp/rsync targets (`"${P}:path"`):
  `$P:w` is a zsh modifier (engineering-lessons.md §3, item 10).
