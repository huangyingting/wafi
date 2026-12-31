# Build VMs and rigs: replaced by the machine scheduler

Until 2026-12-31 WaFi was built, gated and measured on two long-lived
Azure Spot **build VMs** and a pool of benchmark **rigs** (proxy, client
and backend VMs), driven by scripts on one development machine
(`scripts/dev/vm.sh`, `vm-cargo.sh`, `build-vm-up.sh`, `vm-idle.sh`,
`rig-lease.sh`, `rig-idle.sh`, `scripts/perf/proxies/up.sh` and others).
Those VMs were deleted, and one scheduler replaces the scripts:
**[machines.md](machines.md)** describes it, from the inventory of machine
classes to the image build, the supervisor on each machine and the
reaper. Machines are now created from an image when a job needs one and
delete themselves when idle; any agent or person with the Azure roles can
use them, from any machine in the VNet, through `scripts/dev/machine`.

The old scripts stay in the repository until each use has moved
([machines.md, migration](machines.md#migration-from-the-old-scripts));
they expect the deleted VMs and no longer work as they are. This
document's earlier, full description of them is in the repository's
history (`git show 81d1b32f:docs/development/build-and-rigs.md`).

## Choosing a VM

There is no fixed VM to choose any more. `scripts/dev/machine run --class
build -- <command>` allocates a slot on a `build` machine (half of a
48-core Spot VM), preferring the machine that already holds the
worktree's build output, and creates a machine when none is free
([machines.md, allocation](machines.md#leases-tickets-and-allocation)). The
gate itself runs on GitHub on every push to `dev`
([testing.md](testing.md)).

## The daily run

The gate ([testing.md](testing.md)) checks a change when it is pushed and
has to finish in minutes. Some checks need far longer, or only find something
when they try new inputs every time, so they run once a day instead, on
what was pushed:

| Part | What it does | Fails when |
| --- | --- | --- |
| `fuzz` | every target of both cargo-fuzz workspaces (`fuzz/` and `crates/wafi-http/fuzz`, [fuzz/README.md](../../fuzz/README.md)) for a bounded time each, from the corpora of the days before | a target crashes, runs out of memory, leaks, or hangs (over 10 s on one input) |
| `compare` | `tools/compare`'s differential tests (WaFi's code against the crates it replaced, [tools/compare/README.md](../../tools/compare/README.md)) with all their optional data, strict (`WAFI_TEST_STRICT=1`: missing data fails a test instead of skipping it), 20 times the usual number of inputs, and the date as the random seed, so every day tries other inputs | a test fails, or they do not build |
| `callgrind` | `scripts/perf/micro/callgrind-check.sh`: instructions per iteration of key benchmarks, counted by valgrind, against the committed `tools/compare/benches/callgrind-baseline.tsv` | WaFi's side takes over 15% more instructions than the baseline (and more relative to the replaced crate too) |
| `waf` | `scripts/waf/regression.sh`: the WAF's detection and false-positive rates on wafi-datasets' validation slices (fetched and checked by `--fetch`) against `scripts/waf/baseline.json` ([evaluation.md](../benchmarks/evaluation.md)) | a rate moved beyond its tolerance |

They run every night on GitHub, and by hand:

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
- **By hand on a machine**: `scripts/dev/daily.sh` ran the same parts on
  the old build VM with 48 cores (every fuzz target for 30 minutes at
  once). It has not moved to the machine scheduler yet; until it has, run
  a part on a `fuzz` or `build` machine with `scripts/dev/machine run`, for
  example every fuzz target for 30 minutes, 46 at once:
  `scripts/dev/machine run --class fuzz --priority batch --env AT_ONCE=46
  --results fuzz/artifacts -- fuzz/run.sh 1800`
  ([machines.md, migration](machines.md#migration-from-the-old-scripts)).

What to do with a finding:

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
- Cost on a 48-core build machine: the instrumented build as long as a
  release build (3–7 minutes, by load), 1.5–2.5 minutes of training, the optimised build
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

## Lessons from the old VMs that still hold

- Spot quota: the Quota API answers with a spurious 429 error; raise
  `lowPriorityCores` by support ticket
  (`az support in-subscription tickets create`), auto-approved within a
  minute. southeastasia holds 240 Spot vCPUs (`machines.toml` caps the
  classes well below that).
- Never stop processes by pattern on a shared machine: a `pgrep -f … |
  xargs kill` once ended another run's jobs on five rigs
  ([engineering-lessons.md](engineering-lessons.md) §3, item 13).
- Under zsh, brace a host before `:` in scp/rsync targets (`"${P}:path"`):
  `$P:w` is a zsh modifier ([engineering-lessons.md](engineering-lessons.md)
  §3, item 10).
- A benchmark script must refuse to run without the binary it was given:
  a missing binary once made a profile of whatever build a rig still had.
