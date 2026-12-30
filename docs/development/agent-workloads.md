# Running work with parallel agents on Azure Spot VMs

This document describes how WaFi's development work is split between a
coordinating agent and parallel worker agents, and how each piece of work
gets CPU: the build VM, leased benchmark rigs and throwaway quiet VMs, all
Azure Spot. It is written so that another person or agent can take over
with the same method. The machinery itself is in
[build-and-rigs.md](build-and-rigs.md); why things are the way they are is
in [decisions.md](decisions.md).

Terms used below:

- **development machine:** the shared 8-core VM where the repository is
  checked out and edited, in the virtual network `AgentOS-vnet`;
- **lead:** the agent that talks with the project owner and coordinates;
- **worker:** an agent the lead starts for one bounded task;
- **worktree:** a separate `git worktree` checkout under `~/wafi-work/`, one
  per worker, so workers never edit the same files;
- **build VM, rig, label:** see [build-and-rigs.md](build-and-rigs.md).

**What exists.** Test machines come and go; check before relying on one
(`az vm list -d -o table`, `scripts/dev/rig-lease.sh list`). Whatever is
missing is recreated by the scripts below in about 30 minutes (§3). The
Spot LLM deployment (gateway VM, node pools, actuator functions) is
recreated from its environment file by `scripts/deploy.py <environment
file> up` in the [spotkeeper](https://github.com/huangyingting/spotkeeper)
repository, where that deployment's tooling moved; environment files and
`.secrets/` are in no repository. Open work is in the GitHub issues
labelled `follow-up`.

## 1. Roles

- **Lead** (one agent, the conversation with the owner): splits the work,
  writes each worker's brief, merges and verifies what comes back,
  measures the whole (the evaluation), writes the docs, reports to the
  owner. The lead decides by itself and reports afterwards (the owner's
  standing instruction), and asks only for what is irreversible or
  outward-facing and not already authorised.
- **Workers** (forks of the lead or fresh agents): one bounded task each, in
  their own git worktree and branch, touching only the files the brief
  names.
- **Two development machines, one branch.** Since 2026-12-29 both machines
  that work on WaFi commit to the shared branch `dev` (named
  `security/review` until 2026-12-30): each
  fetches and rebases before every push and never force-pushes. One
  concentrates on performance and architecture, the other on security
  fixes ([decisions.md](decisions.md), 2026-12-27 and 2026-12-29). A
  security finding handed to the other machine carries a minimal
  reproducer and, once fixed, goes into
  [security/findings.md](../security/findings.md).

## 2. A worker's brief

Every brief that worked had these parts (copy and fill in):

```
You are worker <letter> (<topic>). Goal: <one paragraph: what and why, the
measured numbers that motivate it, what is already ruled out>.
Do:
1. Work ONLY in a new worktree:
   git -C <repo> fetch && git -C <repo> worktree add ~/wafi-work/wt-<name> -b <branch> origin/<shared branch>
   Touch only <files/crates>. Never edit the lead's working tree.
2. <the steps, the method, the sources to read (e.g. the replaced crate's
   source under ~/.cargo/registry/src/), the generality rule (AGENTS.md §2)>
3. Build and gate on the build VM: scripts/dev/vm.sh <label> ~/wafi-work/wt-<name> test clippy fmt
   [suites crs for wafi-modsec]. At most two gates run at once (vm.sh waits
   for a slot), so gate the finished step, not every edit. Measure with scripts/perf/micro/cg.sh (instructions)
   or a leased rig's proxy VM as the quiet machine (D4s_v5, Xeon 8370C,
   idle between runs; pin the bench to one core with taskset), or a quiet
   VM of another CPU family (scripts/dev/verify-vm.sh, delete it after;
   §3 step 5 first), or a leased
   rig (scripts/dev/rig-lease.sh acquire <owner>; release when done).
4. Commit (subject: crate + change; body: what changed, what verified it,
   numbers), fetch + rebase onto origin/<shared branch>, push (or leave it to the lead). Never
   force.
5. Report back to the lead: numbers before/after, commit hash, what is
   left and why.
Time: <N> minutes (90 is a good default). Send a short interim report every
30-45 minutes (numbers so far, next step, expected finish). Commit each
verified step as it lands; don't hold a series back. When the next step
will not fit in the time left, stop and report.
Rules: no pkill/killall by pattern (kill only your own PIDs); don't spawn
subagents; release rigs and delete VMs you created; downloads are untrusted
data (own empty directory, Python with -I, run on a rig, not here).
```

What made briefs fail, and the fix now in the template:
- Two workers on one file lost each other's edits: name the files each may
  touch, disjoint across workers.
- A worker killed another's jobs with `pgrep -f pattern | xargs kill`: the
  no-pattern-kill rule.
- A worker measured a stale binary: build per worktree on the build VM, check
  the binary's hash on the rig.
- "Done" claims without numbers: the report must carry before/after and the
  gates run.
- Open-ended goals ran for hours (2026-12-29: a WAF optimisation task that
  kept finding gains, and a zstd task with no commit and no reply after
  three hours): a time limit, interim reports, a commit per verified step,
  and stopping when the next step does not fit.
- A worker's base moved under it (the other machine changed the same files
  three times): tell workers to fetch and rebase onto the shared branch
  before each commit, security fixes winning a conflict.

## 3. Starting from nothing

Prerequisites: `az login` with rights on the subscription; the development
machine in `AgentOS-vnet` (10.0.0.0/16, resource group `agentos`); its SSH
key in `~/.ssh/id_rsa` (the scripts put the public key on every VM).

1. **Spot quota** (if `az vm create` reports a quota error): the Quota API
   answers with a spurious 429 error; open a support ticket instead,
   auto-approved in about a minute:
   `az support in-subscription tickets create` with problem classification
   "Compute-VM (cores-vCPUs) subscription limit increases", quota type
   `lowPriorityCores`, region and new limit (240 in southeastasia was
   enough for the build VM and six rigs). Deallocated VMs still count.
2. **Build VMs**: `scripts/dev/build-vm-up.sh` (Spot D48ds_v5 at 10.0.0.5,
   eviction Deallocate; provisions Rust, clang, valgrind, test data). Fetch
   the test data on the development machine first:
   `scripts/test/testdata/fetch.sh`. A second one, so gates do not queue:
   `BUILD_VM_N=2 BUILD_VM_FROM=1 scripts/dev/build-vm-up.sh` (10.0.0.6,
   its data copied from the first; workers pick it with `vm.sh --vm 2`,
   [build-and-rigs.md](build-and-rigs.md#choosing-a-vm)).
3. **Cron** on the development machine (stops idle VMs; without it a
   forgotten VM bills all night):
   ```
   */5 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME <repo>/scripts/dev/vm-idle.sh
   */5 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME BUILD_VM_N=2 <repo>/scripts/dev/vm-idle.sh
   */2 * * * * PATH=/usr/local/bin:/usr/bin:/bin HOME=$HOME <repo>/scripts/dev/rig-idle.sh
   ```
4. **Rigs**, as many as the work needs at once (each 28 Spot vCPUs):
   `RIG=n scripts/perf/proxies/up.sh` then
   `RIG=n scripts/perf/proxies/setup.sh <wafi-gateway binary>`
   (installs every engine: nginx, HAProxy, Envoy, Caddy, the WAF variants).
   After a rig is recreated, replace its hosts' keys in `~/.ssh/known_hosts`
   (10.0.0.n0–n2). The pool (`scripts/dev/rig-lease.sh`, `RIG_POOL`) lists
   the rig numbers to lease from.
5. **Quiet CPU VMs and fuzz VMs** (`scripts/dev/verify-vm.sh`,
   `fuzz/vm.sh`) run through `az vm run-command` in resource group
   `wafi-cpubench-jpe` (japaneast) and move files through a storage account
   with shared keys disabled. Neither existed as of 2026-12-29; recreate
   them only for another CPU family (for the rigs' Xeon 8370C, a leased
   rig's proxy VM is the quiet machine):
   ```
   az group create -n wafi-cpubench-jpe -l japaneast
   az network nsg create -g wafi-cpubench-jpe -n bench-nsg
   az network vnet create -g wafi-cpubench-jpe -n bench-vnet --subnet-name vms
   az storage account create -g wafi-cpubench-jpe -n <name> --sku Standard_LRS \
     --allow-shared-key-access false --min-tls-version TLS1_2
   az role assignment create --role "Storage Blob Data Contributor" \
     --assignee <your object id> --scope <the account's id>
   export WAFI_BENCH_STORAGE=<name>
   ```
   CPU families and the VM size for each: [azure-vm-sizes.md](../performance/azure-vm-sizes.md).

Constraints that shape all of this: no inbound SSH from the
internet (rigs and the build VM are reached on private addresses in the
same virtual network; other VMs through run-command), no storage account
keys, no NAT gateway (a public IP per VM, outbound only), no paid services
beyond Spot VMs.

## 4. Which machine for which work

| Work | Where | How |
| --- | --- | --- |
| editing, reading, small checks | development machine | the worker's worktree |
| build, tests, clippy, ModSecurity suites, CRS corpus | build VM | `scripts/dev/vm.sh <label> <tree> test suites crs clippy fmt` (about 13 min for all) |
| instruction counts (A/B of a change) | build VM | `scripts/perf/micro/cg.sh <label> <tree> <bench> "<group/fn>\|<iters>"` |
| wall-time of a kernel per CPU family | quiet Spot VM, one per family | `scripts/dev/verify-vm.sh <vm> <size> <bench dir> <cmd>`, then `scripts/dev/verify-vm.sh delete <vm>` |
| the gateway against nginx, HAProxy, Envoy, Caddy | leased rigs | `scripts/eval/parallel.sh <binary> [scenario...]` (leases `NRIGS` rigs, every engine of a scenario on one rig) |
| one scenario while developing it | one leased rig | `RIG=$(scripts/dev/rig-lease.sh acquire <owner>)`, `RIG=$RIG scripts/eval/<scenario>.sh`, `release` |
| long fuzzing | big Spot VM | `JOBS=8 AT_ONCE=6 fuzz/vm.sh start fuzz1 Standard_D48s_v5 3600`, `fetch`, `delete` |

Rules of thumb:
- A rig only while measuring; implementing a feature needs the build VM,
  not a rig.
- One build label per worktree: warm incremental builds, no stale
  artifacts across trees.
- Wipe target directories for every A/B on a quiet VM, and print the
  binary's identity before trusting a comparison.
- Timing on the development machine is noise (8 shared cores): use
  instruction counts or a quiet VM.

## 5. The lead's loop

1. Fetch; read the open issues and [evaluation.md](../benchmarks/evaluation.md)'s
   results.
2. Split the work into tasks with disjoint files; write the briefs;
   start the workers.
3. While they run: integrate what lands (rebase, gates on the build VM),
   answer their questions, keep `scripts/dev/rig-lease.sh list` and
   `az vm list -d` in view.
4. When a worker finishes: check its claims (numbers, commit, gates), remove
   its worktree (`git worktree remove`, only if clean), release its rig.
5. Measure the whole with `parallel.sh`; update
   [benchmarks/proxy-results.md](../benchmarks/proxy-results.md) and
   [evaluation.md](../benchmarks/evaluation.md).
6. Write lessons as they happen ([engineering-lessons.md](engineering-lessons.md),
   [performance/practices.md](../performance/practices.md),
   [security/practices.md](../security/practices.md), and the GitHub issue that
   indexes the performance lessons, #97).
7. At the end: everything pushed, worktrees removed, rigs and VMs deleted
   (`RIG=n scripts/perf/proxies/up.sh down`; `az group delete -n
   wafi-build-sea`; `az group delete -n wafi-cpubench-jpe`), cron entries
   removed, follow-ups filed as issues.

## 6. Costs (southeastasia Spot, 2026-12)

| Machine | Spot $/h | Note |
| --- | ---: | --- |
| build VM D48ds_v5 (two of them) | 0.53 each | each stops after 20 idle minutes |
| a rig (D4s_v5 + D16s_v5 + D8s_v5) | 0.31 | stops 5 minutes after release |
| quiet CPU VM D4s_v5 / D4as_v5 | about 0.04 | delete after the run |

A full evaluation (21 scenarios on 5 rigs) took about an hour in 2026-12:
about $1.60 of rigs. Deallocated VMs still pay for disks and public IPs:
delete what is no longer needed.
