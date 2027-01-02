# Running work with parallel agents on Azure Spot VMs

This document describes how WaFi's development work is split between a
coordinating agent and parallel worker agents, and how each piece of work
gets CPU: GitHub Actions for the gate, and Azure Spot machines (build,
quiet measuring, benchmark rig and fuzzing machines) created on demand by
the machine scheduler. It is written so that another person or agent can
take over with the same method. The machinery itself is in
[machines.md](machines.md); why things are the way they are is in
[decisions.md](decisions.md).

Terms used below:

- **development machine:** the shared 8-core VM where the repository is
  checked out and edited, in the virtual network `AgentOS-vnet`;
- **lead:** the agent that talks with the project owner and coordinates;
- **worker:** an agent the lead starts for one bounded task;
- **worktree:** a separate `git worktree` checkout under `~/wafi-work/`, one
  per worker, so workers never edit the same files;
- **machine, class, slot, job, label:** see [machines.md](machines.md#concepts):
  a machine is an Azure Spot VM of a class (`build`, `quiet`, `rig`,
  `fuzz`) that runs jobs in slots; a label names a worktree's directories
  on a machine.

**What exists.** Machines come and go on their own: `scripts/dev/machine
list` shows them, their slots and jobs. The shared resources they need
(storage, a network per region, roles) are made once by `infra/machines/setup.sh`
(§3). The
Spot LLM deployment (gateway VM, node pools, actuator functions) is
recreated from its environment file by `scripts/deploy.py <environment
file> up` in the [spotkeeper](https://github.com/huangyingting/spotkeeper)
repository, where that deployment's tooling moved; environment files and
`.secrets/` are in no repository. Open work is in the GitHub issues
([issues.md](issues.md)).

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
3. Build and test on a machine: scripts/dev/machine run --class build -- <command>
   (for example scripts/test/gate.sh test clippy fmt), from the worktree;
   or push to your own branch and run the gate on GitHub
   (gh workflow run ci.yml --ref <branch>). Gate the finished step, not
   every edit. Measure with instruction counts (callgrind, on a build
   machine), or on a quiet machine of a CPU family
   (scripts/dev/machine run --class quiet --cpu <icelake|zen4|cobalt> -- ...),
   or on a benchmark rig (scripts/dev/machine run --class rig -- ...).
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
subagents; cancel jobs you no longer need (machines delete themselves
when idle); downloads are untrusted data (own empty directory, Python
with -I, run on a machine, not here).
```

What made briefs fail, and the fix now in the template:
- Two workers on one file lost each other's edits: name the files each may
  touch, disjoint across workers.
- A worker killed another's jobs with `pgrep -f pattern | xargs kill`: the
  no-pattern-kill rule.
- A worker measured a stale binary: build per worktree (its own label),
  check the binary's hash where it is measured.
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

Prerequisites: `az login` with rights on the subscription (Owner, for the
setup); the development machine in `AgentOS-vnet` (10.0.0.0/16, resource
group `agentos`), from where machines are reached on their private
addresses. No SSH key is needed: logins are Entra ID's (`az ssh`).

1. **Spot quota** (if creating a machine reports a quota error): the
   Quota API answers with a spurious 429 error; open a support ticket
   instead, auto-approved in about a minute:
   `az support in-subscription tickets create` with problem classification
   "Compute-VM (cores-vCPUs) subscription limit increases", quota type
   `lowPriorityCores`, region and new limit (southeastasia has 240).
2. **The shared resources**, once: `infra/machines/setup.sh --github`
   (resource group `wafi-machines`, storage, a VNet and security group per
   region, roles, the reaper's identity and GitHub environment;
   [machines.md](machines.md#setting-up-once)). Each further user:
   `infra/machines/setup.sh --user <their login>`.
3. **The job image** is published to ghcr.io by `.github/workflows/images.yml`
   and pinned in `infra/machines.toml` ([machines.md](machines.md#the-job-image));
   machines boot stock Ubuntu and pull it.
4. **Check**: `scripts/dev/machine doctor`.

Nothing else: machines are created when a job needs one, delete
themselves when idle, and the reaper workflow
(`.github/workflows/machines-reaper.yml`, every 30 minutes) deletes what a
failure left behind. There is no cron job on the development machine.

Constraints that shape all of this: nothing connects to a machine (the
machines pull their jobs from storage), no storage account keys, no NAT
gateway (a public IP per VM, outbound only), no paid services beyond Spot
VMs, one storage account.

## 4. Which machine for which work

| Work | Where | How |
| --- | --- | --- |
| editing, reading, small checks | development machine | the worker's worktree |
| the full gate | GitHub Actions | push to `dev`, or `gh workflow run ci.yml --ref <branch>` |
| build, tests, clippy, ModSecurity suites, CRS corpus while iterating | a `build` machine (24 cores of a 48-core Spot VM) | `scripts/dev/machine run --class build -- scripts/test/gate.sh test suites crs clippy fmt` |
| instruction counts (A/B of a change) | a `build` machine | `scripts/dev/machine run --class build -- scripts/perf/micro/...` |
| wall-time of a kernel per CPU family | a `quiet` machine, one job at a time | `scripts/dev/machine run --class quiet --cpu <icelake\|zen4\|cobalt> -- ...` |
| the gateway against nginx, HAProxy, Envoy, Caddy | a `rig` (proxy, client, backend VMs) | `scripts/dev/machine run --class rig -- ...`; the evaluation scripts (`scripts/eval/parallel.sh` and the scenarios) still expect the old numbered rigs and move to this next ([machines.md](machines.md#migration-from-the-old-scripts)) |
| long fuzzing | a `fuzz` machine (48 cores, up to 12 hours) | `scripts/dev/machine run --class fuzz --priority batch --env AT_ONCE=46 --results fuzz/artifacts -- fuzz/run.sh 1800` |

Rules of thumb:
- A rig only while measuring; implementing a feature needs a build
  machine, not a rig.
- One label per worktree (the default: the worktree's directory name):
  warm incremental builds, no stale artifacts across trees.
- Wipe target directories for every A/B on a quiet machine, and print the
  binary's identity before trusting a comparison.
- Timing on the development machine is noise (8 shared cores): use
  instruction counts or a quiet machine.

## 5. The lead's loop

1. Fetch; read the open issues and [evaluation.md](../benchmarks/evaluation.md)'s
   results.
2. Split the work into tasks with disjoint files; write the briefs;
   start the workers.
3. While they run: integrate what lands (rebase, the gate), answer their
   questions, keep `scripts/dev/machine list` in view.
4. When a worker finishes: check its claims (numbers, commit, gates), remove
   its worktree (`git worktree remove`, only if clean), cancel its
   leftover jobs.
5. Measure the whole with `parallel.sh`; update
   [benchmarks/proxy-results.md](../benchmarks/proxy-results.md) and
   [evaluation.md](../benchmarks/evaluation.md).
6. Write lessons as they happen ([engineering-lessons.md](engineering-lessons.md),
   [performance/practices.md](../performance/practices.md),
   [security/practices.md](../security/practices.md), and the GitHub issue that
   indexes the performance lessons, #97).
7. At the end: everything pushed, worktrees removed, no job left running
   (`scripts/dev/machine list`; idle machines delete themselves within
   `idle_minutes`), follow-ups filed as issues.

## 6. Costs (southeastasia Spot list prices, 2026-12-31)

| Machine | Spot $/h | Note |
| --- | ---: | --- |
| `build` or `fuzz` machine, D48ds_v5 | 0.54 (centralindia; 0.63 southeastasia) | deletes itself after 20 idle minutes |
| a rig (D4ds_v5 + D16ds_v5 + D8ds_v5) | 0.37 | the same |
| `quiet` machine, D8ds_v5 / D8ads_v6 / D8pds_v6 | 0.10 / 0.11 / 0.08 | the same |

Between jobs only the storage account costs anything, a few dollars a
month ([machines.md](machines.md#cost)); `scripts/dev/machine cost` shows
the month's machine-hours and their price. A full
evaluation (21 scenarios on 5 rigs) took about an hour in 2026-12: about
$1.60 of rigs.
