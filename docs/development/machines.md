# Machines: one scheduler for build, measurement and fuzzing machines

WaFi's tests and builds run in two places. **GitHub Actions** runs the
gate on every push to `dev`, the nightly checks and the releases
([releases.md](releases.md), [testing.md](testing.md)); any agent or
person can use it from anywhere. **Our own Azure Spot machines** are for
the work GitHub's 4-vCPU runners cannot do well: building and testing a
large change fast on 48 cores, measuring performance on a quiet machine of
a known CPU family, running a benchmark rig (proxy, client and backend on
separate VMs), and fuzzing for hours.

This document is the design of the one tool that manages those machines,
`scripts/dev/machine`. It replaces the earlier scripts (`vm.sh`,
`vm-cargo.sh`, `vm-ensure.sh`, `vm-idle.sh`, `rig-lease.sh`, `rig-idle.sh`,
`verify-vm.sh`, `fuzz/vm.sh`, `perf/xdp/rig.sh`), which each had their own
arguments, state and idle rules, kept their leases in files on one
development machine, and could only be used by an agent on that machine
with one person's login and SSH key.

Contents:

- [Two tiers: who can use what](#two-tiers-who-can-use-what)
- [Concepts](#concepts)
- [Architecture](#architecture)
- [The inventory: infra/machines.toml](#the-inventory-inframachinestoml)
- [Storage layout](#storage-layout)
- [Leases, tickets and allocation](#leases-tickets-and-allocation)
- [Jobs](#jobs)
- [Machine lifecycle](#machine-lifecycle)
- [Build caches](#build-caches)
- [Security and permissions](#security-and-permissions)
- [Failures and what happens](#failures-and-what-happens)
- [Cost](#cost)
- [Command reference: the contract for agents](#command-reference-the-contract-for-agents)
- [Migration from the old scripts](#migration-from-the-old-scripts)

## Two tiers: who can use what

| Tier | Who | Needs | Use it for |
| --- | --- | --- | --- |
| **A: GitHub** | any agent or person, anywhere | push access to the repository and `gh` | the full gate: push to `dev`, or run `gh workflow run ci.yml --ref <branch>` on a branch of your own; the nightly checks by hand (`gh workflow run nightly.yml --ref <branch>`) |
| **B: machines** | agents and people on a machine inside the `AgentOS-vnet` network, with an Azure login (`az login`) and the roles listed under [permissions](#security-and-permissions) | `scripts/dev/machine doctor` passes | fast iteration on big changes, performance measurement, benchmark rigs, long fuzzing |

Tier A is the default. Tier B is optional: when it is unavailable (no
access, no Spot capacity), `machine run --class build` says so and points
to tier A; a gate run falls back to GitHub by itself (`--fallback github`).

## Concepts

- **Class**: a kind of machine with one purpose (`build`, `quiet`, `rig`,
  `fuzz`), its VM sizes, how many may exist and how many jobs it runs at
  once. Defined in [the inventory](#the-inventory-inframachinestoml).
- **Machine**: one Azure Spot VM of a class, or for `rig` a group of VMs
  (proxy, client, backend) handled as one machine. Machines are created
  from an image when needed and deleted when idle; nothing persists between
  uses but the caches in storage.
- **Slot**: a share of a machine that runs one job: a fixed number of CPU
  cores and memory, enforced with a cgroup. A `build` machine of 48 cores
  has 2 slots of 24 cores; `quiet`, `rig` and `fuzz` machines have 1.
- **Job**: one command run in one slot, with a job id. It is submitted, runs
  on the machine under the machine's supervisor, and leaves its log and
  results in storage, where any agent can read them, even after the
  machine is gone.
- **Lease**: who holds a slot right now. An Azure Blob lease on the slot's
  blob, held and renewed by the **machine's supervisor** for the job it
  runs, not by the agent that submitted the job: an agent that disconnects
  does not free a slot that is still busy.
- **Ticket**: a waiting request. When no slot is free, the requester writes
  a ticket; tickets are served by priority, then in order of arrival.

## Architecture

```mermaid
flowchart LR
    subgraph agent["agent or person (inside the VNet)"]
        cli["scripts/dev/machine"]
    end
    subgraph storage["storage account (Entra auth only)"]
        leases["slots/: one blob per slot, leased"]
        tickets["tickets/: waiting requests"]
        jobs["jobs/: spec, status, log, results"]
        cache["cache/: dependency bundles"]
    end
    subgraph azure["Azure (resource group wafi-machines)"]
        gallery["image gallery: one image per class"]
        vm1["build VM (Spot)"]
        vmq["quiet VM (Spot)"]
        rig["rig: proxy, client, backend VMs"]
    end
    subgraph gh["GitHub Actions"]
        reaper["machines-reaper.yml (schedule, OIDC)"]
    end
    cli -- "allocate: read leases and tickets" --> leases
    cli -- "create from image when no machine is free" --> gallery
    gallery --> vm1
    cli -- "az ssh vm (Entra login): sync the tree, start the job" --> vm1
    vm1 -- "supervisor: holds the slot lease, writes log and status" --> jobs
    vm1 -- "dependency bundle: download, upload" --> cache
    cli -- "status, logs, fetch" --> jobs
    vm1 -- "idle: deletes itself" --> azure
    reaper -- "deletes machines whose leases expired long ago, and orphans" --> azure
```

The agent's CLI talks to three things: the storage account (leases,
tickets, job records), Azure (to create a machine from its image, and to
look up machines), and the machine itself over SSH with an Entra login
(to copy the source tree and start the job). On the machine, a small
supervisor (a systemd service installed in the image) runs jobs, holds
their slot leases, writes logs and status to storage, watches for Spot
eviction notices, and deletes the machine when it has been idle.

## The inventory: infra/machines.toml

Every class, size and limit is in one file in the repository, read by the
CLI, the image build and the reaper:

```toml
[defaults]
subscription = "b99b5b7c-8c21-4203-863a-84cce54de7c0"
location = "southeastasia"
resource_group = "wafi-machines"        # machines, images, storage
vnet = "/subscriptions/.../resourceGroups/agentos/providers/Microsoft.Network/virtualNetworks/AgentOS-vnet"
subnet = "default"
storage_account = "wafimachines"         # Entra auth only, no keys
gallery = "wafi_machines"
idle_minutes = 20                        # a machine with no job for this long deletes itself
lease_seconds = 60                       # slot lease length; renewed every 20 s

[class.build]
sizes = ["Standard_D48ds_v5", "Standard_D48as_v5", "Standard_D32ds_v5"]   # tried in order (Spot capacity)
max = 2
slots = 2                                # cores and memory split evenly
image = "build"
disk = "ephemeral"                       # OS on the VM's local SSD; builds on the local temp disk

[class.quiet]
sizes_by_cpu = { icelake = "Standard_D8s_v5", zen4 = "Standard_D8as_v6", cobalt = "Standard_D8ps_v6" }
max = 3
slots = 1                                # exclusive: nothing else runs on a measuring machine
image = "build"

[class.rig]
max = 2
slots = 1
roles = { proxy = "Standard_D4s_v5", client = "Standard_D16s_v5", backend = "Standard_D8s_v5" }
image = "rig"

[class.fuzz]
sizes = ["Standard_D48ds_v5", "Standard_D48as_v5"]
max = 1
slots = 1
image = "build"
max_hours = 12
```

## Storage layout

One storage account, `wafimachines`, in `wafi-machines`, with shared-key
access **disabled** (the tenant's policy forbids account keys): every
reader and writer uses its Entra identity (`az ... --auth-mode login`) or a
user-delegation SAS. Containers:

| Container / blob | What | Written by | Kept |
| --- | --- | --- | --- |
| `slots/<machine>/<n>` | one empty blob per slot; its **lease** is the slot's lock; metadata: `job`, `owner`, `label`, `since` | the machine's supervisor | while the machine exists |
| `machines/<machine>` | the machine record: class, size, VM ids, private IP, state (`creating`, `ready`, `draining`, `evicted`, `deleting`), last job end, the worktree labels whose build output it holds | CLI on create, supervisor afterwards | deleted with the machine |
| `tickets/<class>/<priority>-<timestamp>-<id>` | a waiting request: owner, label, slots wanted, deadline; **leased** by the waiting CLI, so an abandoned ticket expires | the waiting CLI | until served or expired |
| `jobs/<job-id>/spec.json` | the job: class, label, command, environment, source commit, owner, priority, timeout | CLI on submit | 30 days |
| `jobs/<job-id>/status.json` | `queued`, `starting`, `running`, `succeeded`, `failed`, `cancelled`, `evicted`, with times, exit code and machine | supervisor | 30 days |
| `jobs/<job-id>/log` | the job's output, appended as it runs (append blob) | supervisor | 30 days |
| `jobs/<job-id>/results.tar.zst` | the directories the job named as results (`report.txt`, `logs/`, a built binary) | supervisor | 30 days |
| `cache/deps/<key>.tar.zst` | a dependency bundle (see [build caches](#build-caches)) | supervisor | 14 days after last use |

A lifecycle rule in the account deletes `jobs/` after 30 days and `cache/`
blobs not read for 14 days.

## Leases, tickets and allocation

A slot is free when its blob has no lease. The supervisor takes the lease
when it starts a job (60 seconds, renewed every 20) and releases it when
the job ends. If the machine dies, the lease runs out within a minute and
the slot reads as free; the machine record then shows it gone.

**Allocation** (`machine run` and `machine submit`), a pure function of the
inventory, the machine records, the slot leases and the tickets, with unit
tests on a fake backend:

```mermaid
flowchart TD
    req["request: class, slots, label (worktree), priority, owner"] --> cap{"owner already holds its maximum<br/>of concurrent jobs?"}
    cap -- yes --> wait
    cap -- no --> head{"any older or higher-priority ticket<br/>waiting for this class?"}
    head -- yes --> wait["write or renew a ticket; wait (poll 10 s)"]
    head -- no --> warm{"a ready machine with a free slot<br/>that already holds this label's build output?"}
    warm -- yes --> take["submit the job there"]
    warm -- no --> free{"any ready machine with a free slot?"}
    free -- yes --> take
    free -- no --> room{"fewer machines of the class than max,<br/>and quota left?"}
    room -- yes --> create["create a machine from the class image<br/>(sizes tried in order); submit when ready"]
    room -- no --> wait
    wait --> head
```

Priorities, highest first: `gate` (a check before pushing), `interactive`
(someone waiting at the terminal), `measure`, `batch` (fuzzing, long
runs). Within a priority, the oldest ticket goes first. Each owner may hold
at most 2 jobs at once (configurable), so one agent cannot take every slot.
A ticket is leased by the waiting CLI; a waiter that gives up or dies stops
renewing, and its ticket is ignored after the lease runs out and removed
by the next allocator that sees it.

Two allocators can race for the same free slot. The race is decided by the
lease: whoever's supervisor takes the slot's lease first wins; the other
submit sees the slot leased and goes back to allocation.

## Jobs

```mermaid
sequenceDiagram
    participant A as agent (machine CLI)
    participant S as storage
    participant M as machine (supervisor)
    A->>S: jobs/ID/spec.json (queued)
    A->>A: allocate a slot (above)
    A->>M: az ssh vm: rsync the worktree to /mnt/src/LABEL
    A->>M: ask the supervisor to start job ID in slot n
    M->>S: lease slots/<machine>/N, status running
    M->>S: download the dependency bundle if the target is cold
    loop every 20 s
        M->>S: renew the lease, append the log
    end
    M->>S: results.tar.zst, status succeeded or failed (exit code)
    M->>S: upload a new dependency bundle if Cargo.lock changed
    M->>S: release the lease
    A->>S: machine logs -f / machine fetch ID
```

- The job runs as a transient systemd unit (`systemd-run --scope`) with the
  slot's CPU and memory limits, `CARGO_BUILD_JOBS` set to the slot's cores,
  and `CARGO_TARGET_DIR=/mnt/target/<label>`. The command is any command of
  the repository, typically `scripts/test/gate.sh`, `fuzz/run.sh`, a
  benchmark script.
- `machine run` is `submit` followed by `logs -f`; pressing Ctrl-C detaches
  (the job goes on) unless `--cancel-on-exit` is given. `machine fetch <id>`
  downloads the results into `~/wafi-work/machines/<id>/`.
- A job has a timeout from the class (`max_hours`) or `--timeout`; the
  supervisor stops it after that and marks it `failed: timeout`.

## Machine lifecycle

```mermaid
stateDiagram-v2
    [*] --> creating: no free slot and room in the class
    creating --> ready: image booted, supervisor registered
    ready --> ready: jobs come and go
    ready --> deleting: no job for idle_minutes (the supervisor deletes its own VM)
    ready --> evicted: Spot eviction notice (30 s)
    evicted --> [*]: Azure deletes the VM
    deleting --> [*]
```

- **Created from an image** in the class's image (`build` or `rig`) in the
  gallery, as a Spot VM with eviction policy **Delete**, an **ephemeral OS
  disk** on the VM's local SSD (no managed disk to pay for), and a NIC and
  public IP whose delete option is set, so deleting the VM deletes them. The
  public IP has no inbound rule (the network security group allows nothing
  in); it only gives the VM outbound internet (apt, crates.io, GitHub).
  Creating a machine takes a few minutes.
- **The image** holds what every job needs: build packages, Rust (stable,
  with clippy, rustfmt, wasm32-wasip1, llvm-tools, cargo-nextest,
  cargo-llvm-cov, cargo-fuzz and nightly), Go, Node.js, Chrome, Docker,
  valgrind, Redis, the supervisor, and the test data that changes rarely.
  `machine image build <class>` makes it from `scripts/dev/machine-image/`,
  when those files change or weekly; the toolchain is updated at the start
  of each job (seconds), so an older image does not drift.
- **Idle**: the supervisor deletes its own VM after `idle_minutes` with no
  job. Its managed identity has a custom role on that VM only, which allows
  deleting it and nothing else.
- **Spot eviction**: the supervisor watches the instance metadata service's
  scheduled events; on a `Preempt` notice it marks running jobs `evicted`,
  uploads what it has, and marks the machine `evicted`. `machine run`
  resubmits an evicted job once on another machine and says so.
- **The reaper** (`.github/workflows/machines-reaper.yml`, every 30
  minutes, signs in to Azure with OIDC, no stored secret, allowed only from
  `dev`) deletes machines whose record says `ready` but whose supervisor has
  not renewed anything for 15 minutes, machines over `max_hours`, and
  orphaned NICs, IPs and disks in the resource group. It is the backstop
  for a supervisor that died.

## Build caches

| Layer | Holds | Where | Size |
| --- | --- | --- | --- |
| target directory | a worktree's build output, by label | the machine's local temporary disk `/mnt/target/<label>` (fastest; gone with the machine) | 15–25 GB per label; least recently used labels removed above 60% of the disk |
| dependency bundle | the compiled third-party crates and the Cargo registry, for one `Cargo.lock`, toolchain and profile | `cache/deps/<key>.tar.zst` in storage, key = hash of `Cargo.lock`, `rustc -vV` and the profile | 3–8 GB each; deleted 14 days after last use |
| GitHub CI | `Swatinem/rust-cache` | GitHub's Actions cache (10 GB per repository; saved from `dev` only) | ≤ 10 GB |

A job whose target directory is cold first downloads the bundle for its key
(same region: about a minute for 5 GB), so only the workspace's own crates
are compiled. After a job on a new key succeeds, the supervisor uploads a
bundle for it. A shared compiler cache (sccache) would also cache WaFi's
own crates, but its Azure backend authenticates with an account key, which
the tenant forbids; it is not used unless that changes.

## Security and permissions

| Who | Role | Scope |
| --- | --- | --- |
| an agent or person using machines | Virtual Machine Contributor; Virtual Machine Administrator Login (Entra SSH); Storage Blob Data Contributor; Reader | resource group `wafi-machines` |
| a machine's managed identity | Storage Blob Data Contributor | the storage account |
| a machine's managed identity | `wafi-machine-self-delete` (custom: delete this VM) | that VM only, assigned when it is created |
| the reaper (GitHub OIDC, federated credential for `repo:huangyingting/wafi:ref:refs/heads/dev`, environment `machines`) | Virtual Machine Contributor; Network Contributor; Storage Blob Data Reader | resource group `wafi-machines` |

- SSH uses Entra ID login (`az ssh vm`), so no SSH keys are handed out or
  stored; the network security group allows no inbound traffic, and the
  CLI reaches a machine's private IP from inside the VNet.
- The storage account has shared-key access disabled and public access off.
- GitHub-hosted runners never reach these machines, and there are no
  self-hosted runners: on a public repository, a pull request from a fork
  could run code on them.

## Failures and what happens

| Failure | What happens |
| --- | --- |
| the agent disconnects or is killed | the job goes on; the supervisor holds the lease; `machine logs -f <id>` reattaches |
| the machine is evicted (Spot) | jobs marked `evicted` with their partial log; `machine run` resubmits once on another machine; leases expire within a minute |
| the supervisor dies, the machine hangs | leases expire within a minute (slots read free, the machine record goes stale); the reaper deletes the VM within 30 minutes |
| no Spot capacity for any size of the class, or no quota | `machine run` says so; with `--fallback github` a gate job runs on GitHub instead (`gh workflow run ci.yml --ref <branch>`) |
| two agents race for one slot | the slot's lease decides; the loser allocates again |
| a ticket's owner gives up | its ticket lease expires; the next allocator removes it |
| storage unreachable | nothing can be allocated; the CLI exits 3 and says why (no silent local fallback) |

## Cost

Nothing runs or is billed while no job runs, but the storage and the
images:

| Item | Cost |
| --- | --- |
| Spot VMs | while a job runs, and `idle_minutes` after it |
| public IP, NIC | with their VM only (deleted with it) |
| OS disk | none (ephemeral, on the VM's local SSD) |
| storage account (leases, jobs, dependency bundles) | about US$1–5 a month |
| image gallery (2 images, one version each kept) | a few dollars a month |

## Command reference: the contract for agents

Every command takes `--json` for machine-readable output, and exits 0 on
success, 1 when the job or check failed, 2 on a usage error, 3 when the
machines are unavailable (storage, Azure, capacity).

| Command | Does |
| --- | --- |
| `machine doctor` | checks the Azure login and roles, storage access, the VNet path to a machine, `az ssh`; prints what is missing and how to fix it |
| `machine run --class C [--label L] [--priority P] [--timeout D] [--results DIR]... [--fallback github] -- CMD...` | submit, then follow the log; exits with the job's exit code |
| `machine submit ... -- CMD...` | the same without following; prints the job id |
| `machine status [ID]` | one job, or the caller's recent jobs |
| `machine logs [-f] ID` | the job's log |
| `machine fetch ID` | downloads the results into `~/wafi-work/machines/ID/` |
| `machine cancel ID` | stops a job |
| `machine list` | machines, their slots and jobs, and waiting tickets |
| `machine up CLASS` / `machine down MACHINE` | create a machine ahead of time / delete one now |
| `machine image build CLASS` | rebuild a class's image |
| `machine gc` | what the reaper does, by hand |

The label defaults to the worktree's directory name, so the same worktree
lands on the machine that already holds its build output.

## Migration from the old scripts

| Old | New |
| --- | --- |
| `scripts/dev/vm.sh <label> <tree> [steps]` | `machine run --class build --priority gate -- scripts/test/gate.sh [steps]` |
| `scripts/dev/vm-cargo.sh <tree> -- <args>` | `machine run --class build -- cargo <args>` |
| `scripts/dev/daily.sh` | `machine run --class fuzz --priority batch -- scripts/dev/daily-vm.sh` (and the nightly workflow on GitHub) |
| `scripts/dev/rig-lease.sh`, `scripts/perf/proxies/up.sh` | `machine run --class rig -- scripts/perf/proxies/run.sh ...` |
| `scripts/dev/verify-vm.sh` | `machine run --class quiet --cpu zen4 -- ...` |
| `fuzz/vm.sh` | `machine run --class fuzz -- fuzz/run.sh ...` |
| `vm-idle.sh`, `rig-idle.sh` (cron on one machine) | the supervisor's idle deletion and the reaper |

The old scripts are removed once each use has moved, with the docs that
describe them (build-and-rigs.md becomes a pointer to this document).
