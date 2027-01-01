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
`verify-vm.sh`, fuzz's `vm.sh`, the XDP kit's `rig.sh`), which each had their own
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
- [Setting up (once)](#setting-up-once)
- [The job image](#the-job-image)
- [How to add a tool](#how-to-add-a-tool)
- [Creating and deleting machines: infra/machines/vms.py](#creating-and-deleting-machines-inframachinesvmspy)
- [The supervisor](#the-supervisor)
- [The reaper](#the-reaper)
- [Security and permissions](#security-and-permissions)
- [Failures and what happens](#failures-and-what-happens)
- [Cost](#cost)
- [Command reference: the contract for agents](#command-reference-the-contract-for-agents)
- [Migration from the old scripts](#migration-from-the-old-scripts)

## Two tiers: who can use what

| Tier | Who | Needs | Use it for |
| --- | --- | --- | --- |
| **A: GitHub** | any agent or person, anywhere | push access to the repository and `gh` | the full gate: push to `dev`, or run `gh workflow run ci.yml --ref <branch>` on a branch of your own; the nightly checks by hand (`gh workflow run nightly.yml --ref <branch>`) |
| **B: machines** | agents and people anywhere with an Azure login (`az login`) and the roles listed under [permissions](#security-and-permissions); no network path to the machines is needed, they fetch their work from storage | `scripts/dev/machine doctor` passes | fast iteration on big changes, performance measurement, benchmark rigs, long fuzzing |

Tier A is the default. Tier B is optional: when it is unavailable (no
access, no Spot capacity), `machine run --class build` says so and points
to tier A; a gate run falls back to GitHub by itself (`--fallback github`).

## Concepts

- **Class**: a kind of machine with one purpose (`build`, `quiet`, `rig`,
  `fuzz`, `soak`), its VM sizes, how many may exist and how many jobs it runs at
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
    subgraph agent["agent or person (anywhere, with an Azure login)"]
        cli["scripts/dev/machine"]
    end
    subgraph storage["storage account (Entra auth only)"]
        leases["slots/: one blob per slot, leased"]
        tickets["tickets/: waiting requests"]
        jobs["jobs/: spec, source, status, log, results"]
        cache["cache/: dependency bundles"]
    end
    subgraph azure["Azure (resource group wafi-machines; any region of the inventory)"]
        vm1["build VM (Spot, stock Ubuntu)"]
        vmq["quiet VM (Spot)"]
        rig["rig: proxy, client, backend VMs"]
    end
    ghcr["ghcr.io: the job images"]
    github["GitHub: the base commit"]
    subgraph gh["GitHub Actions"]
        reaper["machines-reaper.yml (schedule, OIDC)"]
    end
    cli -- "spec, source archive; allocate; lease the slot" --> leases
    cli -- "vms.py create, when no machine is free" --> azure
    vm1 -- "supervisor: polls its slots, takes the job" --> leases
    vm1 -- "log, status, results" --> jobs
    vm1 -- "dependency bundle: download, upload" --> cache
    vm1 -- "docker pull" --> ghcr
    vm1 -- "git fetch" --> github
    cli -- "status, logs, fetch" --> jobs
    vm1 -- "idle: deletes itself" --> azure
    reaper -- "deletes dead machines and orphans" --> azure
```

The agent's CLI talks to two things: the storage account (leases,
tickets, job records, the job's source) and Azure (to create a machine,
through `infra/machines/vms.py`). It never connects to a machine: each
machine runs a small supervisor (a systemd service cloud-init installs at
the first boot) that watches its slots in storage, takes the jobs assigned
to it, fetches their source, runs each in a container of the job's image,
writes logs and status to storage, watches for Spot eviction notices, and
deletes the machine when it has been idle. So an agent needs no network
path to the machines, and the machines accept no inbound connection.

## The inventory: infra/machines.toml

Every class, size and limit is in one file in the repository,
[infra/machines.toml](../../infra/machines.toml), read by the CLI, the
setup, `vms.py` (machine creation) and the reaper. It holds no account
id (see [Azure accounts](#azure-accounts)). As of 2026-12-31:

```toml
[defaults]
location = "centralindia"                # the storage account (where most machines run)
# Where machines may run, cheapest Spot price first: tried in this order
# (a region without quota or capacity is skipped).
regions = ["centralindia", "indonesiacentral", "malaysiawest", "koreasouth", "southeastasia"]
resource_group = "wafi-machines"        # machines, images, storage, identities
storage_account = "wafimachines"         # Entra auth only, no keys
idle_minutes = 20                        # a machine with no job for this long deletes itself
lease_seconds = 60                       # slot lease length; renewed every 20 s
heartbeat_seconds = 60                   # the supervisor rewrites the machine record this often
stale_minutes = 15                       # the reaper deletes a machine whose record is older than this
max_jobs_per_owner = 2
monthly_machine_hours = 400              # no new machine once this month's machine-hours pass this (cost guard)

# The container images jobs run in, pinned by digest (multi-arch: amd64 and
# arm64). The image workflow (images.yml) bumps the digest; a class names
# its image here.
[images]
build = "ghcr.io/huangyingting/wafi-build@sha256:cedce42902fbb8645b9b7fc73b013cca47ecbffdf7f145e3e83be7f9fd7cfed8"
rig = "ghcr.io/huangyingting/wafi-build@sha256:cedce42902fbb8645b9b7fc73b013cca47ecbffdf7f145e3e83be7f9fd7cfed8"

# Sizes are tried in order (Spot capacity, quota). Every size listed has a
# local disk, so the OS disk is ephemeral (on that disk) and /mnt is fast;
# infra/machines/vms.py falls back to a managed OS disk deleted with the VM
# for a size without one.
[class.build]
sizes = ["Standard_D48ds_v5", "Standard_D48ads_v5", "Standard_D32ds_v5"]
max = 4
slots = 2                                # cores and memory split evenly
image = "build"
max_hours = 24
idle_minutes = 7                         # a new machine's ~4 min + what a warm target saves a gate (2.7 min)
cache = ["gate"]                         # gate.sh and quick.sh build with Cargo's [profile.gate]

[class.quiet]
sizes_by_cpu = { icelake = "Standard_D8ds_v5", zen4 = "Standard_D8ads_v6", cobalt = "Standard_D8pds_v6" }
default_cpu = "icelake"
max = 3
slots = 1                                # exclusive: nothing else runs on a measuring machine
image = "build"
region = "centralindia"                  # one region: measurements compare on one platform
max_hours = 12
idle_minutes = 5                         # a measurement reuses nothing but the machine
down = true                              # a job takes its machine down when it ends

[class.rig]
max = 4
slots = 1                                # the job runs on the client; proxy and backend are driven from there
roles = { proxy = "Standard_D4ds_v5", client = "Standard_D16ds_v5", backend = "Standard_D8ds_v5" }
image = "rig"
max_hours = 12
idle_minutes = 5
down = true

[class.fuzz]
sizes = ["Standard_D48ds_v5", "Standard_D48ads_v5"]
max = 2
slots = 1
image = "build"
max_hours = 12
idle_minutes = 5                         # a campaign runs for hours; its fuzz build is minutes of that
down = true

[prices]  # Spot prices by size and region, for `machine cost`: see the file
```

## Storage layout

One storage account, `wafimachines`, in `wafi-machines`, with shared-key
access **disabled** (the tenant's policy forbids account keys): every
reader and writer uses its Entra identity (`az ... --auth-mode login`, or
the machine's managed identity) or a user-delegation SAS. Containers:

| Container / blob | What | Written by | Kept |
| --- | --- | --- | --- |
| `slots/<machine>/<n>` | one empty blob per slot, `n` from 0; its **lease** is the slot's lock; metadata: `job`, `owner`, `label`, `since` | the CLI takes the lease, the machine's supervisor holds it while the job runs | while the machine exists |
| `machines/<machine>` | the machine record, as JSON: class, size, VMs with their ids and private IPs, state (`creating`, `ready`, `draining`, `evicted`, `deleting`), heartbeat, last job end, the worktree labels whose build output it holds; the fields allocation needs are repeated in the blob's metadata (`class`, `state`, `slots`, `size`, `labels`, `private_ip`, `created`, `heartbeat`) so that one listing reads every machine | CLI on create (create-only: the record is the lock on the name), supervisor afterwards | deleted with the machine |
| `tickets/<class>/<rank>-<time>-<job-id>` | a waiting request (`rank` is the priority's position, 0 for `gate`, so names sort by priority, then arrival); metadata: `owner`, `label`, `priority`, `cpu`, `created`, `job`, `exclusive` (a whole-machine request); **leased** by the waiting CLI, so an abandoned ticket expires | the waiting CLI | until served or expired |
| `jobs/<job-id>/spec.json` | the job: `id`, `class`, `label`, `owner`, `priority`, `command` (a list), `env`, `workdir`, `results`, `cache` (Cargo profiles whose dependency bundle to restore and save), `image` (the container image), `privileged`, `testdata` (suites to fetch), `source` (`repo`, `base`, `archive`, `sha256`), `timeout_seconds`, `commit`, `dirty`, `cpu`, `lease_id`, `machine`, `slot`, `slots` (every slot it holds), `created`, `resubmit_of`, `attempts` (the machine creations tried for it); metadata `owner`, `label`, `class`, `priority`, `created` | CLI on submit | 30 days |
| `jobs/<job-id>/status.json` | `queued`, `starting`, `running`, `succeeded`, `failed`, `cancelled`, `evicted`, with times, exit code, reason and machine; metadata `state` | the CLI writes `queued` (and `failed` or `cancelled` for a job that never reached a machine), the supervisor everything else | 30 days |
| `jobs/<job-id>/cancel` | present when someone asked to stop the job | `machine cancel` | 30 days |
| `jobs/<job-id>/log` | the job's output, appended as it runs (append blob) | supervisor | 30 days |
| `jobs/<job-id>/results.tar.zst` | the paths the job named as results (`report.txt`, `logs/`, a built binary) | supervisor | 30 days |
| `cache/deps/<profile>-<key>.tar.zst` | a dependency bundle (see [build caches](#build-caches)) | supervisor | 14 days after last use |
| `usage/<YYYY-MM>/<machine>` | the usage ledger: one empty blob per machine under the month it was created; metadata `class`, `size`, `region`, `owner`, `created`, `last_seen` (the cost guard and `machine cost`) | the CLI on create; `last_seen` moved on by the supervisor while the machine lives, and by `vms.py` when it deletes the machine | kept |
| `persist/<name>.tar.zst` | a persistent directory of jobs (`--persist NAME=PATH`), such as a fuzz corpus | the supervisor, after a job whose command ran to its end (any exit code) | kept (no lifecycle rule) |

A lifecycle rule in the account deletes `jobs/` after 30 days and `cache/`
blobs not read for 14 days. Job ids sort by time: `20261231-101500-3f9a`
(UTC date and time of the submit, then 4 random hexadecimal digits).

## Leases, tickets and allocation

A slot is free when its blob has no lease. Leases last 60 seconds
(`lease_seconds`) and their holder renews them every 20. If the machine
dies, the lease runs out within a minute and the slot reads as free; the
machine record then shows the machine gone (no heartbeat).

The lease of a slot changes hands once, without a gap: the CLI that
allocated the slot acquires its lease with the job's `lease_id` (a random
UUID in `spec.json`) and renews it while it copies the worktree; the
supervisor, asked to start the job, acquires the same lease with the same
id (Azure lets the holder of a lease acquire it again), keeps renewing it
while the job runs and releases it when the job ends. So a race for a slot
is decided before anything is copied: the second CLI's acquire fails and it
allocates again.

**Allocation** (`machine run`, `machine submit`) is a pure function of the
inventory, the machine records, the slot leases, the tickets and the free
Spot quota (`scripts/dev/machinelib/alloc.py`, tested rule by rule in
`scripts/dev/machinelib/tests/test_alloc.py`). Its answer is one of: use
this slot, create a machine of this class (with the sizes to try), wait (and
why), or unavailable (waiting cannot help).

```mermaid
flowchart TD
    req["request: class, label (worktree), priority, owner, CPU family"] --> cap{"the owner already runs<br/>max_jobs_per_owner jobs?"}
    cap -- yes --> wait
    cap -- no --> ahead["count the tickets ahead: live, same class,<br/>higher priority or older, of owners below their cap"]
    ahead --> free{"more free slots than tickets ahead?<br/>(ready machines; not on a machine<br/>where this label already runs a job)"}
    free -- yes --> take["take a slot: a machine that holds this label's<br/>build output first, then the busiest machine"]
    free -- no --> coming{"enough slots on machines<br/>being created?"}
    coming -- yes --> wait
    coming -- no --> room{"fewer machines of the class than max?"}
    room -- no --> wait["write and lease a ticket; wait (poll_seconds, 10 s)"]
    room -- yes --> regions{"a region with enough free Spot quota<br/>that has not just refused?"}
    regions -- yes --> create["create a machine: regions in price order,<br/>sizes in order in each; allocate again when it is ready"]
    regions -- "no, and the class has machines" --> wait
    regions -- "no, and no machine of the class" --> unavailable["unavailable (exit 3; --fallback github)"]
    wait --> cap
```

- **Priorities**, highest first: `gate` (a check before pushing),
  `interactive` (someone waiting at the terminal, the default), `measure`,
  `batch` (fuzzing, long runs). Within a priority, the oldest ticket goes
  first. A request takes a slot only when there are more free slots than
  tickets ahead of it, so a newer request never takes the last slot from an
  older one, but does not wait behind it when there is room for both.
- **Warm machines first**: a machine whose record lists the request's label
  (it holds `/mnt/target/<label>`, the worktree's build output) is
  preferred; among the others, the machine with the most busy slots, so an
  idle machine stays idle and deletes itself.
- **One job per label per machine**: a label's source and target
  directories (`/mnt/src/<label>`, `/mnt/target/<label>`) are shared by its
  jobs, so a second job of the same worktree goes to another machine, or
  waits.
- **Whole machines**: a privileged job (`--privileged`, which the gate's
  end-to-end step implies) needs a machine to itself: only a machine with
  every slot free qualifies, and the job leases all its slots with its
  lease id (`slots` in `spec.json`). A one-slot request leaves alone the
  free machines that older or higher-priority whole-machine requests wait
  for, so those requests are not starved by small jobs.
- **Cost guard**: no machine is created once the month's machine-hours
  reach `monthly_machine_hours` (400 by default) in `infra/machines.toml`;
  the request is told why, and machines that exist still take jobs. The
  hours come from the usage ledger (one blob per machine,
  `usage/<YYYY-MM>/<machine>`: class, size, region, owner, created,
  last seen), which the CLI writes when it creates a machine and which
  moves on while the machine lives; `machine cost` reports them.
- **Per owner**: each owner runs at most `max_jobs_per_owner` (2) jobs at
  once, so one agent cannot take every slot. The owner is `WAFI_OWNER`, or
  `<host name>/<label>` by default.
- **Per class**: at most `max` machines of a class exist (records in state
  `creating`, `ready` or `draining`). A new machine is named
  `<class>-<6 hexadecimal digits>`, new each time, so it never reuses the
  name of a VM Azure is still deleting. The creating CLI writes the record
  first (create-only), then lists the records again: if two CLIs both saw
  room for one more machine, the one whose record is not among the class's
  `max` oldest deletes its record and waits for the other's machine.
- **Regions**: a machine may run in any region of the inventory's
  `regions`, cheapest Spot price first (`centralindia`,
  `indonesiacentral`, `malaysiawest`, `koreasouth`, `southeastasia`); a
  class with `region` (the quiet machines, which measure on one known
  platform) uses that region only. Allocation drops the regions whose free
  Spot vCPU quota (`lowPriorityCores`)
  is below the class's smallest size, and those where this request already
  found no capacity or quota; the rest are tried in order, each by `infra/machines/vms.py create --region`
  (which tries the class's sizes in order there). Every attempt is printed
  and kept in the job's `status.json` (`attempts`: region, outcome,
  message, time) while it waits, and in its `spec.json` once assigned. A
  region whose free quota is too small is printed and recorded as
  `skipped`. To test the fallback, `WAFI_MACHINES_FAIL_REGIONS=<region>[,...]`
  makes the CLI treat those regions as out of capacity without asking
  Azure.
- **Tickets**: a request that has to wait writes a ticket and leases it;
  the waiting CLI renews the lease. A waiter that gives up or dies stops
  renewing; its ticket no longer counts once the lease runs out, and the
  next allocator (or `machine gc`) deletes it.

## Jobs

Machines pull their work; nothing connects to a machine. The CLI puts the
job's spec and its source in storage and assigns the job to a slot; the
machine's supervisor, which watches its slots, takes the job, fetches the
source and runs it.

```mermaid
sequenceDiagram
    participant A as agent (machine CLI)
    participant S as storage
    participant G as GitHub
    participant M as machine (supervisor)
    A->>S: jobs/ID/source.tar.gz, spec.json, status.json (queued)
    A->>S: allocate (above): list machines, slots, tickets
    A->>S: lease slots/MACHINE/N with the job's lease id, metadata job=ID
    loop every 5 s (15 s when idle; not while every slot is busy)
        M->>S: list its slots: a leased slot naming a queued job is an assignment
    end
    M->>S: take the lease over (same lease id), status starting
    M->>G: fetch the base commit
    M->>S: download source.tar.gz: apply the patch, add the files
    M->>S: download the dependency bundle if the target is cold
    loop every 20 s
        M->>S: renew the lease, append the log
    end
    M->>S: results.tar.zst, status succeeded or failed (exit code)
    M->>S: upload a new dependency bundle if Cargo.lock changed
    M->>S: release the lease
    A->>S: machine logs -f / machine fetch ID
```

- **The source** is the worktree as it is, described as a commit GitHub
  has plus an archive (`scripts/dev/machinelib/source.py`). The base is
  `git merge-base HEAD origin/dev`, after a `git fetch origin dev`: `dev`
  is never rewritten, so every commit of it is on GitHub, where the
  machine can fetch it. When origin/dev cannot be fetched, or `HEAD` has
  no history in common with it, the job is refused and the CLI says why.
  The archive `jobs/<id>/source.tar.gz` holds
  `patch.diff` (`git diff --binary <base>`: commits not pushed yet and
  uncommitted changes, deletions, renames and modes included) and every
  untracked file git does not ignore under `files/`. Ignored files (build
  output, `target/`) stay behind; an archive over 256 MiB is refused with
  the largest files named. `spec.json` has `source: {repo, base, archive,
  sha256}`. The machine checks the base out in `/mnt/src/<label>` (a label
  always lands in the same directory, so its build output on that machine
  stays valid between runs), applies the patch and unpacks the files; a
  base it cannot fetch or a patch that does not apply fails the job with
  the reason.
- **Assignment**: the slot's lease, taken by the CLI with the job's
  `lease_id`, and the slot's metadata naming the job are the assignment.
  The CLI renews the lease until the supervisor has taken it over (the job
  leaves `queued`); a supervisor that cannot run the job (it is deleting
  itself, say) writes `declined` with the reason into `status.json` and
  leaves it `queued`. A machine that declines, or does not take the job
  within 3 minutes, is avoided for the rest of the request and the CLI
  allocates again; after three such machines it gives up (exit 3).
- The job runs as a transient systemd service of the user `wafi` with the
  slot's CPUs and memory, `CARGO_BUILD_JOBS` set to the slot's cores, its
  tree at `/work/src` and its target directory at `/work/target`
  (`CARGO_TARGET_DIR`; bind mounts of `/mnt/src/<label>` and
  `/mnt/target/<label>`), as [the supervisor](#the-supervisor) describes.
  The command is any command of the repository, typically
  `scripts/test/gate.sh`, `fuzz/run.sh`, a benchmark script.
- `machine run` is `submit` followed by `logs -f`; pressing Ctrl-C detaches
  (the job goes on; `machine logs -f <id>` reattaches) unless
  `--cancel-on-exit` is given. `machine fetch <id>` downloads the log, the
  status and the results into `~/wafi-work/machines/<id>/`.
- A job has a timeout: `--timeout`, else the class's `max_hours`, else 4
  hours; the supervisor stops it after that and marks it `failed: timeout`.
- **Cancel**: `machine cancel <id>` writes `jobs/<id>/cancel`, which the
  supervisor checks every 10 seconds. A job still waiting for a slot is
  marked `cancelled` at once; its waiting CLI sees the cancel and stops.
- **Spot eviction**: `machine run` resubmits a job marked `evicted` once,
  as a new job (with the same source) on another machine, and says so.

## Machine lifecycle

```mermaid
stateDiagram-v2
    [*] --> creating: no free slot and room in the class
    creating --> ready: VM booted, cloud-init done, supervisor registered
    ready --> ready: jobs come and go
    ready --> deleting: no job for idle_minutes (the supervisor deletes its own VM)
    ready --> evicted: Spot eviction notice (30 s)
    evicted --> [*]: Azure deletes the VM
    deleting --> [*]
```

- **Created** by [`vms.py create`](#creating-and-deleting-machines-inframachinesvmspy)
  in a region of the inventory: a Spot VM (eviction policy **Delete**) of
  stock Ubuntu 24.04 from Canonical's marketplace image, with an
  **ephemeral OS disk** on the VM's local disk (no managed disk to pay
  for), and a NIC and public IP whose delete option is set, so deleting the
  VM deletes them. The network security group admits nothing from outside
  the region's VNet; the public IP gives the VM outbound internet (GitHub,
  ghcr.io, crates.io, the test data mirror). A machine is ready about three
  minutes after it is asked for.
- **The first boot** (cloud-init): Docker with its data on the local disk
  (`/mnt/docker`), the kernel TLS module, a firewall rule that keeps
  containers on Docker's bridge away from the instance metadata service
  (and so from the VM's identity), the supervisor, and the class's
  [job image](#the-job-image) pulled ahead of the first job.
- **Ready**: the [supervisor](#the-supervisor) registers the machine (state
  `ready`) and rewrites its record every minute (the heartbeat).
- **Idle**: the supervisor deletes its own VM after its class's
  `idle_minutes` with no job, or as soon as a job submitted with `--down`
  ends and nothing else runs (the default for the one-off classes, below).
  Its managed identity has a custom role on that VM (and its NIC and
  public IP) only, which allows deleting them and nothing else.
- **How long to stay idle.** A new machine is ready about 4 minutes after
  it is asked for, so staying idle does not save the VM's start; it keeps
  the machine's target directories warm (`/mnt/target/<label>`), which a
  new machine does not have (it restores only the third-party crates from a
  dependency bundle). A class stays idle about as long as that warmth saves
  its next job: for `build`, the 4 minutes of a new machine plus the time a
  warm target directory saves on a gate (`idle_minutes` in
  [the inventory](#the-inventory-inframachinestoml), measured below); 5
  minutes for `quiet` and `rig`, whose jobs gain little from a warm target
  directory, and for `fuzz`, whose campaign of hours dwarfs its fuzz
  build. `quiet`, `rig` and `fuzz` also default to `down = true`: their
  jobs are one-offs (a measurement, a rig run, a campaign) and take the
  machine down when they end (`machine run --no-down` keeps it). Each job's
  log says whether the label's target directory was warm or cold, and the
  first job of a new machine how many seconds the machine took from its
  request to ready, so the setting can be checked against real runs.

  Measured on 2026-12-31 (dev at 78398de5, the gate profile without LTO
  and nextest, with the supervisor keeping mtimes), `scripts/test/gate.sh
  test` on one slot of a D48ds_v5 in centralindia, the same label:

  | Run | Machine | deps step | test step (its build) | the job |
  | --- | --- | --- | --- | --- |
  | cold | new: ready 75 s after the request | 27 s | 205 s (2 min 33 s) | 7 min 48 s from the request |
  | warm, no change | the same | 1 s | 45 s (0.2 s) | 1 min 47 s |
  | warm, a one-line change in wafi-gateway's library | the same | 1 s | 70 s (25 s) | 2 min |

  A warm target directory saves about 2.7 minutes of the gate (27 s of
  test data and 135 to 160 s of build); a machine that exists saves the 2
  to 4 minutes of a new one (75 to 139 s to ready in these runs, plus the
  request and the first pull). So `build` stays idle 7 minutes (4 + 2.7,
  rounded up). Before the supervisor kept mtimes, a warm build still took
  1 min 49 s (every workspace crate rebuilt), and the class stayed 6
  minutes. quiet, rig and fuzz gain less from a warm target directory.
- **Spot eviction**: the supervisor watches the instance metadata service's
  scheduled events; on a `Preempt` notice it marks running jobs `evicted`,
  uploads their logs, and marks the machine `evicted`. `machine run`
  resubmits an evicted job once on another machine and says so.
- **The [reaper](#the-reaper)** (`.github/workflows/machines-reaper.yml`,
  every 30 minutes, signs in to Azure with OIDC, no stored secret, allowed
  only from `dev`) deletes machines whose supervisor has not written a
  heartbeat for 15 minutes, machines past their class's limits, and
  orphaned NICs, IPs and disks in the resource group. It is the backstop
  for a supervisor that died.

## Build caches

| Layer | Holds | Where | Size |
| --- | --- | --- | --- |
| target directory | a worktree's build output, by label | the machine's local disk `/mnt/target/<label>`, which the job sees as `/work/target` (fastest; gone with the machine) | 15–25 GB per label; when `/mnt` is more than 60% full at a job's start, the least recently used labels not in use are removed |
| Cargo home | the crates' sources (registry, git checkouts), shared by the machine's jobs | `/mnt/cargo-home`, which jobs see as `~wafi/.cargo` | grows with the lock files built |
| dependency bundle | the compiled third-party crates and the Cargo registry, for one `Cargo.lock`, toolchain and profile | `cache/deps/<profile>-<key>.tar.zst` in storage, key = the first 32 hexadecimal digits of the SHA-256 of `Cargo.lock`, `rustc -vV` and the profile | 3–8 GB each; deleted 14 days after last use |
| GitHub CI | `Swatinem/rust-cache` | GitHub's Actions cache (10 GB per repository; saved from `dev` only) | ≤ 10 GB |

A job whose target directory is cold first downloads the bundle for its key
(same region: about a minute for 5 GB), so only the workspace's own crates
are compiled. After a job on a new key succeeds, the supervisor uploads a
bundle for it ([the supervisor](#the-supervisor) has the details). A bundle
made under one label is valid under every other because every job sees its
target directory at the same path, `/work/target`: build scripts write
absolute paths into the target directory. A shared compiler cache
(sccache) would also cache WaFi's
own crates, but its Azure backend authenticates with an account key, which
the tenant forbids; it is not used unless that changes.

## Setting up (once)

`infra/machines/setup.sh` creates everything the machines need in Azure, or
checks that it is there. It is idempotent: every item prints `=` when it is
already right and `+` when it was created or corrected, and a second run
ends with `setup.sh: 0 changes`. It needs Owner (or Contributor and User
Access Administrator) on the subscription.

```bash
infra/machines/setup.sh --subscription 00000000-0000-0000-0000-000000000000   # the first time: the account's ids into ~/.config/wafi/machines.toml
infra/machines/setup.sh                         # Azure; the signed-in user gets the user roles
infra/machines/setup.sh --user someone@example.com --user <object id>   # more users
infra/machines/setup.sh --github                # also the reaper's GitHub environment
```

| What | Name | Settings |
| --- | --- | --- |
| resource group | `wafi-machines` (`location`, centralindia) | everything below, and the machines |
| storage account | `wafimachines` (`location`, centralindia, where most machines run: bundles, sources and results stay in the region) | Standard_LRS, StorageV2; shared-key access **off** (the tenant forbids account keys), anonymous blob access off, HTTPS only, TLS 1.2; last-access tracking on; Microsoft Defender for Storage **off for this account** (below) |
| containers | `slots`, `machines`, `tickets`, `jobs`, `cache`, `usage`, `persist` | private ([storage layout](#storage-layout)) |
| lifecycle rules | `jobs-30-days`, `cache-14-days-unread`, `tickets-1-day` | `jobs/` deleted 30 days after the last write; `cache/` 14 days after the last read; `tickets/` 1 day after the last write ([infra/machines/lifecycle.json](../../infra/machines/lifecycle.json)); `usage/` is kept |
| per region of the inventory | `wafi-machines-<region>-vnet` (10.100.0.0/16 for the first region, 10.101.0.0/16 for the second, ...; subnet `default`, a /20) and `wafi-machines-<region>-nsg` | the security group has no rule of its own: Azure's defaults admit traffic from inside the VNet only; setup.sh fails if someone added an inbound rule. `vms.py network <region>` makes them; `vms.py create` too, for a region added later |
| custom role | `wafi-machine-self-delete` | read and delete a VM, a NIC, a public IP and a disk, nothing else ([infra/machines/self-delete-role.json](../../infra/machines/self-delete-role.json)); assignable only in `wafi-machines`, assigned per machine on its own resources |
| custom role | `wafi-machine-defender-free` | read and write Defender pricings ([infra/machines/defender-free-role.json](../../infra/machines/defender-free-role.json)); assignable only in `wafi-machines`, given to users so that `vms.py create` can set each VM's Defender for Servers to Free |
| managed identity | `wafi-machines-reaper` | the reaper's Azure identity, with a federated credential that trusts GitHub's OIDC tokens for this repository's environment `machines` only ([the reaper](#the-reaper)) |
| role assignments | see [security and permissions](#security-and-permissions) | for the reaper's identity and each user |
| GitHub environment (`--github`) | `machines` in `huangyingting/wafi` | deployments from `dev` only; **secrets** `AZURE_CLIENT_ID` (the reaper identity's), `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, so that the public run log masks them (GitHub cannot show a secret, so one that exists is kept; delete it to have it set again) |

Everything in the storage account is disposable: deleting it and running
`setup.sh` again brings back an empty one with every setting, container,
rule and role assignment above (done on 2026-12-31, to move it from
southeastasia to centralindia, in about two minutes).

**Microsoft Defender is off for the machines' resources.** The
subscription's Defender for Cloud plans (Storage with malware scanning on
upload, Servers Plan 2, used by other projects) stay on for the
subscription; the machines' resources hold nothing but our own build
files, sources and logs, so they are excluded one by one:

- the storage account: `setup.sh` puts
  `Microsoft.Security/defenderForStorageSettings/current` at
  `isEnabled=false`, `overrideSubscriptionLevelSettings=true` (and checks
  it on every run). Otherwise Defender would bill the account (about
  US$10 a month) and scan every upload, dependency bundles of several GB
  included (about US$0.15 per GB), and add an Event Grid system topic for
  its scans;
- each VM: `vms.py create` sets the VM's `Microsoft.Security/pricings/VirtualMachines`
  to `Free`, right after the VM exists (every VM of a rig). Otherwise
  Defender for Servers would bill about US$15 a server a month (hourly)
  and put its agent's load on measurements. Checked on 2026-12-31: Azure
  accepts the exclusion under Plan 2, and the VM had no Defender (MDE) or
  monitoring (AMA) extension and no data collection rule afterwards.

No Azure Policy assignment of the subscription turns them back on (the
"Defender for Cloud Default" initiative, the Microsoft cloud security
benchmark, audits; the others deploy Defender for SQL to SQL servers
only). `machine gc --azure` reports any Defender setting on the machines'
resources that is not off.

**Leaving nothing behind.** A machine that deletes itself takes its NIC,
public IP and OS disk with it, and its role assignments on itself, its
per-VM Defender pricing and any extension are child resources that go with
it (checked on 2026-12-31 after a self-delete: nothing named after it
anywhere in the subscription). What it cannot remove is its identity's
role assignment on the storage account: `vms.py reap` deletes those (the
reaper's identity may delete role assignments of the machines' two roles,
and nothing else). `machine gc --azure` lists anything of the machines
outside `wafi-machines`, such assignments, and extensions on running VMs,
without deleting anything.

**Tearing it all down.** `infra/machines/setup.sh --teardown` deletes the
whole system: the resource group (every machine, the storage account with
all jobs, bundles and the usage ledger, the reaper's identity, the VNets
and security groups), the custom roles and every assignment of them, the
GitHub environment's three secrets, and the Network Watchers that Azure
made only for the machines' VNets (in the inventory's regions where no
other VNet exists, checked when it runs: never one in a region where
another project has a VNet). It asks for the resource group's name first
(`--yes` does not); the local account file stays.

## Azure accounts

The subscription and tenant ids are not in the repository (it is public).
`scripts/dev/machine`, `vms.py` and `setup.sh` read them from the
environment, `WAFI_MACHINES_SUBSCRIPTION` and `WAFI_MACHINES_TENANT` (the
reaper workflow sets them from its environment's secrets), else from a
file outside every worktree, `~/.config/wafi/machines.toml`
(`WAFI_MACHINES_LOCAL` names another), which `setup.sh --subscription`
writes:

```toml
subscription = "00000000-0000-0000-0000-000000000000"
tenant = "00000000-0000-0000-0000-000000000000"
```

`machine doctor` checks the file and prints the command that writes it
(`python3 scripts/dev/machinelib/account.py write <subscription> <tenant>`
also does).

- **The machines need no login**: their supervisor uses each VM's
  system-assigned identity.
- **A user needs to be logged in to the tenant** (`az login --tenant
  <tenant id>`), with the roles of [security and
  permissions](#security-and-permissions). Which subscription is the
  default does not matter: every `az` call the CLI, `vms.py`, `setup.sh`
  and `doctor` make names the machines' subscription (`--subscription`,
  which also selects its tenant), and so do the access tokens they ask
  for.
- **Never `az account set` in a shared session**: other agents' commands
  use the same default. Name the subscription in each command, or use a
  separate `AZURE_CONFIG_DIR` for a login of your own.

## The job image

Jobs run in a container image, `ghcr.io/huangyingting/wafi-build`
(public), built from [docker/build/Dockerfile](../../docker/build/Dockerfile)
for linux/amd64 and linux/arm64. It holds the tools and nothing else: no
test data, no model, no source tree.

| What | Where in the image |
| --- | --- |
| Ubuntu 24.04 (the base pinned by digest) with the apt packages of [install-tools.sh](../../scripts/dev/install-tools.sh): build-essential, pkg-config, cmake, libssl-dev, clang, lld, valgrind, Redis, libpcre2-dev, libfuzzy-dev, curl, git, jq, python3, zstd, sudo, iproute2, openssh-client (a rig job drives the proxy and backend over ssh and scp) | the system |
| Rust stable (clippy, rustfmt, llvm-tools, wasm32-wasip1) as the default toolchain, a nightly of a fixed date as the toolchain `nightly` | `/opt/rust/rustup` (`RUSTUP_HOME`, read-only); the commands in `/opt/rust/cargo/bin`, on `PATH` |
| cargo-nextest, cargo-fuzz, cargo-llvm-cov, cargo-deny | `/opt/rust/cargo/bin` |
| Node.js, Go, the Docker CLI (the daemon is the host's) | `/opt/node`, `/usr/local/go`, `/usr/local/bin/docker` |
| Chrome for Testing (amd64 only) | `/opt/chrome`, as `google-chrome` |
| the job user `wafi` (uid 1500, passwordless sudo), the default user; the jobs' fixed paths | `/home/wafi` (`CARGO_HOME` is unset: each user's Cargo registry is its own `~/.cargo`); `/work/src` (the working directory), `/work/target` |

`install-tools.sh --versions` inside the image prints every tool's version
and fails when one is missing.

The image is built and published by `.github/workflows/images.yml`, which
also rewrites the digest in `infra/machines.toml` on `dev`; `machine image`
shows the pinned digests. A job can try another image before it is pinned:
`machine run --image ghcr.io/huangyingting/<name>:<tag> ...` (only
`ghcr.io/huangyingting/` images are accepted, by the CLI and again by the
supervisor).

What the image leaves to the machine: the kernel TLS module (loaded at
boot), Docker's daemon (a privileged job uses the host's), the test data
(fetched per job by the supervisor, see [the supervisor](#the-supervisor)) and the dependency bundles.

```mermaid
flowchart LR
    change["a change to docker/build/ or<br/>install-tools.sh on dev; weekly; by hand"] --> build["images.yml: build amd64 and arm64<br/>natively, push by digest"]
    build --> manifest["one multi-architecture manifest,<br/>tags sha-commit, date, latest;<br/>build provenance attestation"]
    manifest --> smoke["smoke test on both: every tool's version,<br/>a cargo-fuzz build, cargo test --release<br/>-p wafi-common --lib, headless Chrome"]
    smoke --> pin["commit on dev (fast-forward):<br/>infra/machines.toml names the new digest;<br/>ci.yml started on dev"]
```

[.github/workflows/images.yml](../../.github/workflows/images.yml) builds
each architecture on a GitHub runner of that architecture (no emulation),
reusing the previous build's layers (kept in the registry as
`buildcache-amd64` and `buildcache-arm64`, not in GitHub's cache, whose 10
GB the Rust builds of CI need) except on the weekly run, which starts from
scratch so that the apt packages take Ubuntu's updates. A build from
scratch takes about 3 minutes per architecture, a whole run with the smoke
test about 6. It pushes the two images by digest, joins them in one
manifest, attests its provenance (`gh attestation verify
oci://ghcr.io/huangyingting/wafi-build@sha256:<digest> -R
huangyingting/wafi`), and runs the smoke test in the new image on both
architectures. Only when that passes does it pin the image: it replaces the
digest in `infra/machines.toml` (every
`ghcr.io/huangyingting/wafi-build@sha256:...` in `[images]`) and pushes the
commit to `dev` as a fast-forward (rebasing onto a `dev` that moved
meanwhile, up to three tries). Its token's push starts no workflow, so it
then starts `ci.yml` on `dev` itself, so that `dev`'s head has its check.
Machines use the pinned digest, never a tag, so a new image reaches them
only through that commit.

A run on another branch (a push there that changes the image's files, or
`gh workflow run images.yml --ref <branch>`) builds, pushes with the tag
`sha-<commit>` only and smoke-tests, but never pins: try a change to the
image there, use its digest by hand (`docker run --rm
ghcr.io/huangyingting/wafi-build@sha256:<digest> cargo --version`), then
push to `dev`. Running it on `dev` with `-f pin=false` builds and tests
without pinning.

GitHub CI does not pull the image: its jobs run the same `install-tools.sh`
(`scripts/dev/install-tools.sh rust pcre2 redis` and so on, only the tools
each job needs) on GitHub's runner, so CI and the machines use the same
versions without CI paying for the image's pull (1.3 GB compressed on
amd64, 0.9 GB on arm64; 3.7 and 2.7 GB unpacked).

## How to add a tool

1. Add it to [scripts/dev/install-tools.sh](../../scripts/dev/install-tools.sh):
   an apt package to the `APT` group it belongs to (or a new group, added
   to `ALL`); a download as a function with its version and its SHA-256
   for each architecture in `SHA` (`curl -fsSL <url> | sha256sum`), called
   from the `case` at the end and added to `ALL`; and a line in
   `versions` so that the smoke test checks it. A new tool that is only a
   new version is a change of its version and checksums.
2. Try it: `scripts/dev/install-tools.sh <tool>` on your machine or a
   runner, and `docker build -f docker/build/Dockerfile -t wafi-build .`
   then `docker run --rm wafi-build install-tools.sh --versions`.
3. If a CI job needs it, add it to that job's `install-tools.sh` step in
   `.github/workflows/ci.yml`.
4. Push to `dev`. `images.yml` rebuilds the image, smoke-tests it on both
   architectures and pins the new digest in `infra/machines.toml` with a
   commit of its own; machines created after that commit use it.

Rust's versions are pinned in the same script (`RUST`, `NIGHTLY`): moving
to a new stable release is a change of `RUST`, which CI and the image then
both use. The base image's digest is updated by Dependabot
(`.github/dependabot.yml`, docker, `/docker/build`).

## Creating and deleting machines: infra/machines/vms.py

`infra/machines/vms.py` is the one place that creates and deletes machines
in Azure; `scripts/dev/machine` calls it (`machine up`, and allocation when
it needs a machine; `machine down`; `machine gc`), and the reaper runs its
`reap`. It talks to Azure Resource Manager directly with the caller's
`az login` token.

```bash
infra/machines/vms.py create build --region centralindia [--name build-1] [--size Standard_D48ds_v5] [--idle-minutes 5] [--ssh]
infra/machines/vms.py create quiet --cpu zen4
infra/machines/vms.py create rig [--size proxy=Standard_D4ds_v5+client=Standard_D16ds_v5+backend=Standard_D8ds_v5]
infra/machines/vms.py network indonesiacentral
infra/machines/vms.py delete build-1
infra/machines/vms.py reap --dry-run
```

`create` does, in order:

1. **The record.** `machines/<name>` is the lock on the name: the CLI
   writes it (state `creating`, create-only) before calling `create`,
   which adopts it; called alone, `create` writes it create-only itself.
2. **The region's network** (`network`): its VNet, subnet and security
   group, made when missing.
3. **The VMs**, in parallel for a rig, each tried on the class's sizes in
   order in that one region (the CLI tries the regions): a size Azure has
   no Spot capacity or quota for is skipped. Each VM is a Spot VM
   (eviction policy **Delete**, no maximum price) of Canonical's Ubuntu
   24.04 (`server`, or `server-arm64` for an Arm size), with:
   - an **ephemeral OS disk** on the size's local disk (`ResourceDisk`,
     or `NvmeDisk` for the v6 sizes), so there is no managed disk to pay
     for; a size without a local disk gets a Premium SSD that is deleted
     with the VM;
   - one NIC in the region's subnet with its security group and a
     Standard public IP (outbound internet only), both with delete option
     **Delete**, so deleting the VM deletes them;
   - Trusted Launch (secure boot, virtual TPM);
   - a system-assigned managed identity;
   - an admin account `wafiadmin` whose only key is thrown away at once
     (Azure requires one);
   - the cloud-init file of [the first boot](#machine-lifecycle): Docker
     (`docker.io`, data root `/mnt/docker`), `git`, `zstd`; the kernel TLS
     module (`modprobe tls`, and at every boot); needrestart set to list
     only and the container runtime's packages held (`apt-mark hold
     docker.io containerd runc`), so that a job's own `apt-get` on the host
     (a rig's roles install there) cannot restart Docker or the supervisor
     under running jobs; an `iptables` rule in
     Docker's `DOCKER-USER` chain that drops traffic from containers on the
     bridge to 169.254.169.254; the supervisor and its unit; the class's
     image pulled. The supervisor's files travel in the cloud-init file
     (gzip and base64), so a machine runs the supervisor of the tree that
     created it;
   - tags, which configure the supervisor: `wafi-machine`, `wafi-class`,
     `wafi-role` (`main`, or `proxy`, `client`, `backend`), `wafi-slots`,
     `wafi-idle-minutes`, `wafi-max-hours`, `wafi-storage`,
     `wafi-lease-seconds`, `wafi-stale-minutes`, `wafi-instance` (the
     record's creation time, which tells one machine of a name from the
     next), `wafi-size`;
   - for a rig, an SSH key pair made for this rig in the cloud-init file
     (`/opt/wafi-machine/rig/`), so that the job on the client drives the
     proxy and the backend; the key exists nowhere else.
4. **The record again**, with the VMs (role, name, resource id, private
   IP), the size and the region, written before the identities can reach
   storage, so the supervisor finds it complete.
5. **Defender for Servers off for each VM** (`Microsoft.Security/pricings/VirtualMachines`
   at the VM's scope set to Free; [setting up](#setting-up-once) says why).
6. **The identities' roles**: Storage Blob Data Contributor on the storage
   account, and `wafi-machine-self-delete` on the VM, its NIC and its
   public IP (for a rig, the client's identity on all three VMs'). Each
   assignment's description is `wafi machine <vm>`, which lets a later
   `reap` by a user remove the assignments of deleted machines.
7. With `--ssh` only: **the Entra SSH extension** (`AADSSHLoginForLinux`),
   for debugging with `az ssh vm`; nothing needs it. Without it, `az vm
   run-command invoke` reaches a machine for debugging.

It prints one JSON line, `{"name", "class", "size", "region", "vms":
[{"role", "vm", "id", "ip"}]}`, and exits 0; the supervisor marks the
record `ready` a minute or two later. On failure it deletes the VMs it
made, prints `{"error": "capacity" | "quota" | "error", "message": ...}`
and exits 3 (capacity, quota) or 1.

`delete <name>` deletes the machine's VMs (with their NICs, IPs and disks),
its record and its slot blobs, and marks the jobs its record lists as
running `failed` ("machine deleted").

## The supervisor

The supervisor ([scripts/dev/machine-supervisor/supervisor.py](../../scripts/dev/machine-supervisor/supervisor.py),
Python 3, standard library only) is a systemd service on every machine,
`wafi-machine-supervisor.service`, running as root. It reads its settings
from the VM's tags (the instance metadata service) and reaches storage and
Azure with the VM's managed identity (tokens from the instance metadata
service; no key, no `az`). Nothing connects to it: it polls storage.

```mermaid
sequenceDiagram
    participant B as storage
    participant S as supervisor
    participant G as GitHub, ghcr.io
    participant C as job container
    S->>B: register: machines/NAME (ready), slots/NAME/0..n-1
    loop every 5 s, 15 s when idle, none while every slot is busy
        S->>B: list slots/NAME/ (metadata, leases)
    end
    S->>B: a slot leased, naming queued job ID: read spec.json, status.json
    S->>B: acquire the slot(s) with the spec's lease id (take-over)
    S->>B: status starting, create jobs/ID/log
    S->>G: docker pull (when missing), git fetch the base
    S->>B: source.tar.gz: apply; the test data suites; the dependency bundle
    S->>C: docker run: the slot's CPUs and memory, /work/src, /work/target
    S->>B: status running
    loop until the container exits
        S->>B: append the log (2 s, after 10 minutes 10 s)
        S->>B: renew the leases (20 s), check jobs/ID/cancel (10 s)
        S->>B: rewrite the record: heartbeat (60 s)
    end
    S->>B: results.tar.zst, then status succeeded or failed
    S->>B: save the dependency bundle (new key, success only)
    S->>B: release the leases
```

**Registering.** It starts once cloud-init has installed Docker (after
`docker.service`, with `/mnt` mounted), reads its record, creates its slot
blobs and rewrites the record with state `ready`. A new identity's storage
role can take a few minutes to apply; it retries for up to ten. From then
on it rewrites the record every 60 seconds (the `heartbeat`), and on every
change of its jobs; every 10 minutes it moves the usage ledger's
`last_seen` on.

**The machine record** (`machines/<name>`, JSON; the fields allocation
reads are mirrored in the blob's metadata: `class`, `state`, `slots`,
`size`, `region`, `labels` comma-separated, `private_ip`, `created`,
`heartbeat`):

| Field | Meaning |
| --- | --- |
| `name`, `class`, `size`, `region` | the machine; a rig's size is per role (`{"proxy": ..., "client": ..., "backend": ...}`; in metadata `proxy=...+client=...+backend=...`) |
| `vms` | `[{"role", "vm", "id", "ip"}]`: role `main`, or a rig's `proxy`, `client`, `backend`; Azure name, resource id, private IP |
| `state` | `creating` (the CLI or vms.py), `ready`, `deleting` (idle: deleting itself), `evicted` (a Spot eviction notice) |
| `created`, `heartbeat`, `last_job_end` | times, RFC 3339 UTC (`2026-12-31T10:00:00Z`) |
| `slots`, `cpus_per_slot`, `memory_mb_per_slot` | the slots and each one's share |
| `jobs` | `{"0": "<job id>" or null, ...}`: what each slot runs |
| `labels` | the labels whose build output (`/mnt/target/<label>`) the machine holds |
| `idle_minutes`, `max_hours` | the class's limits, as the machine was created with them |
| `supervisor` | the supervisor's version |

**Slots.** The cores are split evenly in contiguous ranges (a 48-core
machine with 2 slots: CPUs 0–23 and 24–47), the memory less a reserve for
the system (2 GiB and 5%) likewise. A whole-machine job holds every slot
and gets all of them.

**Taking a job.** The supervisor lists its slot blobs every 5 seconds,
every 15 seconds once it has been 2 minutes without a job, and not at all
while every slot is busy (nothing could be assigned; a list request is
priced like a write: [storage requests](#cost)). A
slot that is leased, with metadata naming a job it does not run, whose
`status.json` is still `queued` and whose `spec.json` names this machine,
is an assignment. It checks the spec (anyone who may write to storage can
write one, so nothing in it is trusted): the class is the machine's; the
label matches `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`; the command is a non-empty
list of strings (run directly, no shell); `env` maps names to strings;
`workdir` and `results` are relative paths that stay inside the tree;
`cache` lists profile names and `testdata` suite names; `image` is a
`ghcr.io/huangyingting/` image with a tag or digest (the same rule as the
CLI's `--image`); `timeout_seconds` is positive (at most the class's
`max_hours`, which is also the default); `lease_id` is a UUID; the slots
are this machine's; `source.base` is a commit id and `source.archive` a
job's `source.tar.gz`. A spec that fails is marked `failed` ("refused:
..."), and its slots are released. Otherwise it acquires each slot's lease
with the spec's `lease_id` (the CLI holds them with that id; acquiring with
the same id takes them over), writes `starting` and starts the job's
thread. A machine that is deleting itself declines instead: it leaves the
job `queued` and sets `declined` with the reason, and the CLI allocates
again.

**Preparing a job.**

- **The image**, pulled when the machine does not have it (cloud-init
  pulled the class's).
- **The source**: `/mnt/src/<label>` is a git repository whose `origin` is
  GitHub; the base commit is fetched shallowly (that one commit) when
  missing, checked out (`checkout --force --detach`, then `clean -fd`:
  ignored files such as the CRS checkout stay), and the job's archive is
  applied (`git apply --binary` of `patch.diff`, then the untracked files,
  with tarfile's `data` filter); the archive's SHA-256 must match the
  spec's. The tree belongs to uid 1500 (`wafi` in the image). **Mtimes are
  kept**, because Cargo decides what to rebuild by them: git compares
  files by size and mtime only (`core.trustctime=false`,
  `core.checkStat=minimal`), so a checkout rewrites only the files that
  differ from the base; the files the previous job's source had changed
  or added are hashed first, and those the new source leaves with the
  same content get their old mtime back (the log says how many); and
  only files not yet owned by the job user are chown'ed. So a job that
  changes one file of a warm label rebuilds that file's crate and what
  depends on it, not the workspace.
- **The test data**: the suites the spec names (`--testdata`) are fetched
  into `/mnt/testdata` by the tree's `scripts/test/testdata/fetch.sh`, run
  in the job's image, one fetch at a time on the machine (`flock`);
  fetch.sh skips a suite that is there at its pin. The directory is shared
  by the machine's jobs, and a job may fetch more itself (`gate.sh` does).
- **The dependency bundle** (below).

**How a job runs.** As a container of the spec's image, named
`wafi-job-<id>`, user `wafi` (the image's), with Docker's init process as
PID 1 (signals reach the command, so a cancel stops it at once), and:

- `--cpuset-cpus` the slots' CPUs and `--memory` their memory (no swap);
  `CARGO_BUILD_JOBS` = their CPUs; open files 1,048,576;
- **fixed paths**: the tree `/mnt/src/<label>` at `/work/src`, the target
  directory `/mnt/target/<label>` at `/work/target`, the test data
  `/mnt/testdata` at `/work/testdata`, the machine's Cargo home
  `/mnt/cargo-home` at `~wafi/.cargo`; the job starts in
  `/work/src/<workdir>` with `CARGO_TARGET_DIR=/work/target`. Build
  scripts write absolute paths into the target directory (a native
  library's `-L` path, for example), so a target directory, or a dependency
  bundle made from one, is only valid at the path it was built at; with
  fixed paths, a bundle built for one label is valid for every label;
- the environment: `WAFI_TEST_DATA=/work/testdata` (and `TESTDATA`),
  `WAFI_TEST_GUARD_MODEL=/work/testdata/guard-model`, `WAFI_JOB_ID`,
  `WAFI_JOB_SLOT`, `WAFI_MACHINE`, on a rig `WAFI_RIG_PROXY`,
  `WAFI_RIG_CLIENT`, `WAFI_RIG_BACKEND` (the private IPs) and
  `WAFI_RIG_USER`, then the spec's `env`;
- on a rig, the rig's own SSH key and an SSH config for its three hosts in
  the job's `~/.ssh`: `ssh $WAFI_RIG_PROXY ...` signs in to the proxy host
  as its admin user, with passwordless sudo. The rig's hosts are stock
  Ubuntu: the job installs what each role needs there (the proxies,
  `wrk`, the backend's nginx: `scripts/perf/proxies/proxy.sh`,
  `client.sh`, `backend.sh`), and it all goes with the rig. No rig image
  is needed;
- the network: Docker's bridge, which cannot reach the instance metadata
  service; a rig's job gets the host's network (it drives its hosts over
  SSH and measures their traffic); a **privileged** job gets the host's network,
  `--privileged` (XDP programs, network namespaces, kTLS), the host's
  Docker socket and `/lib/modules`;
- its output (stdout and stderr) appended to a log file on the host,
  which the supervisor appends to `jobs/<id>/log` (lines of its own start
  with `[machine <time>]`; the log in storage stops at 4 GiB).

The end: `succeeded` (exit 0), `failed` with the exit code (and `out of
memory` when the container was killed for it), `failed` with reason
`timeout` (the container is stopped when it outlives `timeout_seconds`),
or `cancelled` when `jobs/<id>/cancel` appeared (the container is stopped:
SIGTERM, SIGKILL after 30 seconds). The supervisor then uploads the
results (`tar` of the spec's `results` paths that exist, relative to the
tree, zstd), writes the final status, saves the dependency bundle (below),
removes the container and releases the slots. The status blob
(`jobs/<id>/status.json`): `id`, `state`, `machine`, `vm`, `region`,
`slot`, `slots`, `started`, `ended`, `exit_code`, `reason`, `updated`;
metadata `state`, `owner`, `label`, `class`.

**Restarts.** The jobs are containers of their own: when the supervisor
restarts (a crash; systemd restarts it after 5 seconds), they go on, and it
follows them again from its state in `/var/lib/wafi-machine/jobs/`
(re-acquiring each slot's lease with the same id); a job it had taken but
not started yet is prepared and started again.

**Persistent directories** (`--persist`). Before the job, each named
directory is restored from `persist/<name>.tar.zst` into its path in the
tree (extracted with tarfile's `data` filter); after a job whose command
ran to its end, **whatever its exit code**, the directory is packed (tar,
zstd) and uploaded back: a fuzzing run that found a crash exits non-zero,
and its corpus is the one to keep. A job that was stopped (cancelled,
timed out, evicted, killed for memory) or never started saves nothing,
since a half-written directory is not worth keeping; the stored copy stays
the last complete one.

**Versions.** A machine runs the supervisor of the tree that created it,
so machines of different ages can run side by side. The supervisor writes
its version in the machine record (`supervisor`: 3 added `--persist`, 4
the host setup that keeps a job's `apt-get` from restarting Docker and the
supervisor). Every job needs at least `alloc.MIN_SUPERVISOR` (4): an older
machine gets no more work and deletes itself when idle. A job that uses a
newer field (`alloc.FEATURES`) is allocated only to machines whose
supervisor knows it, and a new machine is created when none does.

**Dependency bundles** ([build caches](#build-caches)). For each profile in
the spec's `cache` (the CLI's default: the class's `cache`): when the label's target
directory has no `<profile>/` yet (a cold start), the supervisor downloads
`cache/deps/<profile>-<key>.tar.zst`, where the key is the first 32
hexadecimal digits of the SHA-256 of `Cargo.lock`, the compiler's `rustc
-vV` (run in the job's image) and the profile, and extracts it:
`cargo-home/` into the machine's Cargo home (registry files that exist
already are kept) and `target/` into the label's target directory. After a
job that succeeded, when no bundle has that key yet, it makes one: the
Cargo registry and git checkouts, and `target/<profile>/{deps,build,.fingerprint}`
without the workspace's own crates (named by `cargo metadata --no-deps`, in
the image), and uploads it. Both of Cargo's layouts of a profile directory
are handled: before Cargo 1.101, `deps/lib<crate>-<hash>.rlib`,
`build/<package>-<hash>/` and `.fingerprint/<package>-<hash>/`; from 1.101
on, `build/<package>/<hash>/` for everything. Extraction uses Python's
tarfile `data` filter (no absolute paths, no `..`, no links out of the
directory, no device or set-user-id files).

**Spot eviction.** Every 5 seconds the supervisor reads the instance
metadata service's scheduled events. On a `Preempt` event for its VM
(Azure gives about 30 seconds), it marks the record `evicted`, and each
running job `evicted` with its log so far; `machine run` resubmits it
elsewhere.

**Idle.** When no job has run for the machine's `idle_minutes` (its
class's; an assignment counts as activity), or at once when the job that
ended was submitted with `--down` and nothing else runs, the supervisor
sets the record's state to
`deleting`, lists its slots once more (an assignment that arrived meanwhile
keeps the machine: it goes back to `ready`), moves the usage ledger's
`last_seen` on, deletes its slot blobs and the record, and deletes its VM
through Azure Resource Manager with its identity's
`wafi-machine-self-delete` role (a rig's client deletes all three VMs).
If the deletion fails, it marks itself `ready` again and retries 5 minutes
later; the reaper is the backstop.

**A rig's proxy and backend** run the supervisor without slots: every
minute they read the rig's record, and delete their own VM when it is gone
(after their first 15 minutes), `deleting`, `evicted`, or without a
heartbeat for `stale_minutes`.

## The reaper

[.github/workflows/machines-reaper.yml](../../.github/workflows/machines-reaper.yml)
runs `infra/machines/vms.py reap` at 7 and 37 minutes past every hour, and
by hand (`gh workflow run machines-reaper.yml --ref dev -f dry_run=true`).
It is the backstop for a supervisor that died or could not delete its VM.
`machine gc` runs the same rules by hand.

| It deletes | When |
| --- | --- |
| a machine (its VMs, record, slots; the jobs it ran are marked `failed`) | its record's heartbeat is older than `stale_minutes` (15) |
| | it is still `creating` 30 minutes after it was created |
| | it is `evicted` or `deleting` for 5 minutes |
| | it has had no job for `idle_minutes` + 30 minutes (it should have deleted itself) |
| | a job on it started more than the class's `max_hours` + 30 minutes ago |
| | it has VMs but no record, and the VMs are 30 minutes old |
| a record and its slots | no VM has its name (and it is not `creating` and young) |
| a temporary image-build VM | older than 6 hours |
| a NIC or public IP | attached to nothing |
| a managed disk | unattached for 30 minutes |
| a role assignment `wafi machine <vm>` | its VM is gone (the reaper's identity may delete the assignments of the machines' two roles, and nothing else) |

How it signs in, with no stored secret: the job runs in the GitHub
environment `machines`, which deploys from `dev` only, and asks GitHub for
an OIDC token; Azure exchanges it for a token of the managed identity
`wafi-machines-reaper`, whose federated credential accepts only the
token subject of this repository's environment `machines`:
`repo:huangyingting@24954047/wafi@1507851503:environment:machines` (the
repository uses GitHub's immutable subjects, which carry the owner's and
the repository's ids; setup.sh reads the prefix from
`gh api repos/huangyingting/wafi/actions/oidc/customization/sub`). A
pull request (from
a fork or not) runs on another ref and cannot use the environment, so it
can never get the token; the workflow also checks the repository and the
ref. The workflow's token has only `contents: read` and `id-token: write`.
The identity is a managed identity rather than an app registration: it
needs no directory permissions to create, and it lives and is deleted with
the resource group.

## Security and permissions

Roles, as `infra/machines/setup.sh` and `vms.py create` assign them:

| Who | Role | Scope | For |
| --- | --- | --- | --- |
| a person or agent using machines (`setup.sh --user`) | Virtual Machine Contributor | resource group `wafi-machines` | creating, listing and deleting VMs |
| | Network Contributor | resource group `wafi-machines` | the VMs' NICs and public IPs |
| | Virtual Machine Administrator Login | resource group `wafi-machines` | `az ssh` to a machine made with `vms.py create --ssh` (debugging only) |
| | Storage Blob Data Contributor | resource group `wafi-machines` (the storage account) | records, leases, jobs, bundles |
| | Reader | resource group `wafi-machines` | the role definitions |
| | Role Based Access Control Administrator, **conditioned**: it may only assign or delete the roles Storage Blob Data Contributor and `wafi-machine-self-delete` | resource group `wafi-machines` | giving each new machine's identity its two roles |
| | `wafi-machine-defender-free` (custom: `Microsoft.Security/pricings/read` and `write`) | resource group `wafi-machines` | setting each new VM's Defender for Servers pricing to Free |
| a machine's managed identity (system-assigned) | Storage Blob Data Contributor | the storage account | registering, leases, logs, results, bundles |
| | `wafi-machine-self-delete` (custom: read and delete a VM, NIC, public IP, disk) | its own VM, NIC and public IP (a rig's client: all three VMs') | deleting itself when idle |
| the reaper (managed identity `wafi-machines-reaper`; GitHub OIDC, environment `machines`, from `dev`) | Virtual Machine Contributor | resource group `wafi-machines` | deleting VMs and disks |
| | Network Contributor | resource group `wafi-machines` | deleting orphaned NICs and IPs |
| | Storage Blob Data Contributor | the containers `machines`, `slots`, `jobs` and `usage` only | reading records, deleting stale ones, marking lost jobs failed, ending deleted machines' hours in the usage ledger |
| | Role Based Access Control Administrator, **conditioned**: it may create none, and delete only assignments of Storage Blob Data Contributor and `wafi-machine-self-delete` | resource group `wafi-machines` | deleting the role assignments of machines that are gone |

- **Jobs are trusted.** Only people with the roles above can submit jobs,
  and a job runs repository code. A job in a container on Docker's bridge
  cannot reach the instance metadata service (an `iptables` rule in
  `DOCKER-USER`), so it cannot get the machine's identity's token; a
  **privileged** job (host network, `--privileged`, the host's Docker) can:
  it could then write to storage and delete its own machine, nothing else.
  Two jobs on one machine are separated by containers and cgroups for
  resources, not for a hostile job.
- **The spec is checked on the machine**: the supervisor runs only
  `ghcr.io/huangyingting/` images, paths that stay in the tree, and a
  commit id plus an archive in storage as the source; a job's command runs
  in its container, never in a shell of the host.
- **Nothing connects to a machine.** The network security group admits
  nothing from outside the region's VNet; the machines poll storage. A
  VM's admin account's key is thrown away when the VM is created; `az ssh`
  works only on a machine made with `vms.py create --ssh`. A rig's three
  VMs share an SSH key of their own, made at creation and existing only on
  them.
- The storage account has shared-key access off and anonymous access off;
  every access is an Entra identity's.
- GitHub-hosted runners never reach these machines, and there are no
  self-hosted runners: on a public repository, a pull request from a fork
  could run code on them. The reaper's identity can be used only by a
  workflow job in the `machines` environment, which deploys from `dev`
  only.

## Failures and what happens

| Failure | What happens |
| --- | --- |
| the agent disconnects or is killed | a running job goes on (the supervisor holds the lease); `machine logs -f <id>` reattaches. A job still waiting for a slot stays `queued` until `machine cancel` (its ticket expires within a minute) |
| the machine is evicted (Spot) | jobs marked `evicted` with their partial log; `machine run` resubmits once on another machine; leases expire within a minute |
| the supervisor dies, the machine hangs | leases expire within a minute (slots read free, the machine record goes stale); the reaper deletes the VM within 30 minutes |
| the supervisor restarts (a crash; systemd restarts it) | the jobs go on in their own units; it follows them again and takes their leases back with the same ids |
| a new machine's identity cannot reach storage yet (role assignments take a few minutes to apply) | the supervisor retries for up to 10 minutes; the record stays `creating`; a machine still `creating` after 30 minutes is deleted by the reaper |
| the idle deletion fails | the supervisor marks itself `ready` again and retries 5 minutes later; the reaper deletes a machine idle for `idle_minutes` + 30 minutes |
| no Spot capacity for any size of the class, or no quota | with no machine of the class to wait for, `machine run` says so and exits 3; with `--fallback github` a gate job runs on GitHub instead (`gh workflow run ci.yml --ref ci/<label>`); with machines of the class busy, it waits for them |
| two agents race for one slot | the slot's lease decides, right after allocation and before anything is copied; the loser allocates again. Two agents that choose the same new machine name: the create-only write of its record decides |
| a machine does not take an assigned job (its supervisor is dead or declines) | after 3 minutes (at once when it declines) the CLI releases the slot, avoids that machine for this request and allocates again; after three such machines it exits 3 |
| no Spot capacity or quota in a region | the next region in price order is tried; each attempt (region, outcome, message) is printed and kept in `status.json` (`attempts`) while the job is queued |
| a ticket's owner gives up | its ticket lease expires; the next allocator removes it |
| storage unreachable | nothing can be allocated; the CLI exits 3 and says why (no silent local fallback) |

## Cost

Nothing runs or is billed while no job runs, except the storage
(Spot prices of 2026-12-31, `[prices]` in the inventory):

| Item | Cost |
| --- | --- |
| Spot VMs | while a job runs, and `idle_minutes` after it: a `build` machine (D48ds_v5) US$0.54 an hour in centralindia (US$0.63 in southeastasia), a rig (three VMs) about US$0.32, a `quiet` machine US$0.05–0.09; at most `monthly_machine_hours` (400) machine-hours a month are started (the cost guard); `machine cost` reports the month |
| public IP, NIC | with their VM only (deleted with it); a Standard public IP is US$0.005 an hour |
| OS disk | none (ephemeral, on the VM's local disk); a size without a local disk gets a Premium SSD deleted with the VM |
| storage account `wafimachines` (leases, records, jobs for 30 days, dependency bundles for 14 days after their last use) | about US$1–5 a month, mostly the bundles; the requests well under a cent an hour (below) |
| Microsoft Defender | none: off for the storage account and each VM ([setting up](#setting-up-once)) |
| the job image | none (ghcr.io, public) |
| the reaper | none (GitHub Actions minutes of a public repository; a managed identity) |
| VNets, network security groups | none |

**Storage requests and cost.** Machines and CLIs coordinate through the
storage account, so every lease, poll and log line is a request; Azure
prices list and write requests at about US$0.05 per 10,000 and reads at a
twelfth of that (Standard LRS, hot tier). Per machine-hour, at most:

| Requests | How many | Why |
| --- | --- | --- |
| list slots (priced as writes) | about 700 | the supervisor looks for assignments every 5 s while jobs come and go, every 15 s after 2 minutes without one, and not at all while every slot is busy |
| lease renewals and record writes | about 400 | each held slot's lease every 20 s; the machine record every 60 s |
| log appends | up to 1,000 | every 2 s while there is output, every 10 s after a job's first 10 minutes |
| reads | a few hundred | the cancel check (10 s per job), a following CLI (3 s), status reads |

That is about one US cent per machine-hour at most, and far less when
idle. The busiest hour measured on 2026-12-31 had 1,777 transactions in
all. To check: `az monitor metrics list --resource <storage account id>
--metric Transactions --interval PT1H --aggregation Total`.

## Command reference: the contract for agents

`scripts/dev/machine` is Python 3 (standard library only) and drives Azure
through the `az` CLI. Every command takes `--json` (before or after the
command's name) for machine-readable output on stdout; messages and, with
`--json`, a followed log go to stderr. Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | success: the command did what it says; for `run` and `logs -f`, the job succeeded |
| 1 | the job failed (non-zero exit, timeout, cancelled, evicted twice), or a check of `doctor` failed |
| 2 | a usage or configuration error (a bad option, an unknown job id, an invalid `infra/machines.toml`) |
| 3 | the machines are unavailable: storage or Azure unreachable or refusing, no Spot capacity or quota, a machine that would not start |
| 130 | interrupted (Ctrl-C): a followed job goes on |

| Command | Does |
| --- | --- |
| `machine doctor` | checks what tier B needs and prints each missing piece with the command that fixes it: the `az` CLI and `git`; the Azure login and subscription; the resource group; every permission the CLI and `infra/machines/vms.py` use (read from Azure's effective-permissions API at the resource group and the storage account, so roles granted through groups count), with the role that grants it; each storage container; the free Spot quota of each region; `gh` for `--fallback github` |
| `machine run --class C [options] -- CMD...` | submits the job and follows its log until it ends; exits 0 when the job succeeded, 1 when it did not (the job's exit code is printed, and in `--json`) |
| `machine submit --class C [options] -- CMD...` | the same, but returns once the job runs on a machine, printing its id (it waits in the queue first when no slot is free) |
| `machine status [ID] [--all] [--days N]` | one job (state, machine, exit code, command, commit), or the caller's jobs of the last N days (2), or everyone's with `--all` |
| `machine logs [-f] ID` | the job's log; `-f` follows it until the job ends (reattaching after a disconnect) and exits like `run` |
| `machine fetch ID [--dest DIR]` | downloads the log, `status.json` and the results into `~/wafi-work/machines/ID/` |
| `machine cancel ID` | stops a job (see [jobs](#jobs)); exits 0 once it has stopped |
| `machine list` | machines with their state, size, address, warm labels and slots (job, owner, label), and the waiting tickets |
| `machine up CLASS [--cpu F]` / `machine down MACHINE [--force]` | create a machine ahead of time and wait until it is ready / delete one now (`--force` when it still runs jobs) |
| `machine image` | the container image each class's jobs run in, as `infra/machines.toml` pins it (each class its own, by digest) |
| `machine cost [--month YYYY-MM] [--prices]` | the month's machine-hours and their Spot price per class and owner (hours from the usage ledger, prices from `[prices]` in `infra/machines.toml` with their date and source), against the monthly cap; `--prices` prints a fresh `[prices]` table from the Azure Retail Prices API |
| `machine gc [--dry-run]` | what the reaper does, by hand (see [machine lifecycle](#machine-lifecycle)) |
| `machine gc --azure` | lists, without deleting, anything of the machines outside their resource group, role assignments of machines that are gone, extensions on machines, and Defender settings on their resources that are not off; exits 1 when it finds any |

Options of `run` and `submit`:

| Option | Default | Meaning |
| --- | --- | --- |
| `--class C` | required | `build`, `quiet`, `rig`, `fuzz` or `soak` (one 8-vCPU machine for a day-long soak) |
| `--label L` | the worktree's directory name, lower-cased | the worktree's label: its directories on the machine and its warm machine |
| `--priority P` | `interactive` | `gate`, `interactive`, `measure` or `batch` |
| `--cpu F` | the class's `default_cpu` | the CPU family of a `quiet` machine (`icelake`, `zen4`, `cobalt`) |
| `--timeout D` | the class's `max_hours`, else 4 h | stop the job after `D` (`90m`, `2h`, `3600`) |
| `--results PATH` (repeatable) | none | a path relative to the worktree to keep as the job's results |
| `--env NAME=VALUE` (repeatable) | none | the job's environment |
| `--down`, `--no-down` | the class's `down`: on for `quiet`, `rig` and `fuzz`, off for `build` | when the job ends and nothing else runs on the machine, the machine deletes itself at once instead of staying `idle_minutes` (`down` in `spec.json`); for one-off work: a measurement, a fuzz campaign, a rig run, a test of the machines themselves |
| `--privileged` | on for `scripts/test/gate.sh` with its `e2e` step (or no step: all of them), off otherwise | run the job with the machine's privileges: the end-to-end tests load XDP programs, make network namespaces, use kTLS and run Docker (`privileged` in `spec.json`) |
| `--image REF` | the class's image, pinned by digest in `infra/machines.toml` | run in another container image, to try one before pinning it: a tag or a digest, and only from `ghcr.io/huangyingting/` (anything else is a usage error; the supervisor checks it again) |
| `--testdata SUITE[,SUITE...]` | none | the test data suites the job needs, by their names in `scripts/test/testdata/fetch.sh` (`json`, `crs`, `guard_model`, ...); the machine fetches only those (`testdata` in `spec.json`) |
| `--cache PROFILE` (repeatable) | the class's `cache`: `gate` for `build` (gate.sh and quick.sh build with Cargo's `[profile.gate]`), `release` for the others | Cargo profiles whose dependency bundle the supervisor restores and saves |
| `--persist NAME=PATH` (repeatable) | none | a directory of the tree kept in storage across machines and jobs (`persist/NAME.tar.zst`, a container without a lifecycle rule): restored into `PATH` before the job, saved back when its command ran to its end, whatever its exit code (not when cancelled, timed out or evicted); for what must outlive a machine, such as fuzz corpora (`--persist fuzz-corpus=fuzz/corpus`). Needs a machine whose supervisor is version 3 or later; every job needs 4 or later anyway (allocation picks one) |
| `--tree DIR` | the git worktree around the current directory | the worktree whose state the job runs (see [the source](#jobs)) |
| `--fallback github` | off | for a gate job (`--priority gate` or `scripts/test/gate.sh`): when the machines are unavailable, push the worktree's `HEAD` to its own branch `ci/<label>` (replacing it), run `gh workflow run ci.yml --ref ci/<label>` and follow that run instead. It says so, and says that uncommitted changes are not in that run; the whole gate runs, not the given command |
| `--cancel-on-exit` (`run` only) | off | Ctrl-C cancels the job instead of detaching |

Examples:

```bash
scripts/dev/machine doctor
scripts/dev/machine run --class build -- cargo test --release -p wafi-http
scripts/dev/machine run --class build --priority gate --fallback github -- scripts/test/gate.sh test
id=$(scripts/dev/machine submit --class fuzz --priority batch --results fuzz/artifacts -- fuzz/run.sh 3600)
scripts/dev/machine logs -f "$id"; scripts/dev/machine fetch "$id"
```

The code is in `scripts/dev/machinelib/`: `alloc.py` (allocation),
`jobs.py` (the job flow), `source.py` (the source archive),
`storage.py` (`az storage blob`), `cloud.py` (`infra/machines/vms.py` and
the Spot quota), `records.py` (records in storage), `cost.py` (the usage
ledger, the monthly cap, prices), `doctor.py`, `cli.py`. Its unit tests (`python3 -m unittest discover -s
scripts/dev/machinelib/tests -t scripts/dev`) run the allocation rules and
the job flow against fakes of storage, Azure and the supervisor; they run
in CI's lint job and in `scripts/test/quick.sh` when these files change.
`WAFI_MACHINES_LIVE=1` adds tests of the storage layer against the real
account.

## Migration from the old scripts

| Old (removed) | Now |
| --- | --- |
| `vm.sh <label> <tree> [steps]`, `gates.sh` | `machine run --class build --priority gate -- scripts/test/gate.sh [steps]` |
| `vm-cargo.sh <tree> -- <args>`, `build-bin.sh` | `machine run --class build -- cargo <args>` (`--results` keeps what the job wrote in the tree) |
| `scripts/test/quick.sh --vm`, `scripts/test/coverage.sh --vm` | `scripts/test/quick.sh --machine`; `machine run --class build -- scripts/test/coverage.sh` ([testing.md](testing.md#coverage)) |
| `daily.sh` (on the development machine) and `daily-vm.sh` (on the build VM) | `machine run --class fuzz --priority batch --persist fuzz-corpus=fuzz/corpus ... --results daily -- scripts/dev/daily.sh daily` (and the nightly workflow on GitHub) |
| `scripts/perf/micro/cg.sh <label> <tree> ...` | `machine run --class build -- scripts/perf/micro/cg.sh ...` |
| `verify-vm.sh` | `machine run --class quiet --cpu zen4 -- ...` (the WAF engine comparison: [waf-engine.md](../benchmarks/waf-engine.md)) |
| fuzz's `vm.sh` | `machine run --class fuzz --results fuzz/artifacts ... -- fuzz/run.sh ...` ([fuzz/README.md](../../fuzz/README.md)) |
| `vm-ensure.sh`, `vm-select.sh`, `build-vm-up.sh`, `build-vm-provision.sh`, `fetch-result.sh` | nothing: machines are created, provisioned (the job image) and chosen by the scheduler; `machine fetch` brings results back |
| `vm-idle.sh` (cron on one machine) | the supervisor's idle deletion and the reaper |
| `rig-lease.sh`, `rig-idle.sh`, the proxy kit's `up.sh` and `RIG=n` | `machine run --class rig -- scripts/eval/all.sh ...` or `-- scripts/perf/proxies/all.sh ...`: the job runs on the rig's client and reaches its hosts through `scripts/perf/proxies/hosts.sh`; `scripts/eval/parallel.sh` starts a rig job per scenario ([evaluation.md](../benchmarks/evaluation.md#running-it)) |
| the XDP kit's `rig.sh` and `run.py` (VMs of their own, driven by run-command) | `machine run --class rig -- scripts/perf/xdp/xdp.py <out>` (the floods; the proxy comparison is the proxy kit's) |

The old scripts were removed on 2026-12-31, once their uses had moved.
build-and-rigs.md is a pointer to this document.
