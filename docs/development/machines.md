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
- [Setting up (once)](#setting-up-once)
- [Images](#images)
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

Every class, size and limit is in one file in the repository,
[infra/machines.toml](../../infra/machines.toml), read by the CLI, the
setup, the image build, `vms.py` (machine creation) and the reaper. As of
2026-12-31:

```toml
[defaults]
subscription = "b99b5b7c-8c21-4203-863a-84cce54de7c0"
location = "southeastasia"
resource_group = "wafi-machines"        # machines, images, storage, identities
vnet = "/subscriptions/b99b5b7c-8c21-4203-863a-84cce54de7c0/resourceGroups/agentos/providers/Microsoft.Network/virtualNetworks/AgentOS-vnet"
subnet = "default"
storage_account = "wafimachines"         # Entra auth only, no keys
gallery = "wafi_machines"
nsg = "wafi-machines-nsg"                # no inbound rules of its own (Azure's defaults: the VNet only)
idle_minutes = 20                        # a machine with no job for this long deletes itself
lease_seconds = 60                       # slot lease length; renewed every 20 s
heartbeat_seconds = 60                   # the supervisor rewrites the machine record this often
stale_minutes = 15                       # the reaper deletes a machine whose record is older than this
max_jobs_per_owner = 2

# Sizes are tried in order (Spot capacity, quota). Every size listed has a
# local disk, so the OS disk is ephemeral (on that disk) and /mnt is fast;
# infra/machines/vms.py falls back to a managed OS disk deleted with the VM
# for a size without one.
[class.build]
sizes = ["Standard_D48ds_v5", "Standard_D48ads_v5", "Standard_D32ds_v5"]
max = 2
slots = 2                                # cores and memory split evenly
image = "build"
max_hours = 24

[class.quiet]
sizes_by_cpu = { icelake = "Standard_D8ds_v5", zen4 = "Standard_D8ads_v6", cobalt = "Standard_D8pds_v6" }
default_cpu = "icelake"
images_by_cpu = { cobalt = "build-arm64" }
max = 3
slots = 1                                # exclusive: nothing else runs on a measuring machine
image = "build"
max_hours = 12

[class.rig]
max = 2
slots = 1                                # the job runs on the client; proxy and backend are driven from there
roles = { proxy = "Standard_D4ds_v5", client = "Standard_D16ds_v5", backend = "Standard_D8ds_v5" }
image = "rig"
max_hours = 12

[class.fuzz]
sizes = ["Standard_D48ds_v5", "Standard_D48ads_v5"]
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

- The job runs as a transient systemd service of the user `wafi` with the
  slot's CPUs and memory, `CARGO_BUILD_JOBS` set to the slot's cores, its
  tree at `/work/src` and its target directory at `/work/target`
  (`CARGO_TARGET_DIR`; bind mounts of `/mnt/src/<label>` and
  `/mnt/target/<label>`), as [the supervisor](#the-supervisor) describes.
  The command is any command of the repository, typically
  `scripts/test/gate.sh`, `fuzz/run.sh`, a benchmark script.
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

- **Created** by [`vms.py create`](#creating-and-deleting-machines-inframachinesvmspy)
  from the class's image in the gallery: a Spot VM (eviction policy
  **Delete**) with an **ephemeral OS disk** on the VM's local disk (no
  managed disk to pay for), and a NIC and public IP whose delete option is
  set, so deleting the VM deletes them. The public IP admits nothing (the
  network security group admits only the VNet); it gives the VM outbound
  internet (apt, crates.io, GitHub). Creating a machine takes a few
  minutes.
- **The image** holds what every job needs (see [images](#images)); it is
  rebuilt with `machine image build <class>` when its files change, and the
  Rust toolchains are updated when a machine boots, so an older image does
  not drift.
- **Ready**: the [supervisor](#the-supervisor) registers the machine (state
  `ready`) and rewrites its record every minute (the heartbeat).
- **Idle**: the supervisor deletes its own VM after `idle_minutes` with no
  job. Its managed identity has a custom role on that VM (and its NIC and
  public IP) only, which allows deleting them and nothing else.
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
| dependency bundle | the compiled third-party crates and the Cargo registry, for one `Cargo.lock`, toolchain and profile | `cache/deps/<profile>-<key>.tar.zst` in storage, key = the first 32 hexadecimal digits of the SHA-256 of `Cargo.lock`, `rustc -vV` and the profile | 3–8 GB each; deleted 14 days after last use |
| GitHub CI | `Swatinem/rust-cache` | GitHub's Actions cache (10 GB per repository; saved from `dev` only) | ≤ 10 GB |

A job whose target directory is cold first downloads the bundle for its key
(same region: about a minute for 5 GB), so only the workspace's own crates
are compiled. After a job on a new key succeeds, the supervisor uploads a
bundle for it ([the supervisor](#the-supervisor) has the details). A bundle
made under one label is valid under every other because every job sees its
target directory at the same path, `/work/target`: build scripts write
absolute paths into the target directory. A shared compiler cache (sccache) would also cache WaFi's
own crates, but its Azure backend authenticates with an account key, which
the tenant forbids; it is not used unless that changes.

## Setting up (once)

`infra/machines/setup.sh` creates everything the machines need in Azure, or
checks that it is there. It is idempotent: every item prints `=` when it is
already right and `+` when it was created or corrected, and a second run
ends with `setup.sh: 0 changes`. It needs Owner (or Contributor and User
Access Administrator) on the subscription.

```bash
infra/machines/setup.sh                         # Azure; the signed-in user gets the user roles
infra/machines/setup.sh --user someone@example.com --user <object id>   # more users
infra/machines/setup.sh --github                # also the reaper's GitHub environment
```

| What | Name | Settings |
| --- | --- | --- |
| resource group | `wafi-machines` (southeastasia) | everything below, and the machines |
| storage account | `wafimachines` | Standard_LRS, StorageV2; shared-key access **off** (the tenant forbids account keys), anonymous blob access off, HTTPS only, TLS 1.2; last-access tracking on |
| containers | `slots`, `machines`, `tickets`, `jobs`, `cache` | private ([storage layout](#storage-layout)) |
| lifecycle rules | `jobs-30-days`, `cache-14-days-unread`, `tickets-1-day` | `jobs/` deleted 30 days after the last write; `cache/` 14 days after the last read; `tickets/` 1 day after the last write ([infra/machines/lifecycle.json](../../infra/machines/lifecycle.json)) |
| image gallery | `wafi_machines` | image definitions `build` (x64), `rig` (x64), `build-arm64` (Arm64): Linux, generalized, Hyper-V generation 2, Trusted Launch supported, accelerated networking |
| network security group | `wafi-machines-nsg` | no rules of its own: Azure's defaults admit traffic from inside the VNet only; setup.sh fails if someone added an inbound rule |
| custom role | `wafi-machine-self-delete` | read and delete a VM, a NIC, a public IP and a disk, nothing else ([infra/machines/self-delete-role.json](../../infra/machines/self-delete-role.json)); assignable only in `wafi-machines`, assigned per machine on its own resources |
| managed identity | `wafi-machines-reaper` | the reaper's Azure identity, with a federated credential that trusts GitHub's OIDC tokens for this repository's environment `machines` only ([the reaper](#the-reaper)) |
| role assignments | see [security and permissions](#security-and-permissions) | for the reaper's identity and each user |
| GitHub environment (`--github`) | `machines` in `huangyingting/wafi` | deployments from `dev` only; variables `AZURE_CLIENT_ID` (the reaper identity's), `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` (not secrets: identifiers) |

After setup, build the images once (next section); a machine of a class
can only be created when its image has a version.

## Images

A machine boots from its class's image in the gallery, so a new machine is
ready in a few minutes with nothing to install. There are three image
definitions: `build` (used by the `build`, `quiet` and `fuzz` classes),
`build-arm64` (the `quiet` class's `cobalt` CPU, an Arm VM) and `rig`.

```bash
scripts/dev/machine-image/build.sh build        # or rig, build-arm64; about 30 minutes
```

```mermaid
flowchart LR
    tmp["temporary Spot VM<br/>Ubuntu 24.04, managed OS disk,<br/>SSH key made for this build"] --> prov["provision.sh as root:<br/>packages, user wafi, Rust,<br/>test data, the supervisor"]
    prov --> gen["deprovision (waagent, cloud-init clean),<br/>deallocate, generalize"]
    gen --> cap["capture: gallery version<br/>year.monthday.hourminute"]
    cap --> prune["delete the older versions,<br/>the temporary VM and the key"]
```

`build.sh` copies the working tree (tracked and new files, not ignored
ones) to the temporary VM, so an image can be built from uncommitted
changes. Every machine has the image's name, version and the commit it
was built from in `/opt/wafi-machine/image`; the supervisor puts it in the
machine record (`image`). A build that is interrupted leaves its temporary VM (tag
`wafi-image-build`), which the reaper deletes after 6 hours. Only the
newest version of each definition is kept (images are billed by size).
Rebuild an image when [provision.sh](../../scripts/dev/machine-image/provision.sh)
or the supervisor changes, and about monthly for the operating system's
updates; the Rust toolchains are updated when a machine boots.

What the images hold ([provision.sh](../../scripts/dev/machine-image/provision.sh)):

| Image | Contents |
| --- | --- |
| every image | Ubuntu 24.04 with the updates of the build day; the job user `wafi` (uid 1500, passwordless sudo: the gate's XDP and Redis steps need it, and jobs are trusted, see [security](#security-and-permissions)); open files 1,048,576; `curl jq rsync zstd git python3 sysstat`; the supervisor in `/opt/wafi-machine/` with its unit `wafi-machine-supervisor.service` and `/usr/local/bin/wafi-job`; `/work/src` and `/work/target` (the jobs' fixed paths) |
| `build`, `build-arm64` | build-essential, clang, lld, cmake, pkg-config, valgrind, Redis (the service off: tests start their own), libpcre2 and libfuzzy (the regex and ssdeep reference programs), libssl, Docker (`wafi` in its group); Node.js 24 and Go 1.26 (pinned, checksums checked); Chrome (x64 only: the console smoke test); the kernel TLS module loaded at boot; for `wafi`: Rust stable (clippy, rustfmt, llvm-tools, wasm32-wasip1) and nightly, cargo-fuzz, cargo-llvm-cov, cargo-nextest, cargo-deny 0.22.0; in `/opt/wafi/testdata`: every suite of [fetch.sh](../../scripts/test/testdata/fetch.sh), the guard model (`fetch.sh guard_model`), and the PCRE2 and ssdeep reference programs (`pcre-ref.sh`, `ssdeep-ref.sh`) |
| `rig` | what [scripts/perf/proxies/](../../scripts/perf/proxies/) installs on each role, installed once for all of them: nginx with ModSecurity, HAProxy, Envoy and coraza-proxy-wasm (their latest releases on the build day), Caddy built with coraza-caddy, wrk, wrk2, h2load, the backend's slow upstream (`slow.go`), Go; the roles' scripts in `/opt/wafi-machine/rig/`; `wafi-rig-role.service`, which applies the VM's role at boot from its `wafi-role` tag ([rig-role.sh](../../scripts/dev/machine-image/rig-role.sh)): the kernel limits on every role, the nginx upstream on the backend; the proxy's servers are configured by the job (`proxy.sh` needs the gateway binary under test and the backend's address) |

## Creating and deleting machines: infra/machines/vms.py

`infra/machines/vms.py` is the one place that creates and deletes machines
in Azure; `scripts/dev/machine` calls it (`machine up`, and allocation when
it needs a machine; `machine down`; `machine gc`), and the reaper runs its
`reap`. It talks to Azure Resource Manager directly with the caller's
`az login` token.

```bash
infra/machines/vms.py create build [--name build-1] [--size Standard_D48ds_v5] [--idle-minutes 5]
infra/machines/vms.py create quiet --cpu zen4
infra/machines/vms.py create rig [--size proxy=Standard_D4ds_v5+client=Standard_D16ds_v5+backend=Standard_D8ds_v5]
infra/machines/vms.py delete build-1
infra/machines/vms.py reap --dry-run
```

`create` does, in order:

1. **The record.** `machines/<name>` is the lock on the name: the CLI
   writes it (state `creating`, create-only) before calling `create`,
   which adopts it; called alone, `create` writes it create-only itself.
2. **The VMs**, in parallel for a rig, each tried on the class's sizes in
   order: a size Azure has no Spot capacity or quota for is skipped. Each
   VM is a Spot VM (eviction policy **Delete**, no maximum price) from the
   class's image, with:
   - an **ephemeral OS disk** on the size's local disk (`ResourceDisk`,
     or `NvmeDisk` for the v6 sizes), so there is no managed disk to pay
     for; a size without a local disk gets a Premium SSD that is deleted
     with the VM;
   - one NIC in `AgentOS-vnet`/`default` with the security group
     `wafi-machines-nsg` and a Standard public IP (outbound internet only:
     the subnet has no default outbound access), both with delete option
     **Delete**, so deleting the VM deletes them;
   - Trusted Launch (secure boot, virtual TPM);
   - a system-assigned managed identity;
   - an admin account `wafiadmin` whose only key is thrown away at once
     (Azure requires one; logins are Entra ID's);
   - tags, which configure the supervisor: `wafi-machine`, `wafi-class`,
     `wafi-role` (`main`, or `proxy`, `client`, `backend`), `wafi-slots`,
     `wafi-idle-minutes`, `wafi-max-hours`, `wafi-storage`,
     `wafi-lease-seconds`, `wafi-stale-minutes`, `wafi-instance` (the
     record's creation time, which tells one machine of a name from the
     next), `wafi-size`;
   - for a rig, a cloud-init file that gives the user `wafi` on all three
     VMs an SSH key made for this rig, so that the job on the client drives
     the proxy and the backend (`ssh $WAFI_RIG_PROXY ...`); the key exists
     nowhere else.
3. **The record again**, with the VMs (role, name, resource id, private
   IP) and the size, written before the identities can reach storage, so
   the supervisor finds it complete.
4. **The identities' roles**: Storage Blob Data Contributor on the storage
   account, and `wafi-machine-self-delete` on the VM, its NIC and its
   public IP (for a rig, the client's identity on all three VMs'). Each
   assignment's description is `wafi machine <vm>`, which lets a later
   `reap` by a user remove the assignments of deleted machines.
5. **The Entra SSH extension** (`AADSSHLoginForLinux`), and waits until it
   is installed: `az ssh` works from then on.

It prints one JSON line, `{"name", "class", "size", "vms": [{"role", "vm",
"id", "ip"}]}`, and exits 0; the supervisor marks the record `ready` a
minute or two later. On failure it deletes the VMs it made, prints
`{"error": "capacity" | "quota" | "error", "message": ...}` and exits 3
(capacity, quota) or 1.

`delete <name>` deletes the machine's VMs (with their NICs, IPs and disks),
its record and its slot blobs, and marks the jobs its record lists as
running `failed` ("machine deleted").

## The supervisor

The supervisor ([scripts/dev/machine-supervisor/supervisor.py](../../scripts/dev/machine-supervisor/supervisor.py),
Python 3, standard library only) is a systemd service on every machine,
`wafi-machine-supervisor.service`, running as root. It reads its settings
from the VM's tags (the instance metadata service) and reaches storage and
Azure with the VM's managed identity (tokens from the instance metadata
service; no key, no `az`).

```mermaid
sequenceDiagram
    participant C as CLI (over SSH)
    participant S as supervisor
    participant U as job unit (systemd)
    participant B as storage
    S->>B: register: machines/NAME (ready), slots/NAME/0..n-1
    C->>S: sudo wafi-job ping (idle clock)
    C->>S: sudo wafi-job start ID N
    S->>B: read jobs/ID/spec.json, acquire slots/NAME/N (the spec's lease id)
    S->>B: status starting, create jobs/ID/log
    S->>B: restore the dependency bundle (a cold target)
    S->>U: systemd-run as wafi, CPUs and memory of slot N
    S->>B: status running
    loop until the unit ends
        S->>B: append the log (2 s, after 10 minutes 10 s)
        S->>B: renew the lease (20 s), check jobs/ID/cancel (10 s)
        S->>B: rewrite the record: heartbeat (60 s)
    end
    S->>B: results.tar.zst, then status succeeded or failed
    S->>B: save the dependency bundle (new key, success only)
    S->>B: release the lease
```

**Registering.** It starts after cloud-init's last stage (the local disk
is mounted on `/mnt` then; the unit is wanted by `cloud-init.target`,
because cloud-init's last stage runs after `multi-user.target`). At boot it
updates the Rust toolchains (`rustup update`,
at most 10 minutes; a failure is only logged), then reads its record,
creates its slot blobs and rewrites the record with state `ready`. A new
identity's storage role can take a few minutes to apply; it retries for up
to ten. From then on it rewrites the record every 60 seconds (the
`heartbeat`), and on every change of its jobs.

**The machine record** (`machines/<name>`, JSON; the fields allocation
reads are mirrored in the blob's metadata: `class`, `state`, `slots`,
`size`, `labels` comma-separated, `private_ip`, `created`, `heartbeat`):

| Field | Meaning |
| --- | --- |
| `name`, `class`, `size` | the machine; a rig's size is per role (`{"proxy": ..., "client": ..., "backend": ...}`; in metadata `proxy=...+client=...+backend=...`) |
| `vms` | `[{"role", "vm", "id", "ip"}]`: role `main`, or a rig's `proxy`, `client`, `backend`; Azure name, resource id, private IP |
| `state` | `creating` (vms.py), `ready`, `deleting` (idle: deleting itself), `evicted` (a Spot eviction notice) |
| `created`, `heartbeat`, `last_job_end` | times, RFC 3339 UTC (`2026-12-31T10:00:00Z`) |
| `slots`, `cpus_per_slot`, `memory_mb_per_slot` | the slots and each one's share |
| `jobs` | `{"0": "<job id>" or null, ...}`: what each slot runs |
| `labels` | the labels whose build output (`/mnt/target/<label>`) the machine holds |
| `idle_minutes`, `max_hours` | the class's limits, as the machine was created with them |
| `image`, `supervisor` | the image's name, version and commit (`build 2026.1231.233 <commit>`); the supervisor's version |

**Slots.** The cores are split evenly in contiguous ranges (a 48-core
machine with 2 slots: CPUs 0–23 and 24–47), the memory less a reserve for
the system (2 GiB and 5%) likewise.

**Starting a job** (`sudo wafi-job start <id> <slot>`). The supervisor
reads `jobs/<id>/spec.json` from storage (the spec is the only source of
the command) and checks it: the class is the machine's; the label matches
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`; the command is a non-empty list of
strings (run directly, no shell); `env` maps names to strings; `workdir`
and `results` are relative paths that stay inside the tree; `cache` lists
profile names; `timeout_seconds` is positive (at most the class's
`max_hours`, which is also the default); `lease_id` is a UUID. The job's
status must still be `queued`, and the tree `/mnt/src/<label>` must exist
(the CLI copied it). It then acquires the slot's lease with the spec's
`lease_id` (the CLI holds that lease while it copies the tree; acquiring
with the same id takes it over) and sets the slot's metadata (`job`,
`owner`, `label`, `since`). `wafi-job` exits 0 when the job started
(printing `{"job", "slot", "unit", "machine"}`), 75 when the slot is busy
or leased by someone else, 2 on a bad request, 1 otherwise.

**How a job runs.** As a transient systemd service, `wafi-job-<id>`, user
`wafi`, with:

- `AllowedCPUs=` the slot's CPUs and `MemoryMax=` its memory (no swap);
  `CARGO_BUILD_JOBS` = its CPUs;
- **fixed paths**: the tree `/mnt/src/<label>` is bind-mounted at
  `/work/src` and the target directory `/mnt/target/<label>` at
  `/work/target`; the job starts in `/work/src/<workdir>` with
  `CARGO_TARGET_DIR=/work/target`. Build scripts write absolute paths into
  the target directory (a native library's `-L` path, for example), so a
  target directory, or a dependency bundle made from one, is only valid at
  the path it was built at; with fixed paths, a bundle built for one label
  is valid for every label;
- the environment: `HOME=/home/wafi`, `TMPDIR=/mnt/tmp/<id>`, `PATH` with
  Rust and Go, `WAFI_TEST_DATA=/opt/wafi/testdata`,
  `WAFI_TEST_GUARD_MODEL=/opt/wafi/testdata/guard-model`, `WAFI_JOB_ID`,
  `WAFI_JOB_SLOT`, `WAFI_MACHINE`, on a rig `WAFI_RIG_PROXY`,
  `WAFI_RIG_CLIENT`, `WAFI_RIG_BACKEND` (the private IPs), then the spec's
  `env`;
- `RuntimeMaxSec=` the timeout; output (stdout and stderr) appended to
  `/var/log/wafi-jobs/<id>.log`, which the supervisor appends to
  `jobs/<id>/log` (lines of its own start with `[machine <time>]`; the log
  in storage stops at 4 GiB).

The end: `succeeded` (exit 0), `failed` with the exit code, or `failed`
with a reason (`timeout`, a signal, `oom-kill`); `cancelled` when
`jobs/<id>/cancel` appeared or `sudo wafi-job cancel <id>` was run (the
unit is stopped: SIGTERM, SIGKILL after 30 seconds). The supervisor then
uploads the results (`tar` of the spec's `results` paths that exist,
relative to the tree, zstd), writes the final status, saves the dependency
bundle (below), stops what the job left running, and releases the slot.
The status blob (`jobs/<id>/status.json`): `id`, `state`, `machine`, `vm`,
`slot`, `started`, `ended`, `exit_code`, `reason`, `updated`; metadata
`state`, `owner`, `label`, `class`.

**Restarts.** The jobs are units of their own: when the supervisor
restarts (a crash; systemd restarts it after 5 seconds), they go on, and it
follows them again from its state in `/var/lib/wafi-machine/jobs/`
(re-acquiring each slot's lease with the same id).

**Dependency bundles** ([build caches](#build-caches)). For each profile in
the spec's `cache` (the CLI's default: `release`): when the label's target
directory has no `<profile>/` yet (a cold start), the supervisor downloads
`cache/deps/<profile>-<key>.tar.zst`, where the key is the first 32
hexadecimal digits of the SHA-256 of `Cargo.lock`, the compiler's `rustc
-vV` and the profile, and extracts it: `cargo-home/` into `~wafi/.cargo`
(registry files that exist already are kept) and `target/` into the
label's target directory. After a job that succeeded, when no bundle has
that key yet, it makes one: the Cargo registry and git checkouts, and
`target/<profile>/{deps,build,.fingerprint}` without the workspace's own
crates (named by `cargo metadata --no-deps`), and uploads it. Both of
Cargo's layouts of a profile directory are handled: before Cargo 1.101,
`deps/lib<crate>-<hash>.rlib`, `build/<package>-<hash>/` and
`.fingerprint/<package>-<hash>/`; from 1.101 on, `build/<package>/<hash>/`
for everything. Extraction
uses Python's tarfile `data` filter (no absolute paths, no `..`, no links
out of the directory, no device or set-user-id files).

**Spot eviction.** Every 5 seconds the supervisor reads the instance
metadata service's scheduled events. On a `Preempt` event for its VM
(Azure gives about 30 seconds), it marks the record `evicted`, and each
running job `evicted` with its log so far; `machine run` resubmits it
elsewhere.

**Idle.** When no job has run, and no `wafi-job` request came, for the
machine's `idle_minutes`, the supervisor sets the record's state to
`deleting`, deletes its slot blobs and the record, and deletes its VM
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
| a role assignment `wafi machine <vm>` | its VM is gone (only when a user runs `reap`: the reaper's identity has no right to delete role assignments) |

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
| | Virtual Machine Administrator Login | resource group `wafi-machines` | `az ssh` to a machine, with sudo (Entra ID login) |
| | Storage Blob Data Contributor | resource group `wafi-machines` (the storage account) | records, leases, jobs, bundles |
| | Reader | resource group `wafi-machines` | the gallery's images, the role definitions |
| | Role Based Access Control Administrator, **conditioned**: it may only assign or delete the roles Storage Blob Data Contributor and `wafi-machine-self-delete` | resource group `wafi-machines` | giving each new machine's identity its two roles |
| | Virtual Machine Contributor | the subnet `AgentOS-vnet/default` (resource group `agentos`) | joining the machines' NICs to the shared subnet |
| a machine's managed identity (system-assigned) | Storage Blob Data Contributor | the storage account | registering, leases, logs, results, bundles |
| | `wafi-machine-self-delete` (custom: read and delete a VM, NIC, public IP, disk) | its own VM, NIC and public IP (a rig's client: all three VMs') | deleting itself when idle |
| the reaper (managed identity `wafi-machines-reaper`; GitHub OIDC, environment `machines`, from `dev`) | Virtual Machine Contributor | resource group `wafi-machines` | deleting VMs and disks |
| | Network Contributor | resource group `wafi-machines` | deleting orphaned NICs and IPs |
| | Storage Blob Data Contributor | the containers `machines`, `slots` and `jobs` only | reading records, deleting stale ones, marking lost jobs failed |
| building an image (`build.sh`) | Contributor (or Owner) | resource group `wafi-machines` | the temporary VM and the gallery's image versions |

- **Jobs are trusted.** Only people with the roles above can submit jobs,
  and a job runs repository code as `wafi`, who has sudo on its machine
  (the gate needs it). A job can therefore use its machine's identity (any
  process on a VM can ask the instance metadata service for a token): write
  to storage and delete its own machine, nothing else. Two jobs on one
  machine are separated by cgroups for resources, not for security.
- SSH uses Entra ID login (`az ssh vm` / `az ssh config`), so no SSH key is
  handed out or stored: a VM's admin account's key is thrown away when the
  VM is created. The network security group admits nothing from outside
  the VNet, and the CLI reaches a machine's private IP from inside it. A
  rig's three VMs share an SSH key of their own for the job user, made at
  creation and existing only on them.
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
| the agent disconnects or is killed | the job goes on; the supervisor holds the lease; `machine logs -f <id>` reattaches |
| the machine is evicted (Spot) | jobs marked `evicted` with their partial log; `machine run` resubmits once on another machine; leases expire within a minute |
| the supervisor dies, the machine hangs | leases expire within a minute (slots read free, the machine record goes stale); the reaper deletes the VM within 30 minutes |
| the supervisor restarts (a crash; systemd restarts it) | the jobs go on in their own units; it follows them again and takes their leases back with the same ids |
| a new machine's identity cannot reach storage yet (role assignments take a few minutes to apply) | the supervisor retries for up to 10 minutes; the record stays `creating`; a machine still `creating` after 30 minutes is deleted by the reaper |
| the idle deletion fails | the supervisor marks itself `ready` again and retries 5 minutes later; the reaper deletes a machine idle for `idle_minutes` + 30 minutes |
| an image build is interrupted | its exit trap deletes the temporary VM; if that did not run, the reaper deletes it after 6 hours |
| no Spot capacity for any size of the class, or no quota | `machine run` says so; with `--fallback github` a gate job runs on GitHub instead (`gh workflow run ci.yml --ref <branch>`) |
| two agents race for one slot | the slot's lease decides; the loser allocates again |
| a ticket's owner gives up | its ticket lease expires; the next allocator removes it |
| storage unreachable | nothing can be allocated; the CLI exits 3 and says why (no silent local fallback) |

## Cost

Nothing runs or is billed while no job runs, except the storage and the
images (southeastasia list prices, 2026-12-31):

| Item | Cost |
| --- | --- |
| Spot VMs | while a job runs, and `idle_minutes` after it: a `build` machine (D48ds_v5) US$0.63 an hour, a rig (three VMs) US$0.37, a `quiet` machine US$0.08–0.11 |
| public IP, NIC | with their VM only (deleted with it); a Standard public IP is US$0.005 an hour |
| OS disk | none (ephemeral, on the VM's local disk); a size without a local disk gets a Premium SSD deleted with the VM |
| storage account `wafimachines` (leases, records, jobs for 30 days, dependency bundles for 14 days after their last use) | about US$1–5 a month, mostly the bundles |
| image gallery `wafi_machines` (one version each of `build`, `rig`, `build-arm64`, about 30 GB each, one replica, Standard_LRS) | about US$1.50 a month per image |
| the reaper | none (GitHub Actions minutes of a public repository; a managed identity) |
| building an image | a D16ds_v5 Spot VM (US$0.21 an hour) and a 64 GB Premium SSD for about 30 minutes |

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
