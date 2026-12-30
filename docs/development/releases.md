# Releases, branches and continuous integration

This document is for anyone who changes WaFi or ships it: how the two
branches are used, what runs on every push, how a release is made and what
the release workflow checks, how a fix reaches a release in a hurry, and
the rules for dependencies and licences. The tests themselves (what each
layer runs and why) are in [testing.md](testing.md); the build VM and the
benchmark rigs in [build-and-rigs.md](build-and-rigs.md).

Contents:

- [The two branches](#the-two-branches)
- [Continuous integration](#continuous-integration)
- [Versions and the changelog](#versions-and-the-changelog)
- [Making a release](#making-a-release)
- [What the release workflow does](#what-the-release-workflow-does)
- [Hotfixes](#hotfixes)
- [Dependency policy](#dependency-policy)
- [Dependency updates](#dependency-updates)
- [Licence](#licence)
- [Repository settings](#repository-settings)

## The two branches

| Branch | What it is | How it changes |
| --- | --- | --- |
| `dev` | The development branch and the repository's default branch: where all work lands. | Developers (and agents) push to it directly, after fetching and rebasing (`git pull --rebase`); never force-pushed, never deleted. Every push runs CI. |
| `main` | Releases only: every commit on it is a released version. | Only through a pull request from `dev` (or, in an emergency, from a `hotfix/*` branch), merged with a **merge commit**. Every merge creates a release. |

`dev` is the default branch for two reasons: GitHub runs scheduled
workflows (the nightly run) on the default branch, and Dependabot's
security updates always target the default branch, so both land where work
happens.

The release pull request comes from `dev` itself and is merged with a merge
commit, never squashed or rebased. `main` therefore only ever contains
`dev`'s own commits plus one merge commit per release: the two branches
never diverge, nothing has to be merged back after a release, and
`git log v0.1.0..dev` lists exactly what is new since a release.

```mermaid
flowchart LR
    work["commits pushed to dev"] --> ci["ci.yml on every push"]
    work --> prep["prepare-release (by hand):<br/>version + CHANGELOG draft,<br/>one commit on dev"]
    prep --> pr["pull request dev → main"]
    pr --> checks{"ci-ok and release-pr green;<br/>CHANGELOG edited"}
    checks -->|"merge commit"| main["main"]
    main --> rel["release.yml:<br/>gate, package, holdout,<br/>tag vX.Y.Z, GitHub Release"]
```

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `dev`, on every pull
request to `dev` or `main`, by hand (`workflow_dispatch`, on any branch),
and when the release workflow calls it. Its jobs run side by side on
GitHub's 4-core runners:

| Job | What it runs |
| --- | --- |
| `lint` | `scripts/test/gate.sh fmt clippy`: formatting and clippy with warnings as errors |
| `test (base)`, `test (waf)`, `test (core)`, `test (rest)` | `scripts/test/gate.sh test:<group>`: the workspace's tests in four groups of crates, in release mode, strict (a test whose data or service is missing fails), with the test data, the classifier's model, the reference programs and Redis |
| `suites` | every crate's `ext_*` conformance runner against the official test suites |
| `crs` | the OWASP Core Rule Set's regression corpus, exact pass count |
| `e2e` | the release gateway end to end: proxying over real TLS, the console in headless Chrome, ACME against Pebble, the XDP filter in a network namespace |
| `differential` | `tools/compare`: WaFi's code against the crates it replaced, at their normal size |
| `bench-smoke` | every benchmark runs once, and key benchmarks' instruction counts stay within 15% of the committed baseline |
| `deny` | `scripts/test/deny.sh`: the [dependency policy](#dependency-policy) |
| `ci-ok` | passes only when every job above succeeded; a failed, cancelled or skipped job fails it |

`ci-ok` is the one check branch protection requires: adding or renaming a
job changes nothing in the repository's settings.

**Runs that overlap.** On a pull request (and a scratch branch run by
hand), a new push cancels the run in progress. On `dev` the run in
progress finishes and only the newest waiting run follows it, so that a
busy `dev` still gets a verdict instead of a chain of cancelled runs.

**Caches.** Each job keeps its build directory between runs
(`Swatinem/rust-cache`, one key per job); only runs on `dev` save it, and
every branch reads `dev`'s, so that the repository's 10 GB of cache space
is not churned by pull requests. The external test data is cached by the
hash of the scripts that fetch it (`testdata-all-…`, `testdata-compare-…`,
`testdata-crs-tests-…`) and the classifier's model by the file that pins
it (`guard-model-…`).

**Conventions** shared by every workflow: the least permissions
(`contents: read` unless a job needs more, and then only that job),
actions pinned to a full commit hash with the version in a comment
(Dependabot updates both), a timeout on every job, and `bash` with
`pipefail`.

The nightly run (`.github/workflows/nightly.yml`, from `dev` every night)
fuzzes every target, runs the differential tests at twenty times their
size, compares instruction counts, checks the WAF's detection against its
baseline, and checks every workspace's dependencies against RustSec's
advisories fetched that night ([testing.md](testing.md#layer-2-every-night)).

## Versions and the changelog

The version has one source: `[workspace.package] version` in the root
`Cargo.toml`. Every crate takes it (`version.workspace = true`), and the
release is tagged `vX.Y.Z` with it. Versions follow
[Semantic Versioning](https://semver.org/): before 1.0.0, a minor version
(0.x.0) may change configuration or behaviour without keeping the old form;
a patch version (0.x.y) only fixes.

A person chooses the version: commit subjects in this repository say what
they change in plain words ("wafi-core: Redis block lists refuse scripts
unless allow_scripts"), not in a machine-readable form, so no tool can
derive the next version from them.

`CHANGELOG.md` has one section per release, `## [X.Y.Z] - date`, newest
first. The release's notes on GitHub are that section. It is drafted from
the commit subjects since the last release (`scripts/release/changelog.py`)
and then edited by a person in the release pull request.

## Making a release

1. **Start it.** In GitHub's Actions tab, run **prepare-release** on `dev`
   with the version, for example `0.2.0` (or
   `gh workflow run prepare-release.yml --ref dev -f version=0.2.0`). The
   workflow runs `scripts/release/prepare.sh 0.2.0`, which:
   - checks that `v0.2.0` is not tagged and that 0.2.0 is above the latest
     release;
   - sets the version in `Cargo.toml` (and in any crate that still sets
     its own) and updates `Cargo.lock` and the test tools' lock files;
   - drafts `CHANGELOG.md`'s section for 0.2.0 from the commits since the
     last release, grouped by crate or area;
   - commits "Release 0.2.0: the version and the CHANGELOG draft" on
     `dev`.

   It then pushes that commit to `dev` and opens the pull request
   "Release v0.2.0" from `dev` to `main`. With the `dry-run` box ticked it
   only shows the commit (on any branch). The same script runs locally:
   `scripts/release/prepare.sh 0.2.0`, then push and open the pull request
   yourself.
2. **Edit the changelog.** The draft lists commit subjects. Rewrite it for
   someone who runs WaFi: what changed, what they must do (a renamed
   setting, a new default), related lines merged, internal ones (tests,
   documents, CI) dropped, and the drafting comment removed. Commit the
   edit to `dev`; the pull request follows `dev`. Work may go on landing
   on `dev` meanwhile: it becomes part of this release.
3. **Wait for the checks.** The pull request needs `ci-ok` (ci.yml on the
   pull request) and `release-pr`, which runs `scripts/release/check.sh`:
   the head branch is `dev` (or `hotfix/*`) of this repository, the
   version is X.Y.Z with no tag yet and above the latest release, no
   crate sets another version, `Cargo.lock` matches, and `CHANGELOG.md`
   has the version's section.

   A push or pull request made with a workflow's own token starts no
   workflows (GitHub's rule against loops). If the repository has a
   `RELEASE_TOKEN` secret (a fine-grained personal access token with
   *contents* and *pull requests* write on this repository), prepare-release
   uses it and the checks start at once; otherwise they start with the next
   push to `dev`, such as the changelog edit in step 2, or when the pull
   request is closed and reopened.
4. **Merge** with **Create a merge commit**. The release workflow starts on
   the push to `main`.

## What the release workflow does

`.github/workflows/release.yml` runs on every push to `main`:

```mermaid
flowchart LR
    v["version:<br/>check.sh, notes<br/>from CHANGELOG"] --> g["gate:<br/>ci.yml on this commit"]
    g --> p["package:<br/>static musl binaries,<br/>PGO, SHA256SUMS"]
    p --> h["holdout:<br/>detection on<br/>locked_holdout, totals"]
    h --> pub["publish:<br/>attestation, tag vX.Y.Z,<br/>GitHub Release"]
```

| Job | What it does | Stops the release when |
| --- | --- | --- |
| `version` | reads the version, runs `scripts/release/check.sh` again, takes the version's `CHANGELOG.md` section as the release notes | the tag `vX.Y.Z` exists (a version is never released twice), or a check fails |
| `gate` | the whole of `ci.yml` again, on the exact commit being released | any CI job fails |
| `package` | `scripts/release/package-gateway.sh`: `wafi-gateway` and `wafi-edge` as fully static musl binaries, `wafi-gateway` with profile-guided optimisation (PGO: an instrumented build replays the CRS regression corpus and other traffic, and the final build is optimised for the paths that traffic took, [performance/tuning.md](../performance/tuning.md) §27), packed with the CRS, systemd units, the installer, example configuration, `LICENSE`, `NOTICE` and `THIRD-PARTY-LICENSES`; then `SHA256SUMS` | the build fails, a binary is not static, or its `memcpy` family is not WaFi's own |
| `holdout` | the WAF's detection on wafi-datasets' `locked_holdout` split (below) | the measurement cannot run |
| `publish` | a build provenance attestation of the package (`actions/attest-build-provenance`: a signed statement, recorded by GitHub and Sigstore, that this workflow built these files from this commit), the tag `vX.Y.Z` on the commit, and the GitHub Release "WaFi X.Y.Z" with the notes, the holdout totals and the files | the tag appeared meanwhile |

The `package` job builds three times on a 4-core runner: the plain musl
build of both binaries, the instrumented build with its training run, and
the optimised build. In the rehearsal of 2026-12-30 (version 0.1.0) they
took 12, 10 + 1 and 8 minutes: 32 minutes for the job, 53 for the whole
workflow (the gate 17, the holdout step 4). The job prints its times in
the run's summary page; its limit is five hours.

**When a job fails**, fix the cause if it is a defect (on `dev`, then a new
release pull request: the version is not tagged, so the same version can
be released again) or, for a test known to fail under load, re-run the
failed jobs of the same run. Re-running only the failed jobs keeps the
holdout from running twice unless the holdout job itself failed.

**The locked holdout.** wafi-datasets keeps a split, `locked_holdout`, that
no tuning ever looks at, so that a release's detection numbers are not
flattered by having been tuned on
([evaluation.md](../benchmarks/evaluation.md#holdout-rule)). The release
workflow is where it is used: once per release, after everything else
built, `scripts/waf/regression.sh --fetch --totals locked_holdout` runs the
gateway's default WAF over the split's attack, hard-benign and benign
slices and prints only totals (requests, refused, rate); the per-request
results are deleted on the runner and never uploaded. The totals go into
the release notes, which are the record of the use; nobody looks at the
split's records, and no change is made because of its numbers.

**Rehearsal.** Run by hand (`gh workflow run release.yml --ref <branch>`),
the workflow is a rehearsal on any branch: the same jobs, the holdout job
on the `val` split instead (spending nothing), and no attestation, tag or
release. GitHub only offers to run a workflow by hand once the file is on
the default branch.

**Verifying a release's files:**

```bash
sha256sum -c SHA256SUMS
gh attestation verify wafi-gateway-X.Y.Z-linux-x86_64.tar.gz --repo huangyingting/wafi
```

## Hotfixes

**Usually:** fix the bug on `dev` like any change, then make a patch
release (0.2.1) as above. `dev` may hold other work by then; that work is
released with the fix.

**In an emergency**, when `dev` holds work that must not ship yet:

1. Branch from the release: `git switch -c hotfix/<name> v0.2.0`.
2. Fix, with a test; set the patch version and add its `CHANGELOG.md`
   section (`scripts/release/prepare.sh 0.2.1` does both in one commit).
3. Push the branch and open a pull request from `hotfix/<name>` to `main`;
   `ci-ok` and `release-pr` check it as any release. Merge with a merge
   commit; the release follows.
4. Merge `main` back into `dev` (`git switch dev && git pull && git merge
   origin/main`, resolving the version and changelog in favour of `dev`'s
   next version), push, and delete the hotfix branch.

```mermaid
flowchart LR
    tag["v0.2.0 on main"] --> hf["hotfix/name:<br/>fix + 0.2.1"]
    hf -->|"pull request, merge commit"| main["main: v0.2.1"]
    main -->|"merge back"| dev["dev"]
```

## Dependency policy

`deny.toml` is cargo-deny's configuration; `scripts/test/deny.sh` runs it
over the workspace (every check) and over the test tools' workspaces
(`tools/compare`, `fuzz`, `crates/wafi-http/fuzz`: advisories and sources
only, since their crates are never shipped). CI's `deny` job runs it on
every push, and the nightly run checks the advisories again with
RustSec's database of that night.

| Check | Rule |
| --- | --- |
| advisories | no crate with a known vulnerability, and no unmaintained, unsound or yanked crate, dev-dependencies included (tests run in CI and on developers' machines) |
| licenses | permissive licences only (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode, CC0, Unlicense, 0BSD, MIT-0): their duties are met by shipping the notices. Copyleft licences (GPL, LGPL, AGPL, MPL, ...) are refused: a static binary links every crate into one work. WaFi's own crates are not checked (they are not published) |
| bans | one version of each crate (a second copy is more code to audit and ship); OpenSSL and native-tls are refused (the TLS stack is rustls, and the release is a static binary) |
| sources | crates.io only: no other registry, no git dependency |

Every exception in `deny.toml` says why it is acceptable and when to
remove it. On 2026-12-30:

| Exception | Why |
| --- | --- |
| advisory RUSTSEC-2024-0436 (`paste` unmaintained) | archived by its author, not vulnerable; only through `gemm`, a dev-dependency of `wafi-classifier`'s tests, and in `tools/compare` and `fuzz` |
| advisory RUSTSEC-2024-0449 (`unsafe-libyaml` unmaintained) | the YAML reference implementation `tools/compare` and `fuzz` compare WaFi's YAML reader with; not in the workspace |
| two versions of `cpufeatures`, `getrandom`, `hashbrown`, `syn`, `untrusted` | pulled in by different dependencies (wasmtime, aya, quinn, aws-lc-rs, ring); `getrandom` 0.3 is WaFi's own crates' version and goes away when they move to 0.4 |

To add an exception: fix the dependency first if you can (update, or drop
the crate that pulls it in); otherwise add it with its reason in the same
commit as the change that needed it.

## Dependency updates

Dependabot (`.github/dependabot.yml`) opens pull requests to `dev` every
Monday:

| Ecosystem | Directories | Grouping |
| --- | --- | --- |
| cargo | `/` (the product) | minor and patch updates in one pull request; each major update alone |
| cargo | `/tools/compare`, `/fuzz`, `/crates/wafi-http/fuzz` | lock files only: those workspaces pin the crates WaFi replaced at the versions it replaced (`=x.y.z`, the differential tests' reference), so the pins stay and everything else moves |
| github-actions | `/` | minor and patch in one pull request |
| gomod | the Go helpers of the benchmarks and evaluation (`scripts/perf/waf-engine/coraza`, `scripts/perf/proxies/h2attack`, `scripts/eval/perf/connhold`) | minor and patch in one pull request |

Each pull request is labelled `dependencies` and its ecosystem, and checked
by CI like any change. Security updates (for a published advisory) are
opened at once, also against `dev`.

## Licence

WaFi is proprietary: `LICENSE` says "Copyright (c) 2026 huangyingting. All
rights reserved." The repository is public so that its work can be seen,
not as a grant of any right to use it. Every crate's `Cargo.toml` says so
in SPDX form: `license = "LicenseRef-Proprietary"` with
`license-file = "LICENSE"`, from `[workspace.package]`. Two crates are
partly derived from zentinel-modsec, which is under the Apache License 2.0,
and say `LicenseRef-Proprietary AND Apache-2.0`: `wafi-modsec` and
`wafi-inspect`, each with the Apache licence text and its own `NOTICE` in
its directory.

`NOTICE` lists what WaFi ships or ported from others, with the notices
their licences require: the OWASP CRS (shipped), zentinel-modsec and
ModSecurity (ported), libinjection (ported), and the Unicode data its
tables are generated from. The release package also contains
`THIRD-PARTY-LICENSES`: every crate from crates.io linked into the
binaries, with its licence and the licence files it ships
(`scripts/release/third-party-licenses.py`). Code taken from elsewhere
needs a licence check, an entry in `NOTICE`, and a comment at the code
saying where it came from.

## Repository settings

The workflows assume these settings (applied by the repository's owner):

- `dev` is the default branch. A ruleset on `dev`: no deletion, no force
  push; pushes are allowed without a pull request.
- A ruleset on `main`: no deletion, no force push; changes only through a
  pull request, merged with a merge commit (squash and rebase not allowed
  for this branch); the status checks `ci-ok` and `release-pr` required.
  Branches need not be up to date before merging: the release pull request
  is `dev`'s head.
- Actions may create pull requests (Settings → Actions → General →
  "Allow GitHub Actions to create and approve pull requests"), for
  prepare-release when it runs without `RELEASE_TOKEN`.
- Optionally, the secret `RELEASE_TOKEN` (see [Making a
  release](#making-a-release), step 3).
- The labels Dependabot applies: `dependencies`, `rust`, `github-actions`,
  `go`.
