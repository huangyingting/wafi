# Releases, branches and continuous integration

This document is for anyone who changes WaFi or ships it: how the two
branches are used, what runs on every push, what happens when `dev` turns
red, how a release is made (one click) and what the release workflow
checks, the nightly build of `dev`, how a fix reaches a release in a hurry,
the rules for dependencies and licences, and the repository settings that
enforce all of it. The tests themselves (what each layer runs and why) are
in [testing.md](testing.md); the build VMs and the benchmark rigs in
[build-and-rigs.md](build-and-rigs.md).

Contents:

- [The two branches](#the-two-branches)
- [Continuous integration](#continuous-integration)
- [When dev or the nightly run is red](#when-dev-or-the-nightly-run-is-red)
- [Versions and the changelog](#versions-and-the-changelog)
- [Making a release](#making-a-release)
- [The nightly run a release needs](#the-nightly-run-a-release-needs)
- [What the release workflow does](#what-the-release-workflow-does)
- [The software bill of materials](#the-software-bill-of-materials)
- [The nightly build: dev-latest](#the-nightly-build-dev-latest)
- [Hotfixes](#hotfixes)
- [Dependency policy](#dependency-policy)
- [Dependency updates](#dependency-updates)
- [Licence](#licence)
- [Repository settings](#repository-settings)

## The two branches

| Branch | What it is | How it changes |
| --- | --- | --- |
| `dev` | The development branch and the repository's default branch: where all work lands. | Developers (and agents) push to it directly, after fetching and rebasing (`git pull --rebase`); never force-pushed, never deleted. Every push runs CI, which is the gate. |
| `main` | Releases only: every commit on it is a released version. | Only through a pull request from `dev` (or, in an emergency, from a `hotfix/*` branch), merged with a **merge commit**. Every merge creates a release. |

`dev` is the default branch for two reasons: GitHub runs scheduled
workflows (the nightly run) on the default branch, and Dependabot's
security updates always target the default branch, so both land where work
happens.

The release pull request comes from `dev` itself and is merged with a merge
commit, never squashed or rebased. `main` therefore only ever contains
`dev`'s own commits plus one merge commit per release: the two branches
never diverge, nothing has to be merged back after a release, the merge
commit's files are exactly those of the `dev` commit that CI tested, and
`git log v0.1.0..dev` lists exactly what is new since a release.

```mermaid
flowchart LR
    work["commits pushed to dev"] --> ci["ci.yml on every push:<br/>ci-ok"]
    click["prepare-release (one click):<br/>version + CHANGELOG,<br/>one commit on dev"] --> pr["pull request dev → main,<br/>auto-merge on"]
    ci --> pr
    pr -->|"ci-ok and release-pr green:<br/>merge commit"| main["main"]
    main --> rel["release.yml:<br/>tree tested? package,<br/>holdout, tag vX.Y.Z, Release"]
```

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `dev`, to a `hotfix/*`
branch, on every pull request to `dev` (Dependabot's), by hand on any
branch (`gh workflow run ci.yml --ref <branch>`, for a branch you want
tested before it lands), and when the release workflow calls it. Its jobs run side by side on GitHub's 4-core runners:

| Job | What it runs |
| --- | --- |
| `lint` | `scripts/test/gate.sh fmt clippy`: formatting and clippy with warnings as errors |
| `test (base)`, `test (waf)`, `test (core)`, `test (rest)` | `scripts/test/gate.sh test:<group>`: the workspace's tests in four groups of crates, in release mode, strict (a test whose data or service is missing fails), with the test data, the classifier's model, the reference programs and Redis |
| `suites` | every crate's `ext_*` conformance runner against the official test suites |
| `crs` | the OWASP Core Rule Set's regression corpus, exact pass count |
| `e2e` | the release gateway end to end: proxying over real TLS, the console in headless Chrome, ACME against Pebble, the XDP filter in a network namespace |
| `differential` | `tools/compare`: WaFi's code against the crates it replaced, at their normal size |
| `bench-build` | the benchmarks of `wafi-modsec` and `tools/compare` still compile (the nightly run runs them and compares their instruction counts) |
| `deny` | `scripts/test/deny.sh`: the [dependency policy](#dependency-policy) |
| `arm64 (clippy)`, `arm64 (test:base)`, `arm64 (test:waf)` | the release's other architecture on GitHub's arm64 runners: clippy over the workspace, and the tests of the two groups whose crates have NEON kernels |
| `ci-ok` | passes only when every job above succeeded; a failed, cancelled or skipped job fails it |

`ci-ok` is the one check of CI that branch protection requires: adding or
renaming a job changes nothing in the repository's settings.

**One run per commit.** A pull request from `dev` to `main` does not run CI
again. Its head is `dev`'s head, whose push already ran it, and GitHub
matches a required check to the commit it ran on, whatever event started
it: the `ci-ok` of the push to `dev` is the pull request's `ci-ok`. The
release workflow does not run it again either (below).

**Wall time.** The critical path is the slowest test group (`test
(core)`, about 10 minutes with warm caches, most of it building wafi-core's
dependents in release mode); `test (rest)` takes about 9, the others 2 to
6. The benchmarks are only built here: running them and counting their
instructions took 18 minutes and moved to the nightly run.

**Runs that overlap.** On a pull request or a scratch branch, a new push
cancels the run in progress. On `dev` the run in progress finishes and
only the newest waiting run follows it, so that a busy `dev` still gets a
verdict instead of a chain of cancelled runs.

**Caches.** Each job keeps its build directory between runs
(`Swatinem/rust-cache`, one key per job); only runs on `dev` save it, and
every branch reads `dev`'s, so that the repository's 10 GB of cache space
is not churned by other branches. The external test data is cached by the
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
size, runs the benchmarks and compares their instruction counts, checks
the WAF's detection against its baseline, checks every workspace's
dependencies against RustSec's advisories fetched that night
([testing.md](testing.md#layer-2-every-night)), and publishes
[`dev-latest`](#the-nightly-build-dev-latest).

## When dev or the nightly run is red

`dev` is shared: a red `dev` stops everyone's next verdict. The rule is to
fix forward within minutes, or revert the commit that broke it. A red
nightly run (a fuzzing crash, a differential test that disagrees, a slower
benchmark, a fall in detection, a new advisory) is a bug found, fixed like
any other.

`.github/workflows/red-issues.yml` makes both visible. When `ci` or
`nightly` fails on `dev`, it opens an issue labelled `dev-red` or
`nightly-red` (or, if one is open, adds a comment to it: there is never a
second one) with the run's link, the failing jobs, and the commits since
that workflow's last green run, newest first. For the nightly run it adds
links to the run's artefacts (the inputs that crashed a fuzz target are
`fuzz-failures-*`) and, when the differential tests failed, the seed to
rerun them with (`COMPARE_SEED=<date of the run> COMPARE_SCALE=20`). When
the workflow passes on `dev` again, it closes its issue with the green
run's link. A cancelled run (superseded by a newer push) changes nothing.
The logic is `scripts/dev/red-issue.sh <run id> [--dry-run]`, which can be
tried on any run of either workflow:

```bash
scripts/dev/red-issue.sh 52868395813 --dry-run   # prints the issue it would open
```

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
the commit subjects since the last release (`scripts/release/changelog.py`,
grouped by crate or area); edit it before the merge if the release
deserves better notes than the commit subjects.

## Making a release

**One click:** in GitHub's Actions tab, run **prepare-release** on `dev`
with the version, for example `0.2.0`, or:

```bash
gh workflow run prepare-release.yml --ref dev -f version=0.2.0
```

That is the only step. The workflow:

1. runs `scripts/release/prepare.sh 0.2.0`: checks that `v0.2.0` is not
   tagged and that 0.2.0 is above the latest release; sets the version in
   `Cargo.toml` (and in any crate that still sets its own) and updates
   `Cargo.lock` and the test tools' lock files; drafts `CHANGELOG.md`'s
   section for 0.2.0; commits "Release 0.2.0: the version and the
   CHANGELOG draft";
2. pushes that commit to `dev`, so that `dev` and `main` stay the same;
3. opens the pull request "Release v0.2.0" from `dev` to `main` and turns
   on auto-merge with a merge commit;
4. starts the two required checks on `dev`'s head: `ci-ok` (ci.yml) and
   `release-pr` (release-pr.yml, `scripts/release/check.sh`: the head is
   `dev` or `hotfix/*` of this repository, the version is X.Y.Z with no tag
   yet and above the latest release, no crate sets another version,
   `Cargo.lock` matches, `CHANGELOG.md` has the version's section, and a
   green [nightly run covers the code](#the-nightly-run-a-release-needs));
5. waits for the merge, which auto-merge makes as soon as both checks
   pass, and makes sure release.yml runs on it.

With the `dry-run` box ticked it only shows the commit (on any branch); the
run still fails, after showing it, if the release checks would refuse it.
The same script runs locally: `scripts/release/prepare.sh 0.2.0`.

**To edit the notes first**, turn auto-merge off on the pull request,
commit the edit to `dev` (the pull request follows `dev`, and the push
runs CI), and turn auto-merge on again. Commits pushed to `dev` while the
pull request is open join the release.

**Why steps 4 and 5 exist.** A push, pull request or merge made with a
workflow's own token starts no workflows (GitHub's rule against loops),
and a pull request merged by auto-merge counts as merged by whoever turned
auto-merge on. So prepare-release starts the checks by hand (a run on
`dev`'s head counts for the pull request, since checks match by commit),
and its second job starts release.yml on `main` after the merge (running a
workflow by hand is the one thing the workflow's token may start). With a
`RELEASE_TOKEN` secret (a fine-grained personal access token with
*contents* and *pull requests* write on this repository) every event starts
its workflows as for a person, and the second job only confirms that
release.yml started.

## The nightly run a release needs

The push gate (`ci-ok`) does not fuzz, compare instruction counts or measure
detection. So `scripts/release/check.sh` refuses to release code that no
successful nightly run covers (`scripts/release/nightly.py`, which asks
GitHub for `nightly.yml`'s green runs):

- A run covers the release when the commit it ran on has the same files as
  the commit being released, **documentation and version numbers aside**:
  `*.md`, `docs/`, `LICENSE`, `NOTICE`, the issue templates, the versions of
  WaFi's own crates in `Cargo.toml` and `Cargo.lock`, and the test tools'
  lock files. So the release commit needs no run of its own; any other
  change since the run (code, rules, deployment files, scripts, workflows)
  does.
- A run with less fuzzing time than the schedule's 600 seconds a target does
  not count.

**Before a release**, when `dev` has changed since last night, run the
nightly on it and wait (about an hour), then run prepare-release:

```bash
gh workflow run nightly.yml --ref dev
gh run list --workflow nightly.yml --limit 1     # then: gh run watch <id>
scripts/release/check.sh                          # says which run covers the code, or what changed since
```

Commits pushed to `dev` while the release pull request is open join the
release, so they need a run too: `release-pr` fails until one passes (re-run
the failed job then).

**A security hotfix** is cut from a release tag, so no nightly has run on
it. If the fix can wait for one, run it on the branch
(`gh workflow run nightly.yml --ref hotfix/<name>`). If it cannot, add a
line of its own to the version's `CHANGELOG.md` section:

```text
Nightly override: security fix cut from v0.3.0; no nightly run on the hotfix branch
```

It is accepted only for a patch release from a `hotfix/*` branch, needs a
reason, and stays in the release notes, so that whoever installs the release
knows it skipped the nightly suite. Write no details of the vulnerability
there: the branch is public before the release. After the release, run the
nightly on `main` or merge back to `dev` and watch that night's run.

## What the release workflow does

`.github/workflows/release.yml` runs on every push to `main`, and when
prepare-release starts it on `main`:

```mermaid
flowchart LR
    v["version:<br/>check.sh, notes,<br/>tree tested?"] -->|"tree differs or untested"| g["gate:<br/>ci.yml"]
    v -->|"tree = tested dev head"| p
    g --> p["package (x86_64, aarch64):<br/>static musl binaries, PGO,<br/>image smoke test, SBOMs"]
    p --> h["holdout:<br/>detection on<br/>locked_holdout, totals"]
    p --> s["sbom:<br/>the image's, both<br/>platforms as one"]
    h --> pub["publish:<br/>SHA256SUMS, image to GHCR,<br/>attestations, tag, GitHub Release"]
    s --> pub
```

| Job | What it does | Stops the release when |
| --- | --- | --- |
| `version` | reads the version, runs `scripts/release/check.sh` again (the [nightly run](#the-nightly-run-a-release-needs) included), takes the version's `CHANGELOG.md` section as the release notes, and decides whether the gate must run: not when the merge commit's tree (`git rev-parse HEAD^{tree}`) is the tree of the pull request's head (the merge's second parent) and that commit has a successful `ci-ok` from GitHub Actions | the tag `vX.Y.Z` exists (a version is never released twice), or a check fails |
| `gate` | `ci.yml`, only when the tree was not tested: a hotfix whose tree differs, or a head without `ci-ok` | any CI job fails |
| `package` | once for x86-64 and once for aarch64, each on a runner of that architecture (so PGO trains natively): `scripts/release/package-gateway.sh`: `wafi-gateway` and `wafi-edge` as fully static musl binaries, built in a container of the `rust:1-alpine` image pinned by digest in `scripts/release/Dockerfile` (so a release build does not change under it; Dependabot proposes new digests), `wafi-gateway` with profile-guided optimisation (PGO: an instrumented build replays the CRS regression corpus and other traffic, and the final build is optimised for the paths that traffic took, [performance/tuning.md](../performance/tuning.md) §27), packed with the CRS, systemd units, the installer, example configuration, `LICENSE`, `NOTICE` and `THIRD-PARTY-LICENSES`; then the [SBOM](#the-software-bill-of-materials) of the package (checked against `Cargo.lock`); the container image for the architecture, built from the package and smoke-tested (`scripts/release/image.sh smoke`: it checks a configuration, serves a site and refuses an XSS probe), the image's SBOM (`image.sh sbom`), and the checksums | the build fails, a binary is not static, on x86-64 its `memcpy` family is not WaFi's own, the SBOM does not list the locked dependencies, or the image does not serve |
| `sbom` | one SBOM for the multi-arch image, from the two platforms' (`scripts/release/sbom.py merge`) | the platforms' SBOMs disagree |
| `holdout` | the WAF's detection on wafi-datasets' `locked_holdout` split (below) | the measurement cannot run |
| `publish` | `SHA256SUMS` of both packages and the SBOMs; a build provenance attestation of the packages (`actions/attest-build-provenance`: a signed statement, recorded by GitHub and Sigstore, that this workflow built these files from this commit); the multi-arch image (`linux/amd64`, `linux/arm64`) pushed to `ghcr.io/<owner>/wafi:X.Y.Z` and `:latest` with its own attestation; an SBOM attestation of each package and of the image (`actions/attest`); the tag `vX.Y.Z` on the commit, and the GitHub Release "WaFi X.Y.Z" with the notes, the holdout totals and the files | the tag appeared meanwhile, or the image push fails |

Each `package` job builds three times on a 4-core runner (the two run side by side): the plain musl
build of both binaries, the instrumented build with its training run, and
the optimised build. In the rehearsal of 2026-12-30 (version 0.1.0) they
took 12, 10 + 1 and 8 minutes: PGO adds 19 minutes, and the job takes 32.
Without the gate (the usual case) a release takes about 40 minutes from
the merge: `version` under a minute, `package` 32, `holdout` 4, `publish`
about a minute. The release runs on `main`'s runners and blocks nobody's
work on `dev`.

The first release, v0.1.0 (run 52864014417, 2026-12-30, still with the
gate in the workflow), took 51 minutes from the merge to the published
release: `version` 24 seconds, the gate 16 minutes, `package` 29 (PGO
included), `holdout` 4, `publish` 11 seconds.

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

**Rehearsal.** Run by hand on any branch but `main`
(`gh workflow run release.yml --ref <branch>`), the workflow is a
rehearsal: the same jobs, the holdout job on the `val` split instead
(spending nothing), and no attestation, tag or release. Run by hand on
`main` it is a real release (refused if the version is tagged already).

**Verifying a release's files:**

```bash
sha256sum -c SHA256SUMS
gh attestation verify wafi-gateway-X.Y.Z-linux-x86_64.tar.gz --repo huangyingting/wafi
gh attestation verify oci://ghcr.io/huangyingting/wafi:X.Y.Z --repo huangyingting/wafi
```

What the files contain, and how to verify that too:
[the software bill of materials](#the-software-bill-of-materials).

## The software bill of materials

Each release says what is in it, so that "are we affected?" by an advisory
for a dependency is answered without building from source. The files are
[CycloneDX](https://cyclonedx.org/) 1.5 JSON, written by
`scripts/release/sbom.py` from Cargo's own resolution (no third-party
generator):

| Release file | Lists |
| --- | --- |
| `wafi-gateway-X.Y.Z-linux-x86_64.cdx.json`, `…-aarch64.cdx.json` | every crate compiled into `wafi-gateway` and `wafi-edge` for that target (`cargo tree`: no development or build-only dependency), with its version, `Cargo.lock` checksum, licence and dependencies; WaFi's own crates; the OWASP CRS the package ships; the Rust standard library and the musl libc linked into the binaries, at the build container's versions |
| `wafi-image-X.Y.Z.cdx.json` | the same for the container image, both platforms, and the Debian packages of the distroless base image |

The package job checks each package's SBOM against the lock file
(`sbom.py check`: every linked crate is listed, with the locked version and
checksum, and nothing else), and CI runs the same on every push
(`scripts/release/tests/`), so a change that breaks it is seen long before a
release.

Each is signed as describing its package or the image (an SBOM attestation,
beside the provenance one):

```bash
# The attested SBOM of a package, or of the image:
gh attestation verify wafi-gateway-X.Y.Z-linux-x86_64.tar.gz --repo huangyingting/wafi \
  --predicate-type https://cyclonedx.org/bom
gh attestation verify oci://ghcr.io/huangyingting/wafi:X.Y.Z --repo huangyingting/wafi \
  --predicate-type https://cyclonedx.org/bom

# Is a crate in this release, and at which version?
jq -r '.components[] | select(.name == "rustls") | .version' wafi-gateway-X.Y.Z-linux-x86_64.cdx.json
```

With `--format json`, `gh attestation verify` also prints the attested
document (`.[0].verificationResult.statement.predicate`). Vulnerability
scanners that read CycloneDX can be pointed at the files.

## The nightly build: dev-latest

Every night `nightly.yml` also builds the static package of the `dev`
commit it tests, without PGO (about 12 minutes), and, when every other job
of the run passed, publishes it as the pre-release `dev-latest` (after a
red night the previous one stays): the previous one is deleted with its tag, and
the new one is marked as a pre-release and never as the latest release.
Its files are named `wafi-gateway-<version>-dev.<date>.<commit>-linux-x86_64.tar.gz`
with a `SHA256SUMS`. It is a build of `dev` to try without making a
release; it is never a `v*` tag and carries no attestation or holdout
numbers. Run by hand on another branch, the job only builds (the package
is the run's artifact).

## Hotfixes

**Usually:** fix the bug on `dev` like any change, then make a patch
release (0.2.1) as above. `dev` may hold other work by then; that work is
released with the fix.

**In an emergency**, when `dev` holds work that must not ship yet:

1. Branch from the release: `git switch -c hotfix/<name> v0.2.0`.
2. Fix, with a test; set the patch version and add its `CHANGELOG.md`
   section (`scripts/release/prepare.sh 0.2.1` does both in one commit).
   Add its `Nightly override:` line, unless there is time for a
   [nightly run on the branch](#the-nightly-run-a-release-needs).
3. Push the branch (CI runs on `hotfix/*` pushes) and open a pull request
   from `hotfix/<name>` to `main`; `ci-ok` and `release-pr` check it as
   any release. Merge with a merge commit; the release follows (its tree
   is the hotfix head's, tested by that push).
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
| docker | `/scripts/release` | the image the release binaries are built in (`scripts/release/Dockerfile`, `rust:1-alpine` pinned by digest): a pull request with the new digest when the tag moves |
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

The settings the workflows and the branch model assume are code:
`scripts/dev/github-settings.sh`. It is idempotent (rulesets are found by
name and updated in place, labels created or updated) and needs `gh`
logged in as an administrator:

```bash
scripts/dev/github-settings.sh --dry-run   # prints every API call it would make
scripts/dev/github-settings.sh --apply     # makes them
scripts/dev/github-settings.sh --labels    # only the issue labels
```

| Setting | Value | Why |
| --- | --- | --- |
| default branch | `dev` | scheduled workflows and Dependabot's security updates run on it |
| merge methods | merge commits only (no squash, no rebase); auto-merge allowed | `main` only gains `dev`'s commits; prepare-release turns auto-merge on |
| delete head branches after merge | off | the release pull request's head is `dev` itself |
| workflow token | read-only by default; may open pull requests | least privilege; prepare-release opens the release pull request |
| ruleset `dev` | no deletion, no force push; direct pushes allowed | work lands by push; history is never rewritten |
| ruleset `main (releases)` | no deletion, no force push; changes only by a pull request merged with a merge commit; required checks `ci-ok` and `release-pr`, both from GitHub Actions; not required to be up to date | releases only; `main`'s merge commits are never on `dev`, so "up to date" could never hold |
| ruleset `release tags` | `v*` tags are never deleted or moved | a release stays what was published |
| ruleset `retired branch names` | `security/review` cannot be created | the development branch's old name; an old clone's push would bring it back |
| bypass | repository administrators may bypass `dev`, `main` and the tags | the owner can recover, as "enforce for admins: off" allowed |
| labels | `dependencies`, `rust`, `github-actions`, `go`, `docker`, `dev-red`, `nightly-red` | applied by Dependabot and red-issues.yml |

Optionally, the secret `RELEASE_TOKEN` (see
[Making a release](#making-a-release)) makes every release step start its
workflows directly.
