# Working from issues

Every piece of work on WaFi starts as a GitHub issue and ends with that
issue closed. This page explains the issue's life: how it is written,
labelled, taken, done, closed, and shipped in a release.
[releases.md](releases.md) covers the branches, CI and releases;
[agent-workloads.md](agent-workloads.md) and [machines.md](machines.md)
cover running the work with agents on Azure Spot machines.

```mermaid
flowchart LR
    open["opened<br/>(a template)"] --> triage["triaged<br/>priority, area, milestone"]
    triage --> ready["ready<br/>'Done means' is clear"]
    ready --> wip["in-progress<br/>a worker has it"]
    wip --> dev["commits on dev<br/>CI green"]
    dev --> closed["closed<br/>with the evidence"]
    closed --> release["released<br/>(its milestone)"]
    wip -.-> blocked["blocked<br/>(waits on something named)"]
    blocked -.-> ready
```

## 1. Opening an issue

Use one of the templates (**Bug**, **Improvement**, **Task**). Each asks for
a **Done means** section: the observable result that closes the issue (a test
that passes, a number that moves, a document that exists). An issue without
one cannot be taken yet.

**Security vulnerabilities are never public issues.** The repository is
public, so an issue describing an unfixed bypass is a guide to exploiting it.
Report it privately instead: *Security → Report a vulnerability*. That opens
a private advisory, visible only to the maintainers. Once the fix is released,
the advisory can be published, and the finding is added to
[security/findings.md](../security/findings.md). Detection gaps that are not
bypasses of a security boundary (a WAF rule that misses a rare form) may be
public issues if they are worded without a ready-made payload.

## 2. Triage: labels and milestones

Labels answer four questions, and nothing else gets a label. An open issue
has **one type, one priority and at least one area**.

| Question | Labels | Notes |
| --- | --- | --- |
| What kind? | `bug`, `enhancement`, `performance`, `documentation`, `task` | exactly one; the templates set `bug`, `enhancement` or `task` |
| How urgent? | `P0`, `P1`, `P2` | exactly one, set at triage |
| Which code? | `area/*` (below) | one, or two where the work spans both |
| Where is it? | `ready`, `in-progress`, `blocked` | at most one |

| Priority | Meaning |
| --- | --- |
| `P0` | Fix now: a security defect, a crash, data loss, or `dev` red. Every other work waits for it. |
| `P1` | Next: a correctness bug or a real gap with a clear fix. |
| `P2` | Later: improvements, cleanups, rare edge cases, roadmap items. |

| State | Meaning |
| --- | --- |
| `ready` | The **Done means** is clear; anyone may take it. |
| `in-progress` | Someone is working on it; the latest comment says who and where. |
| `blocked` | It waits on another issue or a decision, named in a comment. |

| Area | Code |
| --- | --- |
| `area/gateway` | `wafi-core` proxying: upstreams, gRPC, cache, static files, plugins, configuration |
| `area/http` | `wafi-http`: HTTP/1.1-3, router, WebSocket, SSE |
| `area/edge` | TLS and ACME, edge and bot protection, rate limits, layer 4, XDP |
| `area/waf` | the WAF engine, CRS and rules |
| `area/semantic` | the semantic and grammar engines |
| `area/api` | API protection |
| `area/auth` | authentication and identity |
| `area/llm` | the LLM gateway and the classifier |
| `area/observability` | logs, metrics, audit, admin API and console |
| `area/eval` | evaluation, benchmarks, datasets |
| `area/infra` | CI, releases, build machines, scripts, test infrastructure |

Areas also keep parallel work on separate files.

Two flags may be added: `security` (the work touches a security boundary, so
it follows [security/practices.md](../security/practices.md); it is not for
vulnerabilities, which are never issues) and `tracking` (an index of other
issues, closed when they all are). `dev-red`, `nightly-red` and
`dependencies` belong to the automation; do not set them by hand.

An issue that will not be done is closed as **not planned**, a repeated one
as **duplicate** (GitHub's close reasons, no label), with a comment saying
why.

The labels are code, in `scripts/dev/github-settings.sh`. To add, rename or
remove one, change that list and this page together, then run
`scripts/dev/github-settings.sh --labels` (a rename or a removal is also
done once by hand with `gh label edit` or `gh label delete`). Add a label
only when someone will filter by it.

A **milestone is a version** (`v0.2.0`, `v0.3.0`, ...). The next minor
release's milestone holds what will ship in it; patch releases need none.
Issues without a milestone are the backlog.

## 3. Taking and doing an issue

1. Take a `ready` issue, highest priority first. Replace `ready` with
   `in-progress` and
   comment who has it and which branch or worktree holds the work.
   Two workers never take issues that change the same files; the `area/*`
   labels and `git worktree list` show what is in use.
2. Work as AGENTS.md §3 describes: a worktree from `origin/dev`, heavy builds
   and tests on Spot machines (`scripts/dev/machine run ...`), small
   commits. Name the issue in each commit subject or body (`(#171)`).
3. Before each push: rebase on `origin/dev` and run `scripts/test/quick.sh`.
   Push to `dev`. GitHub CI on the push is the gate.
4. If the work turns up something else, open a new issue for it rather than
   widening this one.

## 4. Closing

Close the issue yourself once its commits are on `dev` and CI is green, with
a comment that a newcomer can check:

- the commits;
- what verifies it (the tests added, suite counts, and before/after numbers
  for performance or detection changes);
- anything left over, as links to new issues.

Do not rely on "Fixes #N" in a commit message to close the issue: it closes
on the push, before CI has run.

## 5. Releasing

When every issue in the next milestone is closed (or moved to a later one),
run the **prepare-release** workflow ([releases.md](releases.md),
"Making a release"). The release notes list the milestone's closed issues.
Then create the following milestone, and move unfinished issues there.
