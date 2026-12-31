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

| Label | Meaning |
| --- | --- |
| `P0` | Fix now: a security defect, a crash, data loss, or `dev` red. Every other work waits for it. |
| `P1` | Next: a correctness bug or a real gap with a clear fix. |
| `P2` | Later: improvements, cleanups, rare edge cases, roadmap items. |
| `ready` | The **Done means** is clear; anyone may take it. |
| `in-progress` | Someone is working on it; the latest comment says who and where. |
| `blocked` | It waits on another issue or a decision, named in a comment. |
| `area/*` | Which part of the code (`area/http`, `area/waf`, `area/semantic`, ...); used to keep parallel work on separate files. |
| `tracking` | An index of other issues; closed when they all are. |

A **milestone is a version** (`v0.2.0`, `v0.3.0`, ...). The next release's
milestone holds what will ship in it. Issues without a milestone are the
backlog.

## 3. Taking and doing an issue

1. Take a `ready` issue, highest priority first. Set `in-progress` and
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
