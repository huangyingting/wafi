# Lessons

One file per incident or finding that taught something: what happened, why
nothing stopped it, and what is done so that it does not happen again.
Files are named `YYYY-MM-DD-short-name.md` and are not rewritten later; if a
lesson stops applying, add a line saying why.

The older lessons, grouped by topic, are in
[engineering-lessons.md](../../development/engineering-lessons.md).

## From a lesson to a check

```mermaid
flowchart LR
    i["something went wrong"] --> l["a lesson file here"]
    l --> r["if general: one short rule in AGENTS.md or a practices document"]
    r --> c["if it can be checked: a test or a CI step"]
    c --> d["the rule is shortened or removed"]
```

A lesson about a security defect is written only once the fix is released;
until then its details stay out of the repository.

## Template

```markdown
# <what happened, in one line>

Date: YYYY-MM-DD

## What happened
What was seen, where, and its effect.

## Why nothing stopped it
The test, review or rule that should have caught it, and why it did not.

## What we do now
The fix, the rule (link), and the check that enforces it, or why there is none.
```
