# Engineering lessons: security fixes, differential tests, shared branches

Lessons from WaFi's development that are not about speed (those are in
[performance-practices.md](performance-practices.md)). The full security
rules, parser/redactor invariants, checklist, and test-case catalog are in
[security-practices.md](security-practices.md). Each lesson below comes from
something that went wrong or nearly did.

## 1. Security fixes

1. **A hardening change can lower detection.** Gate every WAF change on
   the CRS corpus (5463/5463), the ModSecurity regression and unit suites,
   and their `.known` ratchets, as for any other change. One round of
   parser hardening refused rule files ModSecurity v3 loads (a quoted value
   that unescapes to a lone quote; several rules sharing an id), and
   stopped flagging a malformed multipart separator. The unit tests passed;
   only the suites showed it.
2. **Strict for untrusted input, compatible for operator input.** The same
   check can be right in one place and wrong in another. Virtual patches
   arrive through the API, so they keep the strict checks (balanced quotes,
   one id); rule files are the operator's, and load as v3 loads them.
3. **The direction of a difference matters.** When ours and the reference
   disagree on an input:
   - ours accepting what the reference refuses, in a parser on the request
     path, is treated as a bug and fixed;
   - ours refusing what the reference accepts is kept only with a written
     reason (for the XML reader: libxml2, ModSecurity's own parser, refuses
     it too) and recorded in `tools/compare/README.md` or a `.known` file
     as a `deviation`.
4. **Match a media type by prefix, case-insensitively, the same way
   everywhere.** An exact match on `application/x-www-form-urlencoded` let
   `...; charset=utf-8` past a limit that the multipart check, which
   matched by prefix, applied. When one detector of a family is fixed,
   check the others (AGENTS.md §2, "fix the whole bug class").
5. **Anything an attacker sizes must grow linearly.** A duplicate-attribute
   check that compared each attribute with all before it made one hostile
   XML body take 734 s. Each parser has a test that doubles the input and
   checks the time roughly doubles (`bodies_grow_linearly`).
6. **Limits need tests at the boundary:** one byte under, at, and over,
   for frames, messages, entries, depth and totals.
7. **Detect-mode deviations must never short-circuit downstream security
   context.** When an ingress check (e.g. OpenAPI query validation) returns
   `Err` on the first `detect`-only deviation before attaching matched
   operation context (`ApiOperation`), an attacker can append `?extra=1` to
   skip downstream `block`-mode checks (`readOnly` Mass Assignment, JSON
   Schema, Sequence, BOLA). Once a route matches, evaluate and collect all
   deviations, block only on `Block` actions, and keep the matched context
   attached when passing through.
8. **Never truncate untrusted header or parameter collections below the HTTP
   framing limit inside a security check.** An ad-hoc cap like
   `headers.len() < 32` lets an attacker prepend 32 dummy headers to hide
   `Cookie`, `Authorization`, declared headers, or parameter-pollution
   headers from validation; rely on the HTTP parser's framing cap instead.
9. **Three consecutive audit rounds patching the same file means the
   architecture boundary is wrong.** Across `decode.rs` (#172), `audit.rs`,
   and `wafi-modsec/src/parser/`, iterative security reviews kept discovering
   new multi-layer bypasses inside fault-tolerant salvage/recovery loops
   ("patch-begets-patch"). When one module takes three straight security
   patches, stop adding branches or caches and change the boundary to strict
   parsing + fail-closed policy enforcement (e.g., whole-body `[REDACTED]` on
   malformed bodies, rule `210011` raw-body semantic fallback). Removing
   ~18k lines of salvage code and synthetic tests preserved 5463/5463 CRS,
   all `ext_*` conformance suites, and every real security invariant while
   shrinking the attack and DoS surface.

## 2. Differential tests

1. **Compare what the caller observes:** values, order, accept or refuse,
   and where an error stops the input. Not internal structures.
2. **Make a mismatch readable.** Print the first divergence, with paths as
   text and data as length and digest. A dump of byte arrays hides the
   difference; printing where two tokenizers first diverged showed a
   93-case "bug" was the reference's own truncation setting (#86).
3. **The generator must not fail.** A generator that panics (an empty
   range after a random cut) looks like a failure of the code under test.
4. **Get past the outer checks.** Random mutations of a tar header nearly
   always break its checksum, so they never reach the parsing behind it.
   Fix the checksum up half the time, and lengths and counts likewise.
5. **Write each accepted difference into the test, with its reason.** For
   example, ours refuses GNU sparse tar entries, so the test cuts the
   reference's entries at the first sparse one. Nothing is filtered
   silently.
6. **Before calling it done, run other seeds and a larger scale**
   (`COMPARE_SEED`, `COMPARE_SCALE=10`). Several mismatches appeared only
   past the default count.
7. **Check the oracle's configuration** and pin its version (#86, #94).
8. **"It loads" is not "it is supported".** The feature inventory first
   reported all 21 `ctl:` options as supported, because any `ctl:` name
   loads; 11 do something. A claim of support needs a test that fails
   without the feature. The same goes for hand-computed expectations: a
   check digit worked out by hand was wrong, and the test caught the test.
9. **Pin the reference and follow it.** The conformance target is a
   release (ModSecurity v3.0.19, Coraza v3.9.0, CRS 4.32.0); both engines
   ship about monthly. Re-run the suites and the head-to-head on each new
   release rather than letting the pin age.
10. **The reference has bugs of its own; switch them off, don't copy
    them.** The backtracking regex matcher (#106) first differed from
    libpcre2 on 0.02% of 1.3 million generated cases. Bisecting each to a
    small pattern showed most were PCRE2 10.42's start-of-match
    optimisations and auto-possessification missing matches
    (`/(?=ab)b{0,2}+a/` on `aab`); the rest were real (a group's capture
    is set when it closes, not when it opens; an empty pass of `X+` ends
    the loop). With `PCRE2_NO_START_OPTIMIZE | PCRE2_NO_AUTO_POSSESS` in
    the reference, every case agrees. Generate nested constructs, not
    flat ones: the flat generator passed while nested ones found all
    three bugs.

## 3. Several machines, one branch

1. **Fetch before starting and before committing.** Another machine pushes
   to the shared branch while this one works. Overlapping files are the
   norm, not the exception.
2. **Gate a snapshot, not the working tree.** A full gate run takes about
   an hour, and the tree keeps changing in that time. Make a worktree from
   `HEAD`, apply the change, run the gates there, commit there, rebase onto
   the fetched branch, and re-run the gates of the crates both sides
   touched before pushing.
3. **Keep units small enough to land.** A change that waits a day collides
   with a day of the other machine's work.
4. **Parallel agents on one 8-core machine were not faster.** Builds
   compete for the same cores and disk, and merging their edits cost more
   than it saved. Work sequentially, and parallelise only across machines
   or disjoint files. What made parallel work pay later (the #175
   configuration model, 2026-12-30): every build and test on the 48-core
   build VM (`scripts/ci/vm-cargo.sh`, one source and target directory per
   worktree), the work split by files, and the shared interface committed
   first (a `ScopeKey` type both sides coded against), so the two halves
   merged without conflicts. Give each failing test one owner: two workers
   fixed the same three failures independently.
5. **Clean up what you start.** Stale background wait loops piled up
   unnoticed, and debug builds filled the disk. Stop background jobs once
   their result is read, and keep one target directory per purpose. A wait
   loop must not test `pgrep -f <pattern>` when the pattern is in its own
   command line: the loop matches itself and never ends (eight such loops
   ran for up to 29 hours). Wait on a result file or a recorded PID.
6. **Two machines on one function lose each other's work.** The WAF's
   Content-Type handling was rewritten in four successive waves on one
   machine while the other fixed what each wave broke in the ModSecurity
   suite; each fix was rewritten away by the next wave. Give a module one
   owner at a time, and make the gate symmetric: a machine that cannot run
   a suite (no test data: `scripts/testdata/fetch.sh`) cannot see what it
   breaks. The suites belong in CI for the same reason.
7. **Decide the compatibility rule once.** Hardening and v3 compatibility
   pull apart. The rule applied: a loss of detection is never accepted; a
   deviation that fails closed (stricter than v3) is accepted when it is
   recorded in the `.known` ratchet with its reason. Undecided cases are
   listed for the owner (docs/waf-feature-parity.md), not settled
   silently.
8. **Tests must remove what they create.** About forty test files make
   directories under the system temp directory and do not all remove them,
   and 2,183 had piled up in `/tmp`. A test's scratch directory belongs to
   a guard that deletes it on drop, so it goes even when the test fails:
   `wafi_common::scratch::Scratch`, for every test (docs/testing.md §3).
   A shared one per process is a race as well: two suites running at once
   in one test binary removed each other's upload directory.
9. **A fix that fails closed still runs after the rules.** An engine-level
   backstop (a body over a limit refused) that acted before phase 2 took
   the decision from the operator's own rule (200002's 400 became a 403)
   and broke v3's suite cases. A backstop decides only when no rule did;
   its scope follows what v3, v2 and Coraza do, not past them.
10. **Check that a copy arrived before measuring it.** Under zsh,
    `scp bin $P:wafi-gateway.new` reads `:w` as a modifier of `$P`, and the
    binary was copied to a local file named after the host; the rig kept
    running the old build, and the A/B compared a binary with itself. Brace
    the host (`"${P}:path"`), and check the binary's hash (or a version
    string) on the rig before every measured run.
11. **Measure before building, and keep the result either way.** A union
    automaton for the CRS regexes, kernel TLS and io_uring were each
    measured before adoption: none paid on Azure (the prefilter already
    leaves few regexes to run; the kernel's AES-GCM costs more than
    aws-lc without NIC offload; io_uring saved no CPU at a fixed rate).
    Each is written up (docs/performance-tuning.md §22) so it is not
    tried again blind.
12. **Explain a detection difference sample by sample before acting on
    it.** E11 suggested WaFi blocked 942550 (JSON SQL injection) far more
    often than nginx. Replaying the benign set through the engine alone
    (`cargo run --release -p wafi-modsec --example replay_raw`) and joining
    each sample's verdict with nginx's statuses showed the cause was JSON
    sent as `text/plain`, parsed into ARGS by design, and sorted the rest
    into nginx's own 414s, a deliberate fail-closed limit, libmodsecurity
    misses and libmodsecurity false positives. An aggregate count hides
    which side is wrong; the per-sample join shows it.
13. **Never stop processes by pattern on a shared machine.** One worker's
    `pgrep -f '.../(all|blazehttp|...).sh' | xargs kill` ended the final
    evaluation's jobs on five other rigs. Kill only the PIDs you started
    (keep them), or your own background tasks.
14. **When results from several places are merged, append.** Two scenarios
    wrote `blazehttp.jsonl` on different rigs and the merge copied one over
    the other: a whole scorecard section came out empty. Merge row files by
    appending, and check that every table has rows.
15. **A WAF that learns online gives no reproducible verdicts.** open-appsec
    changed 1.6% of its verdicts between two fresh deployments and learned
    to pass 340 more payloads from a replayed set. Measure such an engine
    from a fresh deployment every time, report the spread, and keep
    WaFi's own scoring frozen (docs/waf-beyond-crs.md).
16. **The same rules give the same detection.** WaFi, nginx + ModSecurity
    and Caddy + Coraza with CRS 4.32 tie within a point on every detection
    set; the engine shows in throughput, evasions and body coverage. To
    move detection, add detectors or change rules, not engines.
17. **Killing a script does not kill its children.** The parent of a
    measurement run was killed; its scenario scripts, each driving a rig,
    lived on for two hours and ran under the next run on the same rigs. Start
    every long run in a process group of its own (`setsid`), record it, kill
    the group on exit, and check that a machine is idle before measuring on
    it (scripts/eval/parallel.sh does all three).
18. **Treat built-in rule IDs as a shared registry across machines.** Two
    branches both claiming `210008` collided on rebase (#175 CRS elevation in
    `semantic.conf` vs. the `REQBODY_ERROR` raw-body semantic fallback,
    renumbered to `210011`). Check `crates/wafi-core/src/waf.rs` (`mod
    builtin` and `DETECT_MARKERS`) and `crates/wafi-core/waf/*.conf` as the
    single source of truth before allocating an ID, and grep `examples/`
    (`combo_dump.rs`, `semantic_eval.rs`) and `tests/` (`wafi_extensions.rs`)
    whenever adding or renumbering a built-in rule.

## 4. Archive parser differentials and heuristic non-convergence (ZIP/DEFLATE)

Fifty-two iterative security-review passes on `crates/wafi-inspect/src/decode.rs`
(Passes 36–52, culminating in archived commit `8456822`; full retrospective in
#172) grew one decoder file from 670 lines to 17,703 lines (~9,300 lines of
multi-parser ZIP/DEFLATE heuristics and ~7,100 lines of tests) with zero live
request-path callers (`wafi-semantic` uses its own 1,375-line `decode.rs`) and
still did not converge. We simplified `zip()` back to a bounded standard
extractor and kept the hard-won taxonomy below so future WAF/content-inspection
work does not repeat the loop.

1. **Multi-parser emulation does not converge ("patch-begets-patch").**
   Trying to make one WAF decoder replicate every malformed-ZIP recovery quirk
   of 7-Zip, Info-ZIP (`unzip`), OpenJDK (`ZipFile`/`ZipInputStream`), Go
   (`archive/zip`), and Python (`zipfile`) under tight CPU/output budgets adds
   layer after layer of queues, caches, skip maps, and fair-share retries.
   Every added mitigation becomes a new boundary for synthetic multi-layer
   bypass findings while real-world security return drops toward zero.
2. **Always weigh security return, live exposure, and industry practice
   (`AGENTS.md` §2).**
   Prioritize live request-path attack surface first. Mainstream WAFs
   (Cloudflare, AWS WAF, ModSecurity/CRS, Coraza) do not emulate four
   incompatible unzip engines on polyglot archives: they parse standard
   archives within strict CPU/memory caps and **fail closed** (flag or block
   structurally ambiguous/malformed archives at the policy layer).
3. **ZIP parser-differential catalog (use for fail-closed anomaly flags, not
   emulation):**
   - *EOCD ambiguity*: reverse vs forward EOCD scans, trailing bytes after
     EOCD, truncated comment length, multi-disk flags (`disk_num != 0 ||
     cd_disk != 0`), concatenated archives, and outer Stored entries enclosing
     an inner `.zip`.
   - *SFX preamble & offset arithmetic*: `base = anchor - cd_size - cd_offset`
     plus negative `base` / 64-bit modular `local_rel` wrap behavior across
     extractors.
   - *ZIP64 (`0x0001`) extra-field divergence*: APPNOTE/Go/OpenJDK `ZipFile`
     read the first `0x0001` block; Python 3.12 `ZipInfo._decodeExtra` clears
     sentinels across multiple blocks; Info-ZIP 6.00 `getZip64Data` checks
     `u32::MAX`-only sentinels bounded by `extra_end`; 7-Zip skips undersized
     blocks and resolves `uncomp` and `comp` incrementally; OpenJDK
     `ZipInputStream.setExtra0` takes the last `0x0001` block.
   - *Bit-3 Data Descriptors*: unbackfilled `comp = 0` in Local File Headers,
     signed (`PK\x07\x08`) vs unsigned 12/20-byte descriptors, and CD vs LFH
     size-authority conflicts.
4. **Archive and DEFLATE DoS primitives to guard in every extractor:**
   - *Zero-output DEFLATE bombs*: thousands of empty stored (`00 00 00 ff ff`),
     fixed, or dynamic Huffman blocks consuming MiB of compressed input with
     zero emitted bytes. Enforce a small per-entry zero-output input cap (e.g.
     16 KiB) in addition to global input/output caps.
   - *Aliased Central Directory entries*: thousands of CD entries referencing
     the same `(data_offset, method)`. Deduplicate by `(data_offset, method)`.
   - *Overlapping Stored tail-alias spans*: 1-byte-shifted Stored spans
     multiplying per-entry fair-share quotas and amplifying output. Never
     multiply fair-share quotas across overlapping raw spans.
   - *Acceleration-cache heap blowup*: a DoS fix that allocates large
     per-request skip maps or binary-lifting jump tables (`LfhZ64Cache` reached
     32,768 nodes × ~808 B ≈ 26.3 MiB, or ~52.6 MiB across two sections) turns
     a CPU DoS fix into a memory DoS vector. Cap per-request scratch memory at
     KB scale.
5. **Reference archive.** The complete 52-pass multi-parser `decode.rs`
   prototype remains inspectable in git history at commit `8456822`
   (`git show 8456822:crates/wafi-inspect/src/decode.rs`).

## 5. Detection, scoping and evaluation (2026-12-30)

1. **A budget reached is a notice, not a finding.** Hardening that turned
   probe caps and lookahead byte budgets into Medium findings (XSS quote
   caps, shell and template lookaheads) took Dev `benign_hard` from 0.17%
   to 6.3% false positives, and every security test still passed. A limit
   says the inspection is incomplete; the policy layer decides what that
   means (`incomplete=match`, rule 210006 scoring, docs/waf-semantic-engine.md).
   Run the benign baseline after every security change to a detector, as
   the recall suites run after every change to the engine: the false
   positive rate is a gate, not a report.
2. **A protection follows the router's decision; it never matches the
   path again.** The LLM API's CRS exclusions matched completion paths by
   regex on every site, so a proxied service with its own
   `/v1/chat/completions` lost the injection rules on its prompts (security
   finding E11). Any second matcher (a regex, another normalisation,
   another case rule) is a differential an attacker can aim between. The
   gateway now resolves each request's site and route once, in the edge
   guard, and every protection reads that `ScopeKey`; the same holds for
   letter case (`path_case`) where the upstream ignores it. Test it with
   path spellings against each capability (`tests/scopes.rs`), not only
   against the router.
3. **Combine detectors by what each is sure of, from per-rule evidence.**
   OR-ing the CRS and the semantic rules gave the best detection and the
   CRS's false positives (23% of `benign_full`). Recording each rule's
   score per request once (`combo_dump`) and computing policies offline
   (`scripts/eval/combo.py`, seconds per policy) showed one rule, 920420,
   behind a third of them (browser beacons sent as `text/plain`). The
   default that followed decides each attack class by the engine that
   parses it (docs/evaluation.md, "Combining the CRS and the semantic
   rules"), the way F5's violation ratings and Cloudflare's managed rules
   do, and widens the allowlists to what browsers and APIs send today. Check
   the computed policy against the real rule set request by request before
   shipping it (it caught a multipart counter rule that would have refused
   every form).
4. **Keep evaluation splits to their purpose.** `train` is for models;
   rule-engine baselines are on `val`; `locked_holdout` is read once per
   release. A holdout reported through months of development is no longer
   blind, which is why the datasets were re-salted (wafi-datasets#2), and
   the re-salt showed the ML export's shortcut defences had been tuned to
   the old split (metadata AUC 0.527 there, 0.675 on the new one). A
   defence tuned on one split is tested under a second salt before it is
   trusted.
5. **A default must not change latency.** The first built-in `llm` profile
   turned on output scanning, which holds a stream's tokens back for a
   window: correct as a choice, wrong as a silent default (the streaming
   tests caught it). Defaults that add buffering or delay are opt-in.
6. **Bound a randomised test by computing the distribution.** A HyperLogLog
   test keyed per process failed one run in 170; a simulation of the
   estimator gave the bound that cannot fail (and the exact failure rate of
   the old one) instead of a widened guess.
7. **Check what the documentation claims against the code.** Docs written
   in parallel from a design overstated what the path-spelling tests
   covered and promised API state across a process restart that a restart
   cannot keep; a read of the code before merging corrected both.

