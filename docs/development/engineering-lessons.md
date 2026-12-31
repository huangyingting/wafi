# Engineering lessons: security fixes, differential tests, shared branches

Lessons from WaFi's development that are not about speed (those are in
[performance/practices.md](../performance/practices.md)). Each lesson below
comes from something that went wrong or nearly did: it says what happened,
then the rule that follows. The security rules themselves, the review
checklist and the test catalog are in
[security/practices.md](../security/practices.md); the findings behind many
of these lessons are in [security/findings.md](../security/findings.md).

Other documents cite lessons by section and item number (§3, item 10), so
new lessons go at the end of their section.

Contents: [1. Security fixes](#1-security-fixes) ·
[2. Differential tests](#2-differential-tests) ·
[3. Several machines, one branch](#3-several-machines-one-branch) ·
[4. Archive parser differentials](#4-archive-parser-differentials-and-heuristic-non-convergence-zipdeflate) ·
[5. Detection, scoping and evaluation](#5-detection-scoping-and-evaluation-2026-12-30)

## 1. Security fixes

1. **A hardening change can lower detection.** One round of hardening the
   SecLang rule-file parser refused rule files that ModSecurity v3 loads (a
   quoted value that unescapes to a lone quote; several rules sharing an
   id), and stopped flagging a malformed multipart separator. Its unit
   tests passed; only the conformance suites showed the loss. Gate every
   WAF change, hardening included, on the CRS corpus (5463/5463), the
   ModSecurity regression and unit suites, and their `.known` ratchets
   (files of known failure counts that may only go down).
2. **Strict for untrusted input, compatible for operator input.** The same
   check can be right in one place and wrong in another. Virtual patches
   arrive through the admin API from whoever holds a token, so they keep
   the strict checks (balanced quotes, one rule id); rule files are the
   operator's own, and load as ModSecurity v3 loads them.
3. **The direction of a difference matters.** When WaFi's parser and the
   reference implementation disagree on an input:
   - WaFi accepting what the reference refuses, in a parser on the request
     path, is treated as a bug and fixed;
   - WaFi refusing what the reference accepts is kept only with a written
     reason (for the XML reader: libxml2, the parser ModSecurity itself
     uses, refuses it too) and recorded as a `deviation` in
     `tools/compare/README.md` or a `.known` file.
4. **Match a media type by its essence, case-insensitively, the same way
   everywhere.** One body-size check compared `Content-Type` exactly with
   `application/x-www-form-urlencoded`, so
   `application/x-www-form-urlencoded; charset=utf-8` passed a limit that
   the multipart check, which matched by prefix, applied. When one detector
   of a family is fixed, check the others (AGENTS.md §2, "fix the whole bug
   class").
5. **Anything an attacker sizes must grow linearly.** A duplicate-attribute
   check that compared each XML attribute with every attribute before it
   made one hostile body take 734 s. Each body parser now has a test that
   doubles the input and checks that the time roughly doubles
   (`bodies_grow_linearly` in `crates/wafi-modsec/tests/it/hostile_bodies.rs`).
6. **Limits need tests at the boundary:** one byte under the limit, at it,
   and over it, for frames, messages, entries, depth and totals. A limit
   tested only far past it can be off by one where it matters.
7. **A deviation in `detect` mode must never end the checks that block.**
   The API contract check returned at the first deviation it found, before
   it attached the matched operation to the request. Query validation runs
   first and was in `detect` mode, so appending an undeclared parameter
   (`?extra=1`) made the check return early, and every `block`-mode check
   after it (mass assignment through `readOnly` properties, the body's JSON
   Schema, sequence prerequisites, BOLA) was skipped. Once a route
   matches, evaluate every check, collect all deviations, refuse only on
   those whose mode is `block`, and keep the matched context attached when
   the request passes.
8. **Never cap a header or parameter collection inside a security check
   below what the HTTP parser allows.** The API check read only the first
   32 headers, so 32 dummy headers in front hid `Cookie`, `Authorization`,
   declared headers and duplicate-parameter evidence from it. Rely on the
   HTTP server's framing limits instead of a second, smaller cap.
9. **Three review rounds in a row patching the same module means its
   boundary is wrong.** The ZIP decoder, audit-log redaction and the
   SecLang rule-file parser each kept producing new multi-step bypasses in
   their fault-tolerant salvage and recovery code: every patch created the
   next finding ("patch begets patch"). When one module takes three
   consecutive security patches, stop adding branches or caches and move
   the boundary: parse strictly, and enforce at the policy layer, failing
   closed (a whole-body `[REDACTED]` for malformed bodies in the audit log;
   rule 210011, which runs the semantic engine over the raw body when it
   could not be parsed). Removing about 18,000 lines of salvage code and
   its synthetic tests kept the CRS corpus at 5463/5463, every `ext_*`
   conformance suite and every real security invariant, and shrank the
   attack and denial-of-service surface.

## 2. Differential tests

A differential test runs the same generated inputs through WaFi's
implementation and the crate or library it replaced (the reference, or
oracle) and compares the results (`tools/compare`).

1. **Compare what the caller observes:** values, order, accept or refuse,
   and where an error stops the input; not internal structures, which may
   legitimately differ.
2. **Make a mismatch readable.** Print the first divergence, with paths as
   text and data as length and digest. A dump of byte arrays hides the
   difference: printing where two tokenizers first diverged showed that a
   93-case "bug" was the reference's own truncation setting (issue #86).
3. **The generator must not fail.** A generator that panics (an empty
   range after a random cut) looks like a failure of the code under test.
4. **Get past the outer checks.** Random mutations of a tar header nearly
   always break its checksum, so they never reach the parsing behind it.
   Fix the checksum up half the time, and lengths and counts likewise.
5. **Write each accepted difference into the test, with its reason.** For
   example, WaFi's tar reader refuses GNU sparse entries, so the test cuts
   the reference's entries at the first sparse one. Nothing is filtered
   silently.
6. **Before calling it done, run other seeds and a larger scale**
   (`COMPARE_SEED`, `COMPARE_SCALE=10`). Several mismatches appeared only
   past the default number of inputs.
7. **Check the oracle's configuration, and pin its version.** A reference
   run with a non-default setting, or a newer release, produces
   "differences" that are not WaFi's (issues #86, #94).
8. **"It loads" is not "it is supported".** The WAF feature inventory first
   reported all 21 `ctl:` options as supported, because any `ctl:` name
   loads; 11 did something. A claim of support needs a test that fails
   without the feature. The same goes for hand-computed expectations: a
   check digit worked out by hand was wrong, and the test caught the test.
9. **Pin the reference and follow it.** The conformance target is a
   release (ModSecurity v3.0.19, Coraza v3.9.0, CRS 4.32.0); both engines
   ship about monthly. Re-run the suites and the head-to-head comparison on
   each new release rather than letting the pin age.
10. **The reference has bugs of its own; switch them off, don't copy
    them.** The backtracking regex matcher (for the patterns only PCRE can
    run, issue #106) first differed from libpcre2 on 0.02% of 1.3 million
    generated cases. Bisecting each to a small pattern showed that most
    were PCRE2 10.42's start-of-match optimisations and
    auto-possessification missing matches (`/(?=ab)b{0,2}+a/` on `aab`);
    the rest were real bugs in WaFi's matcher (a group's capture is set
    when the group closes, not when it opens; an empty pass of `X+` ends
    the loop). With `PCRE2_NO_START_OPTIMIZE | PCRE2_NO_AUTO_POSSESS` set
    in the reference, every case agrees. Generate nested constructs, not
    flat ones: the flat generator passed, while nested ones found all three
    bugs.

## 3. Several machines, one branch

WaFi was developed by several machines (and several AI coding sessions)
pushing to one shared branch. These lessons are about working that way.

1. **Fetch before starting and before committing.** Others push to the
   shared branch while you work, and overlapping files are the norm, not
   the exception.
2. **Gate a snapshot, not the working tree.** A full gate run takes about
   an hour, and the tree keeps changing in that time. Make a worktree from
   `HEAD`, apply the change, run the gates there, commit there, rebase onto
   the fetched branch, and re-run the gates of the crates both sides
   touched before pushing.
3. **Keep units small enough to land.** A change that waits a day collides
   with a day of everyone else's work.
4. **Parallel agents on one 8-core machine were not faster.** Their builds
   competed for the same cores and disk, and merging their edits cost more
   than it saved. Work sequentially, and parallelise only across machines
   or disjoint files. What later made parallel work pay, when the
   configuration model was split between two sessions (2026-12-30): every
   build and test ran on the 48-core build VM (`vm-cargo.sh`, since
   replaced by `scripts/dev/machine`; one source and target directory per
   worktree), the work was split by
   files, and the shared interface was committed first (the type that
   names a request's site and route, which both halves coded against), so
   the two halves merged without conflicts. Give each failing test one
   owner: two sessions once fixed the same three failures independently.
5. **Clean up what you start.** Stale background wait loops piled up
   unnoticed, and debug builds filled the disk. Stop background jobs once
   their result is read, and keep one target directory per purpose. A wait
   loop must not test `pgrep -f <pattern>` when the pattern is in its own
   command line: the loop matches itself and never ends (eight such loops
   ran for up to 29 hours). Wait on a result file or a recorded PID.
6. **Two machines on one function lose each other's work.** The WAF's
   Content-Type handling was rewritten in four successive review rounds on
   one machine, while another fixed what each round broke in the
   ModSecurity suite; each fix was rewritten away by the next round. Give a
   module one owner at a time, and make the gate the same everywhere: a
   machine that cannot run a suite (no test data: run
   `scripts/test/testdata/fetch.sh`) cannot see what it breaks. The suites belong
   in CI for the same reason.
7. **Decide the compatibility rule once.** Hardening and ModSecurity v3
   compatibility pull apart. The rule applied: a loss of detection is never
   accepted; a deviation that fails closed (stricter than v3) is accepted
   when it is recorded in the `.known` ratchet with its reason. Undecided
   cases are listed for a decision ([waf/feature-parity.md](../waf/feature-parity.md)),
   not settled silently.
8. **Tests must remove what they create.** About forty test files made
   directories under the system temp directory and did not all remove
   them; 2,183 had piled up in `/tmp`. A test's scratch directory belongs
   to a guard that deletes it on drop, so it goes even when the test fails:
   `wafi_common::scratch::Scratch`, for every test ([testing.md](testing.md) §3).
   A scratch directory shared per process is a race as well: two suites
   running at once in one test binary removed each other's upload
   directory.
9. **A fix that fails closed still runs after the rules.** An engine-level
   backstop (refusing a body over a size limit) that acted before phase 2
   took the decision away from the operator's own rule (rule 200002's 400
   became a 403) and broke ModSecurity v3's suite cases. A backstop decides
   only when no rule did, and its scope follows what ModSecurity v3, v2 and
   Coraza do, not past them.
10. **Check that a copy arrived before measuring it.** Under zsh,
    `scp bin $P:wafi-gateway.new` reads `:w` as a modifier of `$P`, and the
    binary was copied to a local file named after the host; the test rig
    kept running the old build, and the A/B comparison compared a binary
    with itself. Brace the host (`"${P}:path"`), and check the binary's
    hash (or a version string) on the rig before every measured run.
11. **Measure before building, and keep the result either way.** A union
    automaton for the CRS's regexes, kernel TLS and io_uring were each
    measured before adoption: none paid on Azure (the prefilter already
    leaves few regexes to run; the kernel's AES-GCM costs more than
    aws-lc's without NIC offload; io_uring saved no CPU at a fixed request
    rate). Each is written up ([performance/tuning.md](../performance/tuning.md) §22) so it
    is not tried again blind.
12. **Explain a detection difference sample by sample before acting on
    it.** The comparison of the CRS as shipped against the CRS tuned for
    APIs suggested WaFi blocked rule 942550 (JSON SQL injection) far more
    often than nginx with libmodsecurity. Replaying the benign set through
    the engine alone (`cargo run --release -p wafi-modsec --example
    replay_raw`) and joining each sample's verdict with nginx's status
    showed the cause: JSON sent as `text/plain`, which WaFi parses into
    ARGS by design. It sorted the rest into nginx's own 414 refusals, a
    deliberate fail-closed limit, libmodsecurity's misses and
    libmodsecurity's false positives. An aggregate count hides which side
    is wrong; the per-sample join shows it.
13. **Never stop processes by pattern on a shared machine.** One session's
    `pgrep -f '.../(all|blazehttp|...).sh' | xargs kill` ended the final
    evaluation's jobs on five other test rigs. Kill only the PIDs you
    started (keep them), or your own background tasks.
14. **When results from several places are merged, append.** Two scenarios
    wrote `blazehttp.jsonl` on different rigs, and the merge copied one over
    the other: a whole scorecard section came out empty. Merge row files by
    appending, and check that every table has rows.
15. **A WAF that learns online gives no reproducible verdicts.**
    open-appsec changed 1.6% of its verdicts between two fresh deployments,
    and learned to pass 340 more payloads from a replayed set. Measure such
    an engine from a fresh deployment every time, report the spread, and
    keep WaFi's own scoring frozen ([waf/beyond-crs.md](../waf/beyond-crs.md)).
16. **The same rules give the same detection.** WaFi, nginx with
    ModSecurity and Caddy with Coraza, all running CRS 4.32, tie within a
    point on every detection set; the engine shows in throughput, evasions
    and body coverage. To move detection, add detectors or change rules,
    not engines.
17. **Killing a script does not kill its children.** The parent of a
    measurement run was killed; its scenario scripts, each driving a rig,
    lived on for two hours and ran under the next run on the same rigs.
    Start every long run in a process group of its own (`setsid`), record
    it, kill the group on exit, and check that a machine is idle before
    measuring on it (`scripts/eval/parallel.sh` does all three).
18. **Treat built-in rule IDs as a registry shared by everyone.** Two
    branches each gave rule ID 210008 to a new built-in rule (one raising
    the CRS's anomaly score to its threshold when a rule of a class the
    semantic engine does not cover matched, the other the fallback that
    runs the semantic engine over an unparseable body); the
    collision surfaced only on rebase, and the fallback was renumbered
    210011. Before allocating an ID, check `crates/wafi-core/src/waf.rs`
    (`mod builtin` and `DETECT_MARKERS`) and `crates/wafi-core/waf/*.conf`,
    the single source of truth, and grep the examples
    (`crates/wafi-modsec/examples/combo_dump.rs`, `semantic_eval.rs`) and
    tests (`crates/wafi-modsec/tests/it/wafi_extensions.rs`) whenever a
    built-in rule is added or renumbered.

## 4. Archive parser differentials and heuristic non-convergence (ZIP/DEFLATE)

On 2026-12-29, 17 consecutive security review rounds on WaFi's ZIP/DEFLATE
decoder (`crates/wafi-inspect/src/decode.rs`) grew the file from 670 lines
to 17,703 (about 9,300 lines of heuristics emulating several unzip
implementations, and about 7,100 lines of tests), and the findings still
did not converge. No live request reached the decoder: the request
analysis layer that uses it is not wired to traffic, and the semantic
engine has its own decoder. The ZIP reader was cut back to a bounded
standard extractor of about 300 lines; the taxonomy below is kept so that
future content-inspection work does not repeat the loop (issue #172;
[decisions.md](decisions.md), 2026-12-29).

1. **Emulating several parsers does not converge ("patch begets patch").**
   Trying to make one WAF decoder reproduce how 7-Zip, Info-ZIP (`unzip`),
   OpenJDK (`ZipFile`/`ZipInputStream`), Go (`archive/zip`) and Python
   (`zipfile`) each recover from malformed archives, under tight CPU and
   output budgets, adds layer after layer of queues, caches, skip maps and
   fair-share retries. Every added mitigation becomes a new boundary for
   synthetic multi-step bypasses, while the real-world security return
   drops toward zero.
2. **Weigh security return, live exposure and industry practice
   (AGENTS.md §2).** Review the live request path first. Mainstream WAFs
   (Cloudflare, AWS WAF, ModSecurity with the CRS, Coraza) do not emulate
   four incompatible unzip engines on polyglot archives: they parse
   standard archives within strict CPU and memory caps and **fail closed**
   (flag or block structurally ambiguous or malformed archives at the
   policy layer).
3. **The ZIP parser-differential catalog** (use it to choose what to flag
   as ambiguous, not what to emulate):
   - *End-of-central-directory (EOCD) ambiguity*: scanning for the EOCD
     backwards or forwards, trailing bytes after it, a truncated comment
     length, multi-disk flags (`disk_num != 0 || cd_disk != 0`),
     concatenated archives, and outer stored entries enclosing an inner
     `.zip`.
   - *Self-extracting preambles and offset arithmetic*:
     `base = anchor - cd_size - cd_offset`, with negative bases and 64-bit
     wrap-around of local offsets treated differently by each extractor.
   - *ZIP64 extra field (`0x0001`) differences*: APPNOTE, Go and OpenJDK's
     `ZipFile` read the first `0x0001` block; Python 3.12's
     `ZipInfo._decodeExtra` clears sentinels across several blocks;
     Info-ZIP 6.00's `getZip64Data` checks only `u32::MAX` sentinels,
     bounded by the end of the extra field; 7-Zip skips undersized blocks
     and resolves the uncompressed and compressed sizes one at a time;
     OpenJDK's `ZipInputStream.setExtra0` takes the last `0x0001` block.
   - *Data descriptors (general-purpose bit 3)*: compressed size 0 left in
     the local file header, signed (`PK\x07\x08`) against unsigned 12- or
     20-byte descriptors, and conflicts between the central directory's and
     the local header's sizes.
4. **Archive and DEFLATE denial-of-service primitives to guard in every
   extractor:**
   - *DEFLATE streams that produce nothing*: thousands of empty stored
     (`00 00 00 ff ff`), fixed or dynamic Huffman blocks consume megabytes
     of input with no output. Cap the input an entry may consume without
     output (for example 16 KiB), besides the global input and output caps.
   - *Aliased central-directory entries*: thousands of entries pointing at
     the same data offset and method. Deduplicate by `(data offset, method)`.
   - *Overlapping stored spans*: stored spans shifted by one byte multiply
     each entry's fair share of the output budget. Never multiply quotas
     across overlapping raw spans.
   - *Acceleration caches that blow up the heap*: a fix for a CPU problem
     that allocates large per-request skip maps or jump tables turned into
     a memory problem (one such cache reached 32,768 nodes of about 808
     bytes, 26.3 MiB, or about 52.6 MiB across two sections). Keep
     per-request scratch memory at kilobyte scale.
5. **Reference archive.** The complete multi-engine prototype can still be
   read in git history:
   `git show 8456822:crates/wafi-inspect/src/decode.rs`.

## 5. Detection, scoping and evaluation (2026-12-30)

1. **A budget reached is a notice, not a finding.** A review round turned
   the semantic engine's probe caps and lookahead byte budgets (the XSS
   quote-breakout caps, the shell and template lexers' lookaheads) into
   Medium findings. Benign requests with attack-like syntax (the
   evaluation's `benign_hard` set) went from 0.17% to 6.3% false
   positives, and every security test still passed. A limit says the
   inspection is incomplete; the policy layer decides what that means (the
   rules' `incomplete=match`, rule 210006's scoring;
   [waf/semantic-engine.md](../waf/semantic-engine.md)). Run the benign
   baseline after every security change to a detector, as the recall
   suites run after every change to the engine: the false-positive rate is
   a gate, not a report.
2. **A protection follows the router's decision; it never matches the
   path again.** The LLM API's relaxed CRS settings matched completion
   paths by regular expression on every site, so a proxied service with
   its own `/v1/chat/completions` lost the injection rules on its JSON
   bodies (security finding E11). Any second matcher (a regex, another
   normalisation, another letter-case rule) is a difference an attacker
   can aim between. The gateway now resolves each request's site and route
   once, in the edge guard, and every protection reads that result; the
   same holds for letter case (`path_case`) where the upstream ignores it
   ([security/model.md](../security/model.md), **Scopes**). Test it by
   sending path spellings to each protection
   (`crates/wafi-gateway/tests/it/scopes.rs`), not only to the router.
3. **Combine detectors by what each is sure of, from per-rule evidence.**
   Blocking when either the CRS or the semantic rules matched gave the best
   detection and all of the CRS's false positives (23% of the benign set).
   Recording each rule's score per request once (the `combo_dump` example)
   and computing candidate policies offline (`scripts/waf/combo.py`,
   seconds per policy) showed one rule, 920420, behind a third of them
   (browser beacons sent as `text/plain`). The default that followed
   decides each attack class by the engine that parses it
   ([evaluation.md](../benchmarks/evaluation.md), "Combining the CRS and the semantic
   rules"), the way F5's violation ratings and Cloudflare's managed rules
   do, and widens the allow-lists to what browsers and APIs send today.
   Check the computed policy against the real rule set request by request
   before shipping it: that check caught a multipart counter rule that
   would have refused every form.
4. **Keep evaluation splits to their purpose.** The `train` split is for
   models; rule-engine baselines are measured on `val`; `locked_holdout` is
   read once per release. A holdout reported through months of development
   is no longer blind, which is why the datasets were re-split with a new
   salt (wafi-datasets issue #2). The new split showed that the ML export's
   defences against shortcut features had been tuned to the old one
   (metadata AUC 0.527 there, 0.675 on the new one). Test a defence tuned
   on one split under a second salt before trusting it.
5. **A default must not change latency.** The first built-in `llm` profile
   turned on output scanning, which holds a stream's tokens back for a
   window: correct as a choice, wrong as a silent default (the streaming
   tests caught it). Defaults that add buffering or delay are opt-in.
6. **Bound a randomised test by computing the distribution.** A
   HyperLogLog test keyed per process failed one run in 170. A simulation
   of the estimator gave a bound that cannot fail (and the exact failure
   rate of the old one), instead of a widened guess.
7. **Check what the documentation claims against the code.** Documents
   written in parallel from a design overstated what the path-spelling
   tests covered, and promised API state across a process restart that a
   restart cannot keep; a read of the code before merging corrected both.
