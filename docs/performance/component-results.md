# In-house components: results against the crates they replaced and the best in class

WaFi replaces third-party crates on the request path and on untrusted
input with code of its own, and keeps a replacement only if it is
conformant, fuzzed, and faster than the crate it replaced in every
measured case, including the portable path (AGENTS.md §2; the procedure is
[performance/practices.md](practices.md) §6). This document is
the record of those comparisons: for each in-house component, the crate it
replaced, what was measured against it and against the best
implementation of its class, where the other side was faster and why, and
what was taken from it. It is for anyone changing one of these components
or deciding whether a replacement may stay.

**How to read the numbers.**
- *Ratios* such as 1.24× are the other side's time over ours: above 1 we
  are faster. "0.62× its time" means we take 62% of its time.
- *Instructions* are counted with callgrind (valgrind's instruction-level
  profiler), which is stable on a shared machine; *times* come from
  interleaved runs on quiet Azure Spot VMs, pinned to one core (method:
  [performance/practices.md](practices.md) §2).
- The **portable path** is the code a CPU runs with no run-time-selected
  instructions, only its architecture's baseline (SSE2 on x86-64, NEON on
  aarch64); `WAFI_SIMD=portable` forces it.
- CPU families: Ice Lake (Intel Xeon 8370C), Emerald and Granite Rapids
  (newer Xeons), Zen 3 and Zen 4 (AMD EPYC 7763 and 9V74), Neoverse N1
  (Ampere Altra) and N2 (Azure Cobalt 100), Cobalt 200. The **build VM** is
  the Xeon 8370C machine builds and callgrind runs happen on; **rigs** are
  leased benchmark VMs ([build-and-rigs.md](../development/build-and-rigs.md)).
- Each section gives the date of its numbers. Unless noted they are from
  2026-12-25 to 2026-12-28; later sections and rounds say when they were
  measured, and older figures in a section are the "before" of a change,
  not the current state.

The reproducible benchmarks and differential tests are in `tools/compare`
(its README lists every replacement, the crate compared and the tests;
this document records the ones with a written comparison); the
instruction gate against a stored baseline is
`scripts/perf/micro/callgrind-check.sh`. The step-by-step stories are GitHub
issues #84–#100 (index: issue #97).

| Component | Replaced | Section |
| --- | --- | --- |
| codecs (hex, Base64, percent-encoding, forms), metrics, the bounded cache, `httpdate`, `glob`, random numbers, constant-time compare | hex, base64, percent-encoding, form_urlencoded, prometheus, moka, httpdate, glob, fastrand, subtle | [wafi-common](#wafi-common-codecs-the-bounded-cache-metrics-tools) |
| classifier kernels and tokenizer (`wafi-classifier`) | gemm, HF `tokenizers` | [wafi-classifier](#wafi-classifier-classifier-kernels-and-tokenizer) |
| YAML, Unicode normalisation, IDNA, safetensors header | serde_yaml, icu_normalizer, idna, jsonschema's hostname checks, safetensors | [Text formats](#text-formats-yaml-unicode-idna-safetensors) |
| digests, `t:htmlEntityDecode`, `@ipMatch`, name lookups, Redis and DNS clients | md-5, sha1, html-escape, ipnetwork, phf, redis, hickory-proto | [wafi-core and wafi-modsec](#wafi-core-and-wafi-modsec-io-clients-and-waf-primitives) |
| byte search (`wafi_common::find`) | memchr | [Byte search](#byte-search-wafi_commonfind-replacing-memchr) |
| zstd decoding (not used by the gateway) | zstd (libzstd) | [zstd decoding](#zstd-decoding-wafi_commonzstd) |
| JSON Schema | jsonschema | [JSON Schema](#json-schema-json_schema) |
| HTTP types (`wafi-http-types`) | http | [HTTP types](#http-types-wafi-http-types) |
| the WAF engine's per-request cost | (against its own earlier versions; against libmodsecurity and Coraza: [benchmarks/waf-engine.md](../benchmarks/waf-engine.md)) | [The WAF engine](#the-waf-engine-per-request) |
| `memcpy` and friends for the static release (`wafi-mem`) | musl's | [String functions](#string-functions-for-the-static-release-wafi-mem-replacing-musls) |

## Contents

- [wafi-common: codecs, the bounded cache, metrics, tools](#wafi-common-codecs-the-bounded-cache-metrics-tools)
- [wafi-classifier: classifier kernels and tokenizer](#wafi-classifier-classifier-kernels-and-tokenizer)
- [Text formats: YAML, Unicode, IDNA, safetensors](#text-formats-yaml-unicode-idna-safetensors)
- [wafi-core and wafi-modsec: I/O clients and WAF primitives](#wafi-core-and-wafi-modsec-io-clients-and-waf-primitives)
  - [Byte search](#byte-search-wafi_commonfind-replacing-memchr)
- [zstd decoding](#zstd-decoding-wafi_commonzstd)
- [JSON Schema](#json-schema-json_schema)
- [HTTP types](#http-types-wafi-http-types)
- [The WAF engine (per request)](#the-waf-engine-per-request)
- [String functions for the static release](#string-functions-for-the-static-release-wafi-mem-replacing-musls)

## wafi-common: codecs, the bounded cache, metrics, tools

Against the replaced crates (hex, base64, percent-encoding,
form_urlencoded, moka, prometheus, httpdate, glob, fastrand, subtle): every
case wins on every level and on Ice Lake, Zen 4 and Cobalt 100, portable
path included. The thinnest margins, and why they stay thin:
- `rand::u64` (1.00×) and `usize(..n)` (1.06×): fastrand runs the same
  generator (wyrand, one 64×64→128 multiply); nothing is left to remove.
- Gauge inc+dec at 8 threads (1.03×): one atomic add on one shared line on
  both sides; striping a gauge would break `set`.
- `percent::parse_form` (1.03–1.30×).

Where a crate beat us first, without CPU instructions, and the fix:

| Case | Why the crate won | Fix |
| --- | --- | --- |
| moka, 8 threads, 90% get / 10% evicting insert (0.89× on a quiet VM, hidden by load) | our insert drained every thread's use buffer under the policy lock; moka drains by `try_lock`, amortised | then: drain only the inserting thread's buffer; now: the S3-FIFO redesign below (the bounded cache) |
| base64, portable, 1 KB+ | the same one-table loop as ours | modp_b64-style four pre-shifted tables, four groups a round; encode by a 4096-entry pair table (1.21–1.40×). A 512 KiB two-character table was faster only while cached: not used |
| base64 16 B | `vec![0; n]` is `calloc` (+4–5 ns); encoders re-validated their UTF-8 output | append to unzeroed capacity; one `unsafe` String build with a debug assertion |
| prometheus `with_label_values`, 1 thread (36 vs 70 ns) | one FNV hash, no value comparison (so `("ab","c")` and `("a","bc")` are one child there, a prometheus bug) | thread-local recall of children, a wyhash-style hash, packed key beside the child |
| histogram `observe` | prometheus marks small ops `#[inline]`; we divided by the stripe count | inlined; mask and branch-free bucket count |
| httpdate | the crate reads fixed layouts at fixed positions | the same, for all three forms |
| glob `rules/**/*.conf` (a tie) | we sorted results as `Path`s (60 µs a call) | sort by bytes with the separator lowest (tested against `Path::cmp`) |

**Codecs against the best** (simdutf 9.6 through its bindings, base64-simd
and hex-simd 0.8; our best path: AVX2/AVX-512 VBMI on x86, NEON on Arm):
- Decoding from 1 KB we beat simdutf on x86 (1.19–1.76×) and are level on
  Cobalt (0.98–1.08×); hex we beat hex-simd from 1 KB everywhere
  (1.14–1.33× decode; 1.6–1.9× encode on Cobalt, where its NEON path is
  weaker).
- Base64 encode is within a few percent of simdutf (0.93–1.06×): its VBMI
  loop is the same three instructions a block; the 4–7% on Ice Lake grows
  with size and is not explained yet (store alignment is the suspect).
- Short inputs (8–64 B) still trail by 0.65–0.93×: a fixed 50–90
  instructions a call (the per-path copy's prologue, a bounds check per
  kernel). A straight-line function per path for ≤32 bytes would close it,
  for 2–5 ns a call.
- What got us there: output written into uninitialised capacity (one
  `unsafe` `set_len`; debug builds run the writer twice over 0x00 and 0xff
  and compare); whole short-input functions multiversioned (a `String`
  returned from a non-inlined function cost callers 4–8 ns through a failed
  store forward); 128-bit steps from 16 bytes with an overlapping last
  block; VBMI loops unrolled 4×; Base64 decoding by nibbles (Muła); pointer
  stepping instead of indexed stores (Intel's store-address ports take
  simple addresses only: hex encode 206 → 152 ns at 4 KB); hex encode on
  AVX-512 CPUs runs the AVX2 copy (`VPERMT2B` is port-5 only on Ice Lake).
- With no SIMD of their own, UTF-8 validation is std's: 9–15× behind
  simdutf on non-ASCII text (backlog).

**The bounded cache** (`crates/wafi-common/src/cache.rs`: the HTTP
response cache and the WAF's persistent collections), against moka, which
it replaced, and quick_cache 0.8, the fastest we found: the first version,
an exact LRU, was 2.5–6× behind quick_cache. Redesigned: S3-FIFO per shard (Yang et al., SOSP 2023), a
keyed fold-multiply hash (four random 64-bit keys per map; the length folded
in by a multiply, after a draft that xor-ed it in let `"xy"` and `"xyx"`
collide under any keys), a 2 ms clock thread (a clock read per lookup cost
8–9 ns on x86 and 55 ns on Cobalt, even `CLOCK_MONOTONIC_COARSE`), in-place
replacement, eight shards per core. Result: within 1.17× of quick_cache
everywhere, faster than it on Cobalt at 8 threads, 3.4–16× faster than moka.
quick_cache still leads single-threaded hits by 13–17%: its table holds
4-byte slab indices (ours 8 bytes: half-hash and slot) and it has no
lifetime to check.

**Metrics** against Prometheus Go 1.25 and VictoriaMetrics 1.45 (Go 1.26):
we lead every row (2-label lookup + inc 25.0 ns against 85.1 and 91.5;
render of 209 lines 13.1 µs against 152.8 and 79.8) except histogram
observe, 1 thread, Ice Lake: VictoriaMetrics 17.9 ns against our 22.3, as it
keeps log-spaced buckets and no sum until a scrape, where we keep the
Prometheus buckets the API exposes and an exact `_sum`.

## wafi-classifier: classifier kernels and tokenizer

`crates/wafi-classifier` is the DeBERTa prompt-injection classifier the
LLM API's guard runs (formerly named wafi-guard), with its own matrix
kernels and tokenizer.

- **Kernels** (issues #84, #85): per-CPU paths chosen at start-up. Gateway default
  (f16): −62…−74% on Arm, −14…−35% on mid/long texts on Emerald and Granite
  Rapids; opt-in bf16/int8 −26…−90% where the instructions exist. The
  portable build beats gemm's scalar path on every product on 10 CPUs, and
  the whole model is 7–19× faster than the old portable path.
- **Against llama.cpp/ggml** (one DeBERTa linear layer): from 8 rows we are
  1.1–2.7× faster on x86 and 2.6–10× on Cobalt 200 (each loaded weight
  serves up to 12 rows from registers; tinyBLAS packs nothing); our int8 is
  2–10× faster than q8_0. ggml wins a single row (4–6 independent column
  accumulators; the gateway never scores one row) and, at 4 threads and
  ≤16 rows on Emerald Rapids, by its atomic-counter chunking against our
  static rayon split.
- **Precision** (issue #98): no layer or layer range is safe in bf16; rounding
  activations to 8 significant bits is what flips verdicts. 16-bit
  activations with exact f16 weights (bf16x3) is as accurate as f16, so it
  is the only reduced path on by default. int8 flips 43 of the 779-text set
  (42 of them among 250 texts chosen to score near the threshold); a
  q8_0-style grouping would halve that, not remove it.
- **Tokenizer** (issue #86): 5.7–14× HF `tokenizers` (word cache warm or cold),
  loading 2.0× faster; ids identical on 104k texts. Viterbi was 60% of the
  time: the `HashMap<(node, byte)>` trie became a double array (1.3–1.9×
  over a sorted-children trie). Against sentencepiece's C++ encoder:
  1.24–2.06×, the same lattice-free Viterbi; our margin is ASCII fast paths,
  reused buffers and splitting at `▁` first.

## Text formats: YAML, Unicode, IDNA, safetensors

| Area | Replaced | Result |
| --- | --- | --- |
| YAML | serde_yaml 0.9.34 | 1.78× on the slowest file, 3.8–4.4× on large ones |
| idn-hostname / hostname | jsonschema 0.67 + idna 1.1 | 2.7–4.9× / 2.0× |
| `to_ascii` | idna 1.1 | 1.04–1.8× per Unicode host, 1.3–3.4× on ASCII hosts |
| NFC | icu_normalizer 2.4 | 1.24–3.8× |
| safetensors header | safetensors 0.8 | 1.5× |

- **Against rapidyaml** (355 files): its tree is 2× ahead (a flat
  index-linked node array, scalars left as views, typed only when read);
  building our `serde_json::Value` alone is 25–30% of our time. For a full
  YAML-to-JSON conversion we are level (0.79–1.04×). Closing it means a
  ryml-like tree and a different `to_json` return type.
- **Against ICU4C 74**: NFC 1.7–6.4× faster, except decomposed Korean
  (0.74×): ICU composes conjoining jamo arithmetically in its main loop;
  we go through the composition table pair by pair. A jamo fast path is
  open.
- **What idna taught us**: pass an input A-label through after checking it
  (Punycode is canonical, so `encode(decode(x)) == x` for every accepted
  body; checked on 8.5 million bodies, kept by
  `decoded_punycode_encodes_back`), divide by multiplying with exact
  reciprocals, one-lookup tables with 256-code-point page indexes and
  "plain pages", and a two-tier ASCII fast path that covers more than
  idna's passthrough.

## wafi-core and wafi-modsec: I/O clients and WAF primitives

| Component | Replaced | Result (ns unless noted) |
| --- | --- | --- |
| MD5 (portable everywhere) | md-5 0.10.6 | 12–16% faster in time at 20 B–64 KiB; more instructions by design (the constants loaded through `black_box` shorten each step's critical path; see digest.rs) |
| SHA-1 on SHA-NI | sha1 0.10.7 on SHA-NI | 6–27% faster to 1000 B; level at 64 KiB by construction: both issue the same instructions, bound by 20 dependent `sha1rnds4` a block |
| SHA-1, portable | sha1 0.10.7 `force-soft` | 0.62–0.92× its time at 16 B–64 KiB on Neoverse N1/N2, Ice Lake, Zen 4 (the schedule on SSE2/NEON; below) |
| `t:htmlEntityDecode` | html-escape 0.2.15 | 1.5–11× (references found 8 bytes at a time; a word without `;` costs O(1)) |
| `@ipMatch` | ipnetwork 0.21.1 | mostly 1.2–2.3× (an address reader 30–45% faster than std's, fuzzed against it on 20M strings) |
| operator/variable names | phf 0.13.1 | 5–7× (a `match` on literals) |
| Redis client | redis 1.8.5 ConnectionManager | ahead at 1, 16 and 256 tasks, with 25–50% less client CPU an operation; one connection task drives both directions with write batching up to 64 KiB |
| DNS answers | hickory-proto | 8 A records 5,807 instructions against 9,920; 1 A 2,011 against 2,487; CNAME + 4 A 6,126 against 7,360 (owner names shared per compression pointer, the question compared on the wire) |

- **SHA-1 kernels**, found by reading the generated code: a closure body
  that LLVM outlined kept the state in memory (2× slower; now a macro);
  Intel's reference order of `sha1msg1/2` was 10–15% slower than computing
  each schedule word just before use; a four-lane `_mm_set_epi32` load went
  through the stack.
- **A 1 s stall** (181 of 256 requests timing out at once) was the loaded
  host, not the client: a lost-wakeup review, a stress run (9M answers per
  30 s, worst 30 ms) and a torture proxy (4 KiB buffers, 1–64-byte pieces,
  a watchdog for "requests out and nothing moving for 200 ms") found no
  stall; redis-rs hit its own timeout the same way under the same load.
- **Rejected**: a caller-driven connection (lost write batching: much
  slower at 16 tasks); SIMD CRLF search (lines are a few bytes).
- **Portable SHA-1: the schedule on the vector unit** (issue #127). Until
  2026-12-29 the portable rounds were 1–2% behind the `sha1` crate from
  1 KiB on Neoverse N1 and Ice Lake. The generated code (rustc 1.101)
  showed why nothing in the rounds could close it: the crate's schedule is
  not vectorised (no NEON in its aarch64 `compress`, whatever its source
  suggests), and both are 1,035 instructions a block on aarch64, 996 of
  them scalar ALU, which is what bounds them (Neoverse N1 runs three ALU
  operations a cycle). Earlier attempts, all reverted: the schedule four
  words at a time in plain code, the constants added four at a time, the
  crate's whole `[u32; 4]` lane structure (2026-12-28, 0–6% slower). Now
  the portable kernel on x86-64 and aarch64 (`vector` in digest.rs) makes
  the schedule and adds the round constants with SSE2 or NEON, which every
  CPU of the architecture has, and the scalar rounds read the words from
  memory: 711 scalar ALU instructions a block on aarch64; callgrind,
  x86-64, 64 KiB, 1,423,527 → 1,195,953 instructions (the crate
  1,418,862). It also finds 0xEF for `t:sha1`, so the ASCII pre-check
  (1.1–1.4 µs at 64 KiB on Arm) is gone. Two layouts decided it, both
  measured (N2 / N1, 64 KiB, compress alone, µs; the crate 81.3 / 113.7):
  - the schedule interleaved, one vector made four rounds before its use:
    73.2 / 84.4. The whole schedule first, then the rounds, was 100.3 /
    125.3 (the rounds wait behind its dependence chain; the scalar
    schedule first, 140.8 / 191.7); the next block's schedule during this
    block's rounds, 98.4 / 127.0;
  - the words through memory (a store, scalar loads or memory operands),
    not one lane at a time out of the register (UMOV): 83.4 / 103.9 that
    way, N2 still behind the crate.

  `t:sha1` against the crate, `WAFI_SIMD=portable`, `--features soft`,
  quiet Spot VMs pinned to one core, 2026-12-29 (ns; µs from 1 KiB; old →
  new, the crate):

  | | Neoverse N2 (Cobalt 100) | Neoverse N1 (Ampere) | Ice Lake | Zen 4 |
  | --- | --- | --- | --- | --- |
  | 16 B | 154.7 → 140.5 (208) | 221.9 → 184.8 (300) | 176.0 → 163.7 (237) | 140.8 → 139.1 (219) |
  | 64 B | 225.7 → 206.0 (242) | 314.1 → 253.2 (349) | 272.5 → 249.8 (314) | 196.8 → 192.7 (242) |
  | 1 KiB | 1.48 → 1.30 (1.44) | 2.03 → 1.54 (2.01) | 1.81 → 1.55 (1.87) | 1.33 → 1.18 (1.40) |
  | 64 KiB | 84.8 → 74.6 (81.5) | 116.3 → 88.0 (114.0) | 99.7 → 88.0 (102.3) | 77.5 → 66.6 (79.0) |

  0.62–0.92× the crate everywhere. With `WAFI_SIMD=portable` this is the
  kernel that runs on x86-64 and aarch64 (no detection: SSE2 and NEON are
  in the targets' baselines); the plain rounds remain for other
  architectures and are the tests' reference. The SHA-1 instructions'
  path is unchanged (same code; within run-to-run noise on all four).

### Byte search (`wafi_common::find`, replacing memchr)

The portable path (`WAFI_SIMD=portable`; every CPU without SSE2/AVX2/NEON
kernels) searched a word at a time with a branch a word: about 1.4
instructions a byte. From 40 bytes it now does four words a round with
one branch for 32 bytes, checking the first word alone so a match near the
start costs nothing more. Needles with the top bit set skip words with no
top bit on one OR and one AND a word: the WAF searches for 0xEF, the lead
byte of the stand-in characters that keep a request's invalid UTF-8 bytes
in its text (U+F780..U+F7FF, `crates/wafi-inspect/src/bytes.rs`).

| Portable path, ns (old → new) | Neoverse N1 | Ice Lake | Zen 4 |
| --- | --- | --- | --- |
| absent byte, 1 KiB | 131.6 → 100.1 | 113.5 → 54.9 | 115.2 → 44.7 |
| absent byte, 64 KiB | 8,220 → 6,210 | 7,250 → 3,340 | 7,230 → 2,530 |
| `byte_iter` absent 0xEF, 4 KiB | 455.5 → 149.6 | 384.9 → 142.5 | 426.3 → 129.7 |
| `byte_iter` absent ASCII, 4 KiB | 521.4 → 393.5 | 385.9 → 211.5 | 429.3 → 165.3 |
| absent byte, 16 B | 5.3 → 4.7 | 3.8 → 4.1 | 3.7 → 3.9 |
| match near the start, 64 B | 2.5 → 2.4 | 2.9 → 2.7 | 2.8 → 3.2 |

Instructions (callgrind, x86-64 portable): 1 KiB absent 1,704 → 826; 4 KiB
absent 0xEF 5,695 → 1,919 (0.47 a byte). The 16 B row pays the one length
compare that chooses the path (66 → 69 instructions). The SIMD paths are
unchanged; against memchr they still trail on 16–64 B absent searches and
on `byte_iter` counting spaces (pre-existing).

## zstd decoding (`wafi_common::zstd`)

**Not used by the gateway** (decided 2026-12-29, [decisions.md](../development/decisions.md);
issue #137): it was
slower than libzstd 1.5.7 (the `zstd` crate 0.14.4, C through `zstd-sys`),
which decodes `Content-Encoding: zstd` request bodies again and encodes
responses. The decoder stays in the repository with its tests, and would
replace libzstd only once faster in every measured case.
Conformance: tools/compare/tests/zstd.rs (equal output or the same refusal
on generated, edited, cut and random frames, the zstd project's golden
files and 300 decodecorpus frames) and the `zstd` fuzz target; the
deliberate, fail-closed differences are listed in
crates/wafi-common/src/zstd/mod.rs.

**Speed: not yet faster.** The gateway's path (a `Read` drained 8 KiB at a
time, 8 MiB window cap), build VM (Xeon 8370C), 2026-12-28, time ours /
libzstd's (above 1 is slower):

| Body | 1 KiB | 16 KiB | 128 KiB | 1 MiB | 4 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| JSON, level 3 / 19 | 1.19 / 1.07 | 1.66 / 1.65 | 1.90 / 1.98 | 2.03 / 1.93 | 2.10 / 1.91 |
| logs, level 3 / 19 | 1.17 / 1.12 | 1.61 / 1.71 | 1.95 / 2.02 | 1.93 / 2.00 | 2.12 / 1.99 |
| noise (Huffman literals), level 3 / 19 | **0.84 / 0.84** | 1.31 / 1.41 | 1.41 / 1.50 | 1.43 / 1.53 | 1.61 / 1.50 |

Neither side uses CPU-specific code of its own choosing at run time here
except libzstd's BMI2 assembly Huffman loop (`huf_decompress_amd64.S`), so
`WAFI_SIMD=portable` changes nothing on our side. Why libzstd is faster, and
the next steps:
- Literals: it picks per table between one symbol a lookup (as ours) and
  two (`HUF_decompress4X2`, a double-symbol table), and runs the
  four-stream loop in assembly with five symbols a reload. Ours does one
  symbol a lookup, four a reload (a sentinel-bit loop like its C one).
- Sequences: it decodes and executes each sequence in one pass (and
  prefetches matches in its long-offset variant); ours decodes a block's
  sequences into a list, then executes them. Its copies are 16/32-byte
  wildcopies into uninitialised output; ours zero the block's output first
  (one `resize`, about 3% of the time) and copy 16-byte chunks with bounds
  checks.
- Per block: ours rebuilds the predefined tables and clones repeated ones.

Second round (2026-12-29, on the code after the security review's fixes,
which all stay):
- Huffman: blocks of 8192+ literals use a 4096-cell double-symbol table
  (one or two symbols a lookup at 12 bits, built once a tree and charged
  to the table-churn budget). The four-stream loop runs bounded rounds
  without per-round checks, five symbols a reload at log 11 or less.
  Tables are not scaled up to log 11 as libzstd's are: that would charge
  2048 cells to every tree, and a stream of small blocks could then
  exhaust the budget.
- Sequences: the six fields of a sequence are taken from one read far
  from the stream's start (fewer variable shifts). The literals buffer
  keeps its size between blocks, so it is not zeroed for each block.

Instructions per decode (callgrind, build VM, `WAFI_SIMD=portable`), 128
KiB bodies, level 3 (level 19):

| Body | before | Huffman step | + sequences | libzstd |
| --- | ---: | ---: | ---: | ---: |
| JSON | 2.57M (2.10M) | 2.62M (2.12M) | 2.33M (1.91M) | 1.19M |
| logs | 1.97M (2.02M) | 2.00M (2.02M) | 1.80M (1.83M) | 0.88M |
| noise | 2.09M (2.49M) | 1.61M (2.02M) | 1.61M (1.88M) | 1.53M (1.55M) |

Huffman literals are now within 6% of libzstd's instructions at level 3.
Text is still about 2× libzstd's: the sequence loop (decoded into a
list, then executed; the output zeroed before it is written) is what
remains.

Measured after the first round (a container-based bit reader, the
four-stream interleaved Huffman loop, code values baked into the sequence
tables, unchecked reads far from the stream start, chunked copies): from
up to 5× slower (Huffman literals) and 2.3× (sequences) to 1.1–2.1×.
It was first kept on safety grounds (no C on the untrusted path) while
the gap was worked on; that exception was withdrawn on 2026-12-29
([decisions.md](../development/decisions.md)): libzstd is mature and continuously fuzzed,
and a slower replacement is not kept.

## JSON Schema (`json_schema`)

Against jsonschema 0.67 with serde_json: faster in all 126 measured cases,
best and portable path (ratio at most 0.89): compile 0.57–0.59 (GitHub's
OpenAPI description 25.7 → 14.6 ms; it was 49.5 s at first, issue #88), validate
0.61–0.86. JSON Schema Test Suite: 7,500 passed, 0 failed. Taken from
jsonschema (ideas, no code): a separate lean `is_valid` path (we built error
messages eagerly, serialising every failing `oneOf` branch: validate-only
was 4–17× slower), validators specialised by keyword combination,
`KeyHead`-style name matching (length and first/last 8 bytes as integers),
accepted-type masks so a type-only child costs no call, a byte-at-a-time
matcher for the usual `^…$` patterns, and no per-segment path strings.
Ours goes further on cyclic `$ref`s (marked by a Tarjan SCC at compile
time) and exact decimal `multipleOf`.

## HTTP types (`wafi-http-types`)

Against the `http` crate 1.6.0 it replaced (issue #136), callgrind
instructions per iteration on the build VM, portable path
(`tools/compare/benches/http_{header,uri,misc}.rs`):

| Case | ours | http |
| --- | ---: | ---: |
| `Uri` origin-form `/` (copied / shared) | 258 / 94 | 260 / 96 |
| `Uri` origin-form 30 B | 507 / 345 | 572 / 410 |
| `Uri` origin-form 200 B | 960 / 779 | 1,875 / 1,694 |
| `Uri` absolute-form `https://host:port/path?q` | 902 / 551 | 913 / 562 |
| `Uri` authority-form `host:port` | 423 / 259 | 535 / 371 |
| `Uri` path + query + authority read | 29 | 29 |
| `HeaderMap` build (14 request headers) | 6,622 | 8,355 |
| 8 lookups / iterate / 7 response inserts / clone | 1,134 / 314 / 2,039 / 2,080 | 1,711 / 298 / 3,680 / 2,238 |
| `HeaderName::from_bytes`, 14 names (10 standard) / 14 never-repeated | 2,001 / 3,240 | 3,019 / 5,265 |
| A response's 7 parsed fields into a map (`HeaderMapBuilder`, one value check) | 2,315 | 4,558 |
| `Method::from_bytes` | 149 | 315 |
| `StatusCode::from_u16` + a digit of `as_str`, 500 codes | 7,507 | 7,507 |
| `Request` / `Response` builder, 10 headers | 8,987 / 7,665 | 10,545 / 9,891 |

Standard names, any case, without a folded copy (2026-12-29): an
open-addressed table of the 81 names in 512 slots, keyed by length and
first and last byte, and the one candidate compared a word at a time
under a mask with 0x20 at its letters (`x | mask == name` admits a letter
in either case and every other byte exactly). It serves `from_bytes`,
`from_lowercase` and lookups by text; a custom name then is folded and
checked in one pass with no second match. In 256 slots, clusters made
`x-forwarded-for` probe 7 slots and never-repeated custom names lost to
`http` by 14 instructions; 512 slots fixed both. Proxied header maps
(`wafi-http` `to_header_map[_stripped]`) are built by `HeaderMapBuilder`
(a name present is a bit of a `u128` for standard names, not a scan)
from values packed into one `HeaderValueBlock`, checked once: see
performance/tuning.md §25.

Custom names in place and `Method::from_bytes` (2026-12-29): on a quiet
machine (D4s_v5, Xeon 8370C, one pinned core), where the build VM's
timings had been taken at load 240, three cases lost to `http` on time
although they ran fewer instructions: 14 names 245.6 against 217.3 ns,
14 never-repeated custom names 511 against 385 ns, and
`Method::from_bytes` 22.3 against 19.9 ns.
- **Custom names:** a custom name was an `Arc<str>`, and dropping one is
  an atomic decrement (a locked instruction, about 20 cycles: one
  instruction to callgrind), where `http`'s unshared `Bytes` frees with
  none. Every custom name of up to 22 bytes (nearly all), parsed or
  static, is now held in the name itself (still 32 bytes), zero-padded,
  so equality of two is a fixed-size compare: no allocation, no
  reference count. Equality is split so the standard-name test (the tag)
  stays inline and only custom text is compared out of line: with the
  whole match in it, `eq` was no longer inlined, 806 instructions a
  request in calls. The six non-standard names
  `KnownHeader::to_header_name` hands out are now constants:
  `from_static` called at run time looked each up and checked it on
  every call (363 instructions a request).
- **Methods:** the standard methods were first compared as one integer
  of their bytes, an extension method checked as copied out of line
  (283 → 256 instructions; 22.2 → 21.9 ns, still behind `http`'s 21 ns).
  What was left was the call: `from_bytes` was not marked `#[inline]`,
  so the parser and the benchmark (other crates) called it and took the
  method back through memory. Now it is, and holds only the match of the
  standard methods (a word of each method's first and last bytes against
  each name of its length); an extension method is made out of line,
  each byte copied through a table that maps a non-token byte to 0, with
  no exit from the loop (149 instructions; 8.4 against 19.8 ns). The
  integer match marked `#[inline]` with the extension loop exiting at a
  bad byte measured 18.5 against 21.2 ns.

Quiet machine after, ours against `http` (best; portable the same within
1%): names 193.0 / 213.2 ns, never-repeated 332.0 / 386.9 ns,
`Method::from_bytes` 8.4 / 19.8 ns; build map 611.8 / 682.9, lookups
70.6 / 138.9, 7 inserts 148.8 / 284.3, clone 359.2 / 425.9, parsed
response 322.1 / 380.9, `Request`/`Response::builder` 737 / 955 and 618
/ 761 ns, `StatusCode` 538.2 / 537.6 (unchanged code, a tie). Iterate
(about 20 ns) depends on code placement more than on either
implementation: across seven builds each took either about 18.6 or
about 23.3 ns (ours 23.7 / 18.5 in the last), and with loops aligned to
64 bytes (`-C llvm-args=-align-loops=64`) ours takes 17.1 against
20.3 ns. Build map moves by about 5% between builds the same way.
`alloc_per_request` (plain, `UPSTREAM=nginx`): 54,566 → 54,156
instructions (`to_header_name` constants and the inline method match).

Where the last losses came from, and what closed them (2026-12-28):
- **Header names:** the folded copy went to a zeroed 64-byte stack buffer
  for every name (`http`'s scratch buffer is uninitialised). The buffer
  is now sized to the name (16, 32 or 64 bytes): most names zero 16 bytes.
- **Authority-form targets:** `http` (and our port of its logic) scans for
  a `scheme://` byte by byte and then scans the authority again. Scheme
  characters are plain authority characters, so one authority scan now
  answers both: a `scheme://` prefix stops it just after its `:`
  (`Scheme::other_prefix`).
- **Absolute-form targets:** the case-insensitive `http://`/`https://`
  test was two byte loops (about 60 instructions). It is now one 8-byte
  load and two masked compares (OR 0x20 lowercases a letter and maps no
  other byte onto `h`, `t`, `p` or `s`).
- **Ties left:** reading the three parts of a parsed `Uri` (three field
  reads), and `StatusCode` (a range check and one table load, which is
  as short as it gets). Both are the same minimal machine code on both
  sides, with no instruction left to remove. The status bench used to
  measure `as_str().len()`, which is the constant 3, so the lookup was
  optimised away; it now reads a digit.
- **Tried and dropped:** skipping the 8-byte chunked scan for runs under
  16 bytes (origin-form +6%), and an iterator skip in the authority
  validator's inner loop (absolute-form +1.5%). Earlier attempts for
  names (a perfect hash, a first/last-letter filter, inline short names, a
  per-thread cache) each lost elsewhere.

## The WAF engine (per request)

The WAF engine (`wafi-modsec`) replaced no crate; it is measured against
its own earlier versions here, and against libmodsecurity and Coraza in
[benchmarks/waf-engine.md](../benchmarks/waf-engine.md). The unit is
instructions per transaction (one request through the rules) in the
`crs_transaction` bench (`crates/wafi-modsec/benches/crs_transaction`):
OWASP CRS 4.32 as the gateway loads it, with a site's **preset** (the
rules and `TX` settings a site's security profile selects, prepared once
when the rules load: `crates/wafi-core/src/security/waf_tuning.rs`), on
the portable path. The fixtures are a GET with a query, a 1.8 KB JSON
POST, a form POST and a blocked SQL injection ("profile"), and the
`wc_*` requests of `scripts/perf/waf-engine/fixtures.json`. "Through the
gateway" is `crates/wafi-gateway/examples/alloc_per_request.rs` (the whole
gateway per request, mimalloc, CRS 4.32 PL1). Allocations are counted
with DHAT (valgrind's heap profiler).

The work went in rounds, each measured on the code of the round before
(re-measured where a commit is named, so figures chain only
approximately). Where it stands after the eighth round (2026-12-29): a
GET with a query 362,573 instructions a transaction and 93 allocations,
against 617,632 before the value cache; the 1.8 KB JSON POST 733,916
against 2,415,949. Each round below says what it changed, what it saved
and what was tried and dropped.

### First round: caches, prefilters and skips

First round (issue #91; engine only, CRS 4.32 as the gateway loads it): GET
1,154k → 996k instructions (−13.7%), 1.8 KB JSON POST 10.56M → 5.80M
(−45%), form −16%, blocked SQLi −12%; end to end on a quiet VM +4.4% GET,
+58% JSON, +12% blocked. What each step bought:

| Change | GET | JSON |
| --- | ---: | ---: |
| per-phase transformation cache, one-pass byte profile per value, O(1) pre-regex checks | −4.2% | −16.7% |
| libinjection keywords by hash instead of binary search (9,359 entries) | −0.3% | −2.0% |
| literal prefilter per (phase, chain): one Aho-Corasick DFA of the strings rules need | −1.6% | −11% |
| tag blooms for `ctl:ruleRemove*ByTag`, numeric rule ids | −1.7% | ~0 |
| cached multiMatch stages | +2.5% | −7% |
| seeded foldhash instead of SipHash | −4.0% | −0.8% |
| whole-target skip (the OR of all values' marks and profiles) | −5.2% | −16.8% |
| TX `setvar` in place, stack-built numbers, lazy matched-data ids | −0.5% | ~0 |

Measured and dropped: summaries for rules without literal slots (+1–2%),
literal slots for every multiMatch stage (+15%), literal sets capped at 64,
ranking literal sets before reduction. Costs: ruleset load 0.15 → 0.45 s,
about 25 MB of literal DFAs per ruleset. Later rounds (prepared TX-only
initialisation, per-site presets) and the comparison with libmodsecurity
and Coraza: docs/benchmarks/waf-engine.md.

### The value cache

The value cache (issue #134; `engine/values.rs`, `engine/literals.rs`). On a
2 KB JSON body a phase made 903 cache entries for 75 values and 17 chains,
826 of them the value unchanged, and searched 896 texts for the rules'
strings, only 99 of them different: each chain had its own literal
automaton, so the same value was searched once per chain, and every lookup
hashed (address, length, chain), three or four times per rule and value
(entry, verdicts across requests, the value's own profile). Now:
- one automaton per phase holds every rule's strings; a text is searched
  once and its marks (sparse: the words with a bit set) serve every chain,
  a group of rules reading its run of words;
- a chain that leaves a value as it is shares the value's entry, so a
  value has as many entries as different texts;
- a value is looked up once per rule (`ValueCache::held`): by a guess
  first (rules visit a target's values in the same order, so the value
  after the last one asked), else by hash; its entry for a chain is then a
  cell of the chain's column, and its verdict-cache entry is kept with it;
- a chain knows every byte its transformations react to; a value whose
  profile holds none of them is left as it is by the whole chain, known
  without running it, and while a value is unchanged its profile goes on
  ruling out the transformations after the first that ran
  (`TransformationPipeline::apply_profiled_into`).

Instructions per transaction (callgrind, `crs_transaction` bench with
`CRS_TX_ITERS`, CRS 4.32 as the gateway loads it with a site's preset,
portable path; `wc_*` are the fixtures of scripts/perf/waf-engine):

| Request | before | value cache | + chain triggers | |
| --- | ---: | ---: | ---: | ---: |
| GET with a query (profile) | 617,632 | 595,766 | 585,551 | −5.2% |
| 1.8 KB JSON POST (profile) | 2,415,949 | 2,166,876 | 2,073,722 | −14.2% |
| form POST (profile) | 548,686 | 524,056 | 512,941 | −6.5% |
| blocked SQL injection (profile) | 482,857 | 485,634 | 484,132 | +0.3% |
| 4,000 token ids (JSON) | 24,145,884 | 22,449,230 | 21,998,798 | −8.9% |
| `wc_get` | 533,454 | 517,679 | 513,027 | −3.8% |
| `wc_form` | 636,988 | 616,086 | 607,580 | −4.6% |
| `wc_json` | 481,507 | 465,123 | 460,129 | −4.4% |
| `wc_json_2k` | 1,727,148 | 1,547,296 | 1,478,372 | −14.4% |
| `wc_multipart` | 640,894 | 625,066 | 621,740 | −3.0% |
| `wc_sqli` | 535,813 | 535,883 | 533,655 | −0.4% |
| `wc_xss` | 594,899 | 577,001 | 572,021 | −3.8% |

Costs: the literal automata of the CRS are 14.1 MB (four phases, all
DFAs; 25 groups and 5,835 strings in phase 2's), against 11.5 MB as one
automaton per group. A text with SQL keywords hits more outputs of the
larger automaton: the blocked injection, whose values change under most
chains and so share little, costs 0.6% more with the cache alone and
0.3% with both. Measured and dropped: a row of cells per value for every
chain of the ruleset (47 for the CRS; the 4,000 token ids went +15% from
filling them), dense marks per text (25 words each; the token ids +11%).

Allocations per transaction (issue #134; the same bench counts them). A GET
made 297, of which the records of the rules a site's preset prepared made
119 more than the transaction needs:
- a run of prepared rules after the first (the preset's rules stop at a
  rule of the request and go on after it) copied its records, three
  strings each; the transaction now refers to them in the ruleset, as it
  did to the first run's and to shared TX comparisons
  (`MatchDataLog::append_initial`);
- a shared TX comparison that matched (the paranoia-level `@lt` rules of
  every CRS file) copied its variable and value for `MATCHED_VAR`; only a
  rule whose actions name a matched variable gets them now.
- then, about 20 more: a match whose portion is its whole value (a
  comparison, `@rx ^.*$`) keeps one text for both (`record::Portion`); a
  `setvar` name a macro made (`tx.header_name_920450_%{tx.0}`, a header at
  a time) goes to TX as it is instead of being copied; the shared records'
  list is sized once;
- then a chain writes what it makes of a value into two buffers the value
  cache keeps from value to value
  (`TransformationPipeline::apply_profiled_into`,
  `Transformation::transform_into`, written in place by `t:cmdLine` and
  `t:removeWhitespace`, the CRS's most frequent changers of JSON values),
  and the cache copies the text from there: the 1.8 KB JSON POST 704 → 530
  allocations, 2,034,135 → 1,971,802 instructions (−3.1%); the 2 KB one
  471 → 402 (−2.1%).

| Request | allocations | instructions |
| --- | ---: | ---: |
| GET with a query (profile) | 297 → 178 → 160 | 585,551 → 543,895 (−7.1%) |
| 1.8 KB JSON POST (profile) | 843 → 723 → 704 | 2,073,722 → 2,034,135 (−1.9%) |
| form POST (profile) | 308 → 189 → 172 | 512,941 → 473,136 (−7.8%) |
| blocked SQL injection (profile) | 306 → 192 → 177 | 484,132 → 449,141 (−7.2%) |
| `wc_get` | 309 → 190 → 170 | 513,027 → 472,727 (−7.9%) |
| `wc_json_2k` | 612 → 492 → 471 | 1,478,372 → 1,439,692 (−2.6%) |
| `wc_multipart` | 409 → 290 → 270 | 621,740 → 578,991 (−6.9%) |
| `wc_xss` | 372 → 258 → 238 | 572,021 → 534,302 (−6.6%) |

Through the gateway, the value cache and these allocation changes together
(`crates/wafi-gateway/examples/alloc_per_request.rs`, mimalloc, CRS 4.32
PL1): `waf-get` 329 → 190 allocations and 536,118 → 498,520 instructions
per request (−7.0%, callgrind), `waf-json` 382 → 235 and 622,020 →
562,925 (−9.5%).

What is left of a GET's 160 (DHAT): the texts `setvar` macros make (CRS
920450's `tx.header_name_920450_%{tx.0}=/%{tx.0}/`, two per header) and TX
keys, about 30; the variable name and value of each match and the text a
regex matched (about 35); TX:0 and its key per capture; the request's
headers and arguments. A 2 KB JSON body adds
about 200 in the JSON reader (`wafi_inspect::model::json`), and a few in
the transformations that do not write into the cache's buffers yet
(`t:urlDecodeUni` and the other decoders, `t:lowercase`).

### Second round: what a rule pays for each target and value

Second round (follow-ups of the value cache): what a rule pays for each target and
value it passes over.
- Before transforming a target's values a rule asked the cache across
  requests (`engine/cross.rs`) whether every value was known not to match
  it: a walk over all the target's values, through the resolver, for every
  (rule, target) with a cross slot, a couple of hundred times on a JSON
  body. The first rule to ask about a variable in a phase now works out the
  AND of its values' bits (a bit per rule slot) and the rules after ask in
  one bit test (`ValueCache::every_value_missed`). A miss noted later in
  the phase is not among the bits, which costs at most the look at each
  value the rule makes anyway, never a verdict.
- A chain none of whose trigger bytes a value holds shares the value's
  entry at once (`TransformationPipeline::leaves_profile`), without
  running through the buffers and looking the entry up twice: on the
  1.8 KB JSON POST 1,263 of a transaction's 1,455 (value, chain) pairs.
  `close_rule` runs its body only for a rule that matched.
- The decoders (`t:urlDecode`, `t:urlDecodeUni`, `t:htmlEntityDecode`,
  `t:jsDecode`, `t:cssDecode`) and `t:lowercase` write into the cache's
  buffers (`transformations::bytes_into`: the bytes go into the room of the
  String they are given, kept as it is when they are UTF-8).

Instructions per transaction (as above: callgrind, `crs_transaction`,
`CRS_TX_ITERS=20`, preset, portable):

| Request | before | cross ANDed | + decoders | + shared entries | |
| --- | ---: | ---: | ---: | ---: | ---: |
| GET with a query (profile) | 541,724 | 474,277 | 474,576 | 460,445 | −15.0% |
| 1.8 KB JSON POST (profile) | 1,971,417 | 1,418,391 | 1,418,703 | 1,347,297 | −31.7% |
| form POST (profile) | 472,055 | 410,633 | 411,018 | 399,200 | −15.4% |
| blocked SQL injection (profile) | 447,149 | 419,269 | 419,824 | 412,340 | −7.8% |
| `wc_get` | 471,853 | 449,879 | 450,463 | 439,223 | −6.9% |
| `wc_form` | 564,649 | 492,582 | 493,056 | 479,324 | −15.1% |
| `wc_json` | 418,336 | 398,843 | 398,365 | 387,972 | −7.3% |
| `wc_json_2k` | 1,408,886 | 1,030,737 | 1,030,130 | 980,572 | −30.4% |
| `wc_multipart` | 575,159 | 524,160 | 523,776 | 513,602 | −10.7% |
| `wc_sqli` | 495,947 | 465,490 | 465,419 | 457,488 | −7.8% |
| `wc_xss` | 533,686 | 487,943 | 487,464 | 476,731 | −10.7% |

Through the gateway (`crates/wafi-gateway/examples/alloc_per_request.rs`,
mimalloc, CRS 4.32 PL1, callgrind over 300 requests): `waf-get` 497,569 →
463,209 instructions per request (−6.9%), 190 → 187 allocations;
`waf-json` 572,427 → 474,741 (−17.1%), 235 allocations either way.

Allocations per transaction (same bench): get_query 157 → 152, attack
171 → 169, wc_get 170 → 167, wc_json_2k 402 → 391, post_form and wc_form
−6 each (the cross step); the others unchanged. Measured and dropped:
- the names and values of matched variables written into the texts of
  rules that were over (a pool a transaction keeps, fed by `close_rule`):
  +1.0% to +3.5% on every fixture and no fewer allocations, as the texts
  taken back were too small for the next (reallocations) and handing the
  pool to `evaluate_rule` for each rule cost more than it saved;
- an entry's marks kept in word order, so that a chain's run of them is
  found by a search (`partition_point`, `binary_search`) rather than a
  look at each: +0.6% to +2.1%, the runs being a few words long;
- one summary (`ValueCache::summary`) for every chain none of whose
  trigger bytes a variable's values hold together, shared by the chains
  with the same strings and made of the values' own entries: the 1.8 KB
  JSON POST −1.9%, every other fixture +0.2% to +1.3% (the added look at
  each variable's values, and code moved out of `evaluate_rule`).

### Third round: what a rule pays before it reaches a value

Third round: what a rule pays for each target before it reaches a value.
On a GET, 331 rules a transaction reaches, 73 answered by a shared TX
comparison and 31 by the presence of what they read; 226 went into
`evaluate_rule`, which set up a resolver, the operator's state and the
`ctl:` checks and then asked of every target in turn whether it could
matter: 571 targets were passed over by the request's collections
(presence, width), 51 by earlier requests' misses, 174 by what the values
hold together, and 127 visited, 43 of them empty. 118 of the 226 rules
visited no value at all.
- Each target has a gate in the rule's plan (`plan::Gate`, 16 bytes, the
  rule's gates together): the collections whose presence and widths can
  rule it out, whether the values' summary and their misses across
  requests can (a target that reads every value of a variable the request
  holds, as it is, for a rule whose operand has no macro; the summary
  also needs a rule that is not negated and not multiMatch), its variable,
  and the number the ruleset gave the pair of its variable and the rule's
  chain. All of it is derived from the rule's targets, operator and
  transformations at load.
- `evaluate_rule` first finds the first target that may matter, by the
  gates alone, before anything is set up; a rule with none ends there.
  The loop then starts at that target, asking the same of each later one
  at the point it asked before: no value of the rule is visited earlier
  than it was, and what the phase learns of a variable is worked out by
  the same rule as before.
- Summaries and the ANDed misses are kept by number (the pair's, the
  variable's) instead of a hash map and a list searched per target; the
  presence and width test stays inline and the look at the values goes
  out of line (`rules_out_by_values`); a rule's bounds hold the shortest
  length per alphabet, a table look instead of a `match` per collection.
- An operator argument that is one `%{tx.<key>}` (`@within`, `@eq`,
  `@ge`, ...) reads the variable where the shared TX holds it, as a
  `TX:key` target does, instead of expanding the macro; texts are searched
  for `%{` by their `%` (`operand_macro::find_open`) rather than by a
  substring searcher set up for each text (messages, `setvar` names and
  operands). A rule's operator macros were already expanded once per
  transaction (a rule runs once a phase), and what they read (TX) can
  change between any two rules, so nothing is kept across rules.

The differential (`tests/crs_conformance.rs`,
`passing_over_targets_changes_no_outcome_on_the_corpus`): every corpus
stage, twice with the gates (the second meets the verdicts across requests
the first left) and once with none of them, nor any of the earlier
rounds' skips (`engine::set_target_gates(false)`: every collection present
and of any width, no summary, no misses); the rules matched, messages,
matched data, TX and intervention must be the same.

| Request | before | gates | + out of line, bounds table | + `%{tx.*}` operands, `%{` search | |
| --- | ---: | ---: | ---: | ---: | ---: |
| GET with a query (profile) | 460,445 | 428,533 | 412,082 | 404,527 | −12.1% |
| 1.8 KB JSON POST (profile) | 1,349,817 | 1,321,059 | 1,304,008 | 1,298,831 | −3.8% |
| form POST (profile) | 398,554 | 368,093 | 352,193 | 346,452 | −13.1% |
| blocked SQL injection (profile) | 412,443 | 384,585 | 369,361 | 359,552 | −12.8% |
| `wc_get` | 438,888 | 416,523 | 396,550 | 387,408 | −11.7% |
| `wc_form` | 478,984 | 450,951 | 434,490 | 426,858 | −10.9% |
| `wc_json` | 387,625 | 364,072 | 346,721 | 339,291 | −12.5% |
| `wc_json_2k` | 982,253 | 950,156 | 935,247 | 928,623 | −5.5% |
| `wc_multipart` | 513,756 | 481,870 | 465,621 | 458,324 | −10.8% |
| `wc_sqli` | 457,953 | 431,212 | 415,859 | 404,425 | −11.7% |
| `wc_xss` | 477,905 | 449,943 | 433,892 | 419,933 | −12.1% |

Through the gateway (`crates/wafi-gateway/examples/alloc_per_request.rs`,
mimalloc, CRS 4.32 PL1, callgrind over 300 requests, each build in its own
target directory): `waf-get` 474,965 → 417,471 instructions per request
(−12.1%), `waf-json` 475,108 → 414,914 (−12.7%); 187 and 235 allocations
either way.

Allocations per transaction are unchanged. The JSON bodies gain least:
their cost is in the values (transforming, marking), not in passing
targets over. What is left of a GET: `evaluate_rule` for the rules with a
value to test (about 230 instructions of its own each), the loop over a
phase's rules (`run_rules_from`, about 130 per rule reached, most of it
the bookkeeping of chains, skips and prepared runs), the summaries'
first look at each variable (transforming and marking every value), and
`setvar` macros (`%{tx.critical_anomaly_score}`, a dozen a transaction,
read through `TxCollection::values`).

### Fourth round: rules that cannot match, and `setvar`

Fourth round: what a rule that cannot match and a `setvar` cost. On a GET
(callgrind, as above) `run_rules_from` was 48.6k instructions of its own
per transaction, `evaluate_rule` 51k (about 21k of it the loop over the
rules' gates), and `apply_setvar` 30k with what it called: about 1.8k per
`setvar`, half of it expanding `%{tx.<key>}` (lowering and hashing the key,
`TxCollection::values`) and most of the rest finding the variable to write
the same way again.
- A `setvar` on `TX` has a plan (`plan::SetVarPlan`, beside the rule's):
  its name, lowercased and looked up among the variables a transaction
  shares when the ruleset loads, unless a macro makes it, and an operand
  that is one `%{tx.<key>}` (after the sign of an increment) the same way.
  The operand is read where the variable is, and `TxCollection::add_at`
  and `set_at` write by the known position (a collection that shares
  nothing takes none). The rules that raise anomaly scores gain most.
- `run_rules_from` asks a rule's gates itself (`first_target`, what
  `evaluate_rule` asked first): a rule none of whose targets can matter,
  outside a chain, is passed over there, with what the steps after an
  evaluation do for a rule that did not match, instead of going through
  the evaluation's call and a run rule's bookkeeping; a rule that may
  match gets its first target handed to `evaluate_rule`. Only a rule that
  leaves nothing behind when it does not match is passed over so
  (`RulePlan::passable`: no macro in its operator's argument, which names
  the running rule and copies a regex error into `TX`, no `@restPath` or
  `@geoLookup`). The ungated differential turns it off with the other
  skips.

| Request | before | `setvar` plans | + dead rules leave at once | |
| --- | ---: | ---: | ---: | ---: |
| GET with a query (profile) | 403,485 | 400,184 | 395,842 | −1.9% |
| 1.8 KB JSON POST (profile) | 1,258,425 | 1,253,842 | 1,251,626 | −0.5% |
| form POST (profile) | 346,225 | 342,684 | 336,949 | −2.7% |
| blocked SQL injection (profile) | 360,294 | 346,193 | 341,144 | −5.3% |
| `wc_get` | 384,905 | 380,812 | 378,366 | −1.7% |
| `wc_form` | 422,575 | 418,831 | 414,612 | −1.9% |
| `wc_json` | 333,940 | 330,383 | 325,765 | −2.4% |
| `wc_json_2k` | 900,124 | 895,938 | 893,370 | −0.8% |
| `wc_multipart` | 458,285 | 453,805 | 448,519 | −2.1% |
| `wc_sqli` | 404,470 | 390,891 | 386,177 | −4.5% |
| `wc_xss` | 418,173 | 404,828 | 399,453 | −4.5% |

Through the gateway (`crates/wafi-gateway/examples/alloc_per_request.rs`,
mimalloc, CRS 4.32 PL1, callgrind over 300 requests, each build in its own
target directory, two runs each): `waf-get` 410,434 and 431,916 → 408,560
and 405,709 instructions per request, `waf-json` 434,323 and 429,022 →
407,574 and 407,361 (−6%); 162 and 202 allocations either way. The
gateway's counts vary more from run to run than the bench's (the hash
seeds).

Allocations per transaction are unchanged (134 on the GET). Measured and
dropped: the next step the third round suggested, a loop over a run of rules
none of which can match, before a rule is set up, decided by each rule's
gates (and a shared comparison's verdict) and ending at the first rule
that may match: −0.6% to +0.4% on top of the `setvar` plans. The run's
checks were few instructions next to the gates themselves, which every
rule still pays, and the rules that may match paid for them twice (the
run's look and the main path's); what a dead rule saves is the
evaluation's call and the bookkeeping after it, which the main path now
skips without the run. The gates of a run cannot be decided once for all
its rules: the CRS's neighbours share their targets but not their
literal slots or transformation chains, so the summaries' verdicts
differ rule by rule.

What is left of a GET's 134 allocations in the engine (DHAT): the names
of matched variables (`ResolvedName::rendered`, 18; 8 of them a scalar's
name copied, which a `Cow<'static, str>` in `matched_vars` and the records
would remove, the records copying it only when they are read), the part
of a value a regex matched (9; a range into the value the record keeps
would remove it, where the match ends on character boundaries), and the
names and values `setvar` macros make for `TX` (17, CRS 920450's
`tx.header_name_920450_%{tx.0}`), which `TX` keeps. A comparison's copy of
the value it matched is the record's value, not an extra one. In
instructions: the gates of the rules that are reached (about 21k on the
GET), the summaries' first look at each variable (`rules_out_by_values`,
about 140k with the transforming and marking it starts), and
`CtlDirective::parse` of a `ctl:` text each time its rule matches (about
600 each).

### Fifth round: a JSON body's values

Fifth round (measured apart from the fourth, on its base): what a JSON
body's values cost. After the third round the
summaries (`ValueCache::summary`) and the transformations they set off
were about 64% of the 1.8 KB JSON POST: the summary of a (variable, chain)
looks at every value of the variable through the chain, about 1,840
(value, chain) pairs a transaction, and each chain that a value's profile
did not rule out ran from the value as it is, on its own: `t:lowercase`,
`t:urlDecodeUni,t:lowercase` and `t:lowercase,t:removeWhitespace` each
lowercased the value again, each made an entry of its own for the same
text, with its own `Profile::of`, and each such entry was searched for the
phase's strings again.
- A chain is taken a transformation at a time, from text to text
  (`ValueCache::walk`), and each step (an entry's text and a
  transformation) is remembered with the entry it made (`Step`, a short
  list per entry): a step that another chain took already of the same
  text is found, not taken again, and chains that make the same text of a
  value share its entry, its profile and its marks. A transformation none
  of whose trigger bytes (`Transformation::reacts_to`) the text so far
  holds is passed over, read from that text's own profile, so a
  transformation after one that changed the value is still ruled out
  without a scan (before, only the value's profile ruled out, and only
  until the first change). What tells transformations apart is what tells
  chains apart (`TransformationPipeline::identity`): the name, and the
  unicode map for `t:urlDecodeUni`. On the 1.8 KB JSON POST: 153 steps
  taken and 65 texts made a transaction, against 191 texts before (one
  per changed (value, chain) pair).
- The chain keeps each transformation's trigger bytes and step key
  (`ChainStep`), so a step costs no virtual call until it runs.
- `t:cmdLine` and `t:removeWhitespace` work on bytes for ASCII text (the
  usual value): `t:removeWhitespace` copies the runs between whitespace,
  `t:cmdLine` copies the runs between the bytes it acts on and lower-cases
  them together (`cmd_line_ascii`); non-ASCII text takes the character
  paths as before.
- A summary looks up the chain's column and the values' own column once,
  not three times per value (`ValueCache::entry_in`).

The tests: `chains_sharing_steps_transform_random_values_as_each_alone`
(40 random chains, each with and without the unicode map, on 2,000 random
values) and `..._the_crs_corpus_as_each_alone` (every chain of the CRS
rules on the values of its regression corpus: each test line, its pieces
between `&` and `=`, and those URL-decoded) check that the shared steps
give each chain the text and profile it gives alone, half the pairs made
as a rule makes them and half as a summary does;
`ascii_paths_make_what_the_character_paths_make` checks the byte paths.

Instructions per transaction (callgrind, `crs_transaction`,
`CRS_TX_ITERS=20`, preset, portable; before is commit 402bfd0):

| Request | before | shared steps | + step triggers, ASCII paths | + summary columns | + step keys, cmdLine runs | |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GET with a query (profile) | 404,076 | 396,792 | 396,201 | 393,511 | 392,720 | −2.8% |
| 1.8 KB JSON POST (profile) | 1,262,107 | 1,090,139 | 1,080,941 | 1,028,301 | 1,016,851 | −19.4% |
| form POST (profile) | 346,361 | 345,734 | 345,702 | 343,739 | 343,349 | −0.9% |
| blocked SQL injection (profile) | 359,847 | 344,598 | 344,301 | 345,391 | 344,630 | −4.2% |
| `wc_get` | 384,743 | 380,655 | 379,908 | 378,651 | 379,621 | −1.3% |
| `wc_form` | 422,869 | 407,398 | 407,648 | 404,026 | 402,891 | −4.7% |
| `wc_json` | 334,283 | 334,668 | 334,886 | 333,587 | 333,410 | −0.3% |
| `wc_json_2k` | 901,279 | 818,331 | 815,320 | 783,232 | 776,723 | −13.8% |
| `wc_multipart` | 458,453 | 446,056 | 445,864 | 445,578 | 445,388 | −2.8% |
| `wc_sqli` | 404,338 | 389,776 | 388,891 | 389,377 | 388,301 | −4.0% |
| `wc_xss` | 418,758 | 415,828 | 416,946 | 417,484 | 417,760 | −0.2% |

Allocations per transaction are unchanged (the texts go into the cache's
buffers as before). What is left of the JSON POST's values: the summaries'
look at each (value, chain) pair, about 160 instructions each in
`summary` (`held`, the column cells, the profile added, the marks OR'd,
with the resolver's walk to the value around it), 29% of the transaction,
against about 10% for the transformations (`walk`, `take_step`, the
transformations and their scans, the new texts; `t:cmdLine` 26k → 15k
instructions with the runs) and 5% for the literal search (`mark`). Fewer
pairs needs the summary to know its variable, so that a variable's values
are looked up once a phase rather than walked again for every chain (the
call is in `rules_out_by_values`). Not done: a text's profile worked out
from its source's (`t:lowercase` moves the upper-case bits,
`t:removeWhitespace` drops the whitespace bits) instead of `Profile::of`,
which needs a constructor in `wafi_inspect::bytes`; `new_text`, copy and
profile of the 65 new texts together, is 1.1% of the JSON POST.

### Sixth round: the summaries' (value, chain) pairs

Sixth round (on the fifth's base): the summaries' pairs. Instruction by
instruction (callgrind `--dump-instr`), the 160 of a (value, chain) pair
were mostly the pair's own work: the closure's call and spills, `held`,
the two column cells, `leaves_profile`, the profile added (48 bytes), the
entry's marks checked and OR'd; the resolver's walk to the value was about
12 of them. A list of each variable's values, made once a phase and read
by every chain after the first, removed the walk and `held`: −6% on the
JSON POST, and the loop over the list still cost about 85 instructions a
pair. The pairs had to go, not their overhead:
- A variable's values are listed, and copied (`ValueCache::copies`), the
  first time a phase asks for all of them (`ValueCache::list`: its misses
  across requests or a summary; the summary now gets the variable).
- A summary walks its chain over all the values together, a
  transformation at a time (`Stage`: an entry for each value, their
  profiles added up). A transformation none of the values reacts to, by
  that sum, is passed over for all of them at once: each value's own
  walk would pass it over, as its profile is part of the sum. One that
  some value reacts to takes every value a step as its walk would (the
  same per-value test, then `ValueCache::step`, sharing the steps the
  rules' chains take), and is remembered from the stage it was taken
  from, like a value's steps; when it changed no value it leads back to
  the same stage. Chains whose transformations the values do not react
  to reach the same stage (on JSON values without `%`, `+`, `&` or `\`:
  `t:lowercase`, `t:urlDecodeUni,t:lowercase`,
  `t:urlDecodeUni,t:htmlEntityDecode,t:lowercase`).
- A stage keeps its values' marks OR'd for every word of the phase's
  strings, worked out the first time a summary asks: each chain's group
  reads its own words of them. So a stage is summed up once for all the
  chains that reach it.
- A variable whose values the request does not hold (a body's text made
  for the visit) is remembered as such (`Listed::Unheld`): its summary is
  the empty one and no rule is known to miss it, without visiting it
  again and making the text again. A variable past the cache's room
  (`MAX_VALUES`, `MAX_COPIES`, `MAX_CELLS` for the stages) is visited and
  summed up a value at a time, as before.

The values of a variable the request holds do not change while a phase
runs. The summaries and misses kept by variable already took that, and
`ValueCache::clear`, called when `@restpath` adds `ARGS_PATH`, forgets
the lists and stages with them. On the JSON POST, the summaries take
about 16 stage steps a transaction, 556 value steps at about 90
instructions each (`stage_step`), where they looked at 1,839 pairs.

The tests: `staged_summaries_are_those_of_each_value_alone` (24 random
chains of `@pm` rules, 200 rounds of random values; the chains ask in a
random order, some values are first transformed as a rule does, one
round in nine holds a value the request does not hold, and the cache is
started or cleared between rounds, so new values can sit where old ones
were). Each summary's profile and marks are checked against the values
transformed each by `TransformationPipeline::apply` and searched on
their own. It fails if a stage never changes and if the lists outlive
`clear`. `chains_summed_up_after_restpath_see_the_path_arguments_in_args`
(`tests/it/coraza_extensions.rs`) lists ARGS before `@restpath` and asks a
new chain after it; it fails if the lists outlive `@restpath`.

Instructions per transaction (callgrind, `crs_transaction`,
`CRS_TX_ITERS=20`, preset, portable, median of three; before is
commit e39a495, measured again):

| Request | before | stages | + values not held | |
| --- | ---: | ---: | ---: | ---: |
| GET with a query (profile) | 384,849 | 367,095 | 366,974 | −4.6% |
| 1.8 KB JSON POST (profile) | 1,006,330 | 736,589 | 738,506 | −26.6% |
| form POST (profile) | 334,231 | 318,755 | 316,395 | −5.3% |
| blocked SQL injection (profile) | 325,438 | 324,342 | 323,277 | −0.7% |
| `wc_get` | 371,129 | 367,333 | 367,358 | −1.0% |
| `wc_form` | 394,699 | 375,448 | 372,594 | −5.6% |
| `wc_json` | 324,447 | 317,359 | 317,752 | −2.1% |
| `wc_json_2k` | 766,760 | 614,109 | 618,295 | −19.4% |
| `wc_multipart` | 434,446 | 420,216 | 420,913 | −3.1% |
| `wc_sqli` | 370,459 | 367,433 | 366,795 | −1.0% |
| `wc_xss` | 397,554 | 388,483 | 386,866 | −2.7% |

The third column is within the second's run-to-run range (hash seeds)
where it is higher. Allocations per transaction are unchanged, except
`wc_form`, `post_form` and `wc_xss`: three fewer each (174 → 171,
153 → 150, 213 → 210), the request body's text made once a phase, by the
listing, rather than by every summary and miss that asked. What is left of the JSON POST: the phase's rule loop
(`run_rules_from`, 10%), `rules_out_by_values` (12%: the misses' and the
lists' loops over the values, about 180 calls), `stage_step` (7%), the
literal search (`mark`, 6%) and the JSON body's parsing.

### Seventh round: the rule loop's data layout

Seventh round (on the sixth's base, commit 8648e2d): the rule loop's data
layout. Simulated caches (callgrind `--cache-sim`, per instruction with
`--dump-instr` and `objdump --inlines`) showed what the loop over a
phase's rules read of every rule, whether or not it evaluated it: the
`CompiledRule` (its preset; its numeric id, tag bloom, tags and message
for `ctl:` removals; `is_chain`, `chain_next`; the operator's name),
the `RulePlan` (its shared comparisons, `possible_sources`,
`all_width_sources`, `too_short`), the plan's own allocation of gates,
and, for every rule that matched, a scan of its `actions` for `capture`
(the largest single source: about 355 of Zen 3's L2 misses a JSON POST).
Each of those sits on its own cache line, so a transaction touched four
to six lines a rule.

`PhaseHeads` (engine/plan.rs), built when the plans are final, holds for
each phase, in the order it runs its rules:
- a 32-byte `RuleHead` a rule: `possible_sources`, the too-short bounds
  (`TooShort::shortest`, now `u16`, saturating: a lower bound only rules
  out less), the rule's range of gates, its preset, `all_width_sources`
  and flags (planned, passable, shared comparison, chain, linked,
  `capture`, macro in the operand, `@restPath`/`@geoLookup`);
- the gates of all its rules in one array;
- the rules' numeric ids and tag blooms, apart, read only by a
  transaction whose `ctl:`s remove rules or targets (`removes_rule` now
  asks for the tags and message only when it needs them).

The loop reads the plan only for a rule with a shared comparison or one
its head does not rule out, and the rule itself only for a rule it
evaluates or that matches. The heads are kept by phase number, so the
phase's lookup is an index, not a hash. Nothing in the layout depends on
the ruleset beyond the order it runs in.

Simulated misses a transaction (`crs_transaction`, preset, portable;
the difference of 20 and 60 transactions; Zen 3: L1D 32K 8-way, L2 512K;
Ice Lake: L1D 48K, L2 1.25M; Zen 4: L2 1M; Neoverse N2: L1D 64K, L2 1M):

| Request | Zen 3 L1D | Zen 3 L2 | Ice Lake L1D | Zen 4 L1D | N2 L1D |
| --- | ---: | ---: | ---: | ---: | ---: |
| `wc_get` | 6,009 → 5,088 | 1,950 → 1,149 | 5,648 → 4,684 | 6,088 → 4,999 | 5,455 → 4,394 |
| JSON POST (profile) | 7,523 → 6,388 | 3,337 → 2,014 | 6,850 → 5,528 | 7,630 → 6,439 | 6,392 → 5,253 |
| `wc_json` | 5,913 → 4,656 | 2,146 → 1,042 | 5,559 → 4,327 | 5,885 → 4,674 | 5,435 → 4,173 |
| GET with a query (profile) | 6,186 → 5,233 | 1,930 → 1,271 | 5,692 → 4,715 | 6,149 → 5,217 | 5,611 → 4,568 |

L2 misses on Ice Lake, Zen 4 and N2 were 0–240 before and after (the
bench runs transactions back to back; in the gateway, the HTTP work in
between evicts more).

Instructions per transaction (callgrind, median of three, as above):
−0.4% to +0.1% on all eleven fixtures, within the run-to-run range
(`wc_get` 366,863 → 366,816, JSON POST 738,414 → 737,931, `wc_json_2k`
618,198 → 616,497); allocations unchanged. A first version that built
the plan's view (`Planned`) for every rule cost 1.5% more instructions:
the plan is now looked at only for the rules that get that far.

Native, the gateway thread's user time a request (`alloc_per_request`,
`scripts/perf/profile/native-cpu.sh`, the gateway alone on a core, base and
new alternating, 40,000 requests a round; medians):

| Machine | WAF GET | WAF JSON |
| --- | ---: | ---: |
| Xeon 8370C (Ice Lake), 13 rounds | 85.75 → 82.75 µs (−3.5%) | 99.75 → 98.00 µs (−1.8%) |
| EPYC 9V74 (Zen 4, D4as_v5), 5 rounds | 95.50 → 92.25 µs (−3.4%) | 107.25 → 105.25 µs (−1.9%) |
| EPYC 7763 (Zen 3, D4as_v4), 12 rounds | 106.00 → 105.88 µs (−0.1%) | 117.38 → 115.12 µs (−1.9%) |

On Zen 3 the GET is unchanged where the simulator counted 800 fewer L2
misses, probably because the old layout's lines were read in rule order
too, which a hardware prefetcher can follow and callgrind does not
model; the JSON POST, with more rules evaluated between them, gains
there as elsewhere.

The verdicts: wafi-modsec's tests (also `WAFI_SIMD=portable`), the CRS
corpus and `passing_over_targets_changes_no_outcome_on_the_corpus`,
which compares every outcome with the gates on and off.
What is left: the literal search's DFA (`ValueCache::mark`, 180–320 of
Zen 3's L2 misses a request, its transitions by state), the evaluated
rules' own fields (`evaluate_rule` reads `rule.variables`, the
transformations and the plan's targets and slots), and `memcpy` of
values on the JSON path.

### Eighth round: a match's texts in a per-request arena

Eighth round (on the seventh's base, commit 8d2dd5d): a match's texts in a
per-request arena. Where a request's allocations were (DHAT; the gateway
through `alloc_per_request` built with `--cfg alloc_system`, 162 a WAF
GET and 202 a WAF JSON POST; the bench's `wc_get` 143, the 1.8 KB JSON
POST 266):
- what a match keeps: the names of matched variables
  (`ResolvedName::rendered`, 20 a request), the copies of the value a
  comparison made (`@eq`, `@ge`, `@within`, `@ipMatch`, ...: 9–11), the
  text a regex matched (7–11), the values copied for `MATCHED_VARS`;
- the request's own stored data: header names and values (18 on the GET),
  arguments (`form_decode`), the JSON reader's values (about 110 of the
  JSON POST's 266), and what `setvar` writes into `TX` (23, CRS 920450's
  `tx.header_name_920450_%{tx.0}` and its value, one each per header).

The second group is the request's analysis data itself, `String`s in
`HashMapCollection`; moving it into an arena means changing that API
(`&[String]`, about 100 call sites) and keeping values at fixed
addresses, as `ValueCache` knows a held value by its address and length:
an arena that grows by moving would let a new value take an old one's
address, and its cached verdicts. Not done this round. The first group
is a match's, read rarely (the gateway publishes no matched data for a
request that passes) and dropped with the transaction:
- The arena moved from `wafi-runtime` to `wafi_common::arena` (still
  re-exported there), so the engine uses it without the pool and tokio,
  and gained a `TextArena`: one `String`, spans that read back as `&str`
  (no UTF-8 check), the same `Budget`, pooled per thread
  (`ArenaPool::take_text`).
- A transaction takes one (`engine/text.rs`, `TEXT_BUDGET` 256 KiB) for
  the texts of its matches: `MATCHED_VARS` and the records hold `Text`s,
  a span in it, a scalar's name as the `&'static str` it is, or a `String`
  of their own past the budget (and the ruleset's prepared records,
  detached when a preset is prepared). Records are published as
  `MatchedData` `String`s only when read. A rule's new matches go into a
  second arena while it runs (its resolver reads the transaction's for
  `MATCHED_VARS`) and are moved over in one copy when it is over
  (`TextArena::take_from`).
- A comparison within a rule reports a match of the whole value without
  copying it (`OperatorResult::whole`, `matched_range`), and an `@rx`
  match that is the value's own text (UTF-8, no stand-in bytes) by where
  it is (`OperatorResult::matched_at`); `execute`, the public call, still
  returns the copies.

Over the budget a text is a `String` as before: the budget bounds what
the arena grows to, never what a rule sees. Texts are kept until the
transaction ends, not dropped with their rule as `matched_vars`' were, so
a transaction holds at most 256 KiB more than before (the rule's arena
is emptied as it is moved); a thread keeps at most eight text arenas for
the next requests, none grown past 64 KiB (`ArenaPool::KEEP_TEXT_BYTES`)
(`match_texts_stay_within_the_arena_budget`: 700 arguments with 500-byte
names, every one matching; `matches_left_in_the_value_read_as_their_copies`
for the ranges, with a value that is not UTF-8).

Allocations and instructions per transaction (`crs_transaction`,
callgrind, `CRS_TX_ITERS=20`, preset, portable, median of three; base
measured again, glibc's malloc):

| Request | allocations | instructions | |
| --- | ---: | ---: | ---: |
| GET with a query (profile) | 134 → 93 | 366,059 → 362,573 | −1.0% |
| 1.8 KB JSON POST (profile) | 266 → 220 | 740,506 → 733,916 | −0.9% |
| form POST (profile) | 150 → 108 | 316,426 → 313,361 | −1.0% |
| blocked SQL injection (profile) | 157 → 104 | 322,890 → 318,331 | −1.4% |
| `wc_get` | 143 → 98 | 367,043 → 362,829 | −1.1% |
| `wc_form` | 171 → 125 | 372,293 → 368,183 | −1.1% |
| `wc_json` | 169 → 119 | 317,224 → 313,067 | −1.3% |
| `wc_json_2k` | 246 → 196 | 616,841 → 611,559 | −0.9% |
| `wc_multipart` | 241 → 183 | 421,237 → 413,795 | −1.8% |
| `wc_sqli` | 172 → 115 | 366,734 → 361,371 | −1.5% |
| `wc_xss` | 210 → 149 | 386,741 → 378,715 | −2.1% |

Through the gateway (`alloc_per_request`, mimalloc, CRS 4.32 PL1): DHAT
counts 162 → 117 allocations a WAF GET and 202 → 152 a WAF JSON POST
(plain 17 either way). Instructions a request (callgrind, 1,000 and 2,000
requests, nine runs a side, each process seeding its hash maps anew):
`waf-get` median 398,200 → 401,422, mean −0.0% (394,461..404,003 →
390,954..402,757), `waf-json` 387,796 → 385,307, mean −0.3%. With
mimalloc a small allocation and its free are a few dozen instructions,
about what the arena spends copying a text and keeping its spans, so
the gateway's count does not move beyond its run-to-run range, where
glibc's malloc (the bench) saves 1–2%.
Simulated (callgrind `--cache-sim --branch-sim`, Ice Lake's caches,
`scripts/perf/profile/cg-sim.sh`'s settings, 300 and 900 requests, one run a
side): `waf-get` 393,989 → 392,209 instructions, L1D misses 6,377 →
6,270, L1I misses 7,761 → 7,566; `waf-json` 385,443 → 383,398, L1D 7,586
→ 7,470, L1I 9,028 → 8,900. About 1% of a request either way: below what
a native run on a rig resolves (about 3%), so none was made.

What the steps were worth, and what was dropped: the names and value
copies alone (the first version) took 20–30 allocations off and cost
+0.4% to +1.6% instructions, as a match's text copied into the rule's
arena and then text by text into the transaction's cost about what
malloc and free had; moving the rule's texts in one copy and building
`MATCHED_VAR` only when a rule reads it brought it to −0.4% to +0.5%,
and the comparisons' and regexes' uncopied matches to −0.3% to −1.5% in
the bench, but +0.8% (`waf-get`) and +0.5% (`waf-json`) by median
through the gateway; the last step (no reset of the rule's arena for
every rule, spans moved in place, the copies past the budget out of
line) made the table above.

What is left of a WAF GET's 117 allocations through the gateway: the
`setvar` texts of CRS 920450 (23), the request's headers and arguments
(about 20), the records' vectors growing (`matched_rules`, `messages`,
`matched_data`, about 10), `CtlDirective::parse`, `TX:0`'s strings, and
the HTTP side's 17. All but the last are the request's stored data in
`HashMapCollection` and `TX`: the next step is their values in a
transaction's arena, with the API change and fixed addresses above.

## String functions for the static release (`wafi-mem`, replacing musl's)

`memcpy`, `memmove`, `memset`, `memcmp` and `bcmp` in Rust with SSE2 for
the x86-64 musl release (the statically linked gateway build;
[performance/tuning.md](tuning.md) §28, issue #168). musl's
`rep movsq`/`rep stosq` with byte heads and tails, and its byte-loop
`memcmp`, cost the static gateway 8–43% more user CPU a request than glibc
on Intel 8370C; with wafi-mem it is at glibc's level (−2.7% to +0.5%,
8–31% below musl) and on AMD Zen 4 3–9% below musl in every mode. glibc's
own functions (AVX2, `rep movsb` from 2 KiB) were the reference read:
overlapping first/last loads for small sizes and `rep movsb` only above a
threshold come from there; ours stays SSE2 because that already matched
them. Not adopted on aarch64: a word `memcmp` measured within the noise on
Cobalt 100, where musl's copies are optimised assembly already.
