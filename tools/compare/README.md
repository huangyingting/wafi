# tools/compare: WaFi's in-house code against the crates it replaced

Differential tests and benchmarks. WaFi replaced many third-party crates
on its request path with its own code; this directory checks each
replacement against the crate it replaced, at the version it replaced (the
versions in the main workspace's `Cargo.lock` as of 2026-12-25, commit
`6c09ae0`):

- a **differential test** feeds both the same generated inputs and requires
  the same results and errors, apart from deliberate differences listed
  below;
- a **benchmark** compares their speed, portable path against portable path
  and best path against best path ([testing.md](../../docs/development/testing.md#5-performance)).

This directory is a Cargo workspace of its own, with its own `Cargo.lock`,
so the replaced crates never reach the main workspace's lock file (the root
`Cargo.toml` excludes `tools/compare`). Who reads this: anyone changing one
of the replacements below, or adding one.

| ours | replaced | test | bench |
| --- | --- | --- | --- |
| `wafi_common::{hex, base64, percent}` (with AVX2/AVX-512/NEON kernels) | hex 0.4.3, base64 0.22.1, percent-encoding 2.3.2, form_urlencoded 1.2.3 | `codec.rs` | `codec` |
| `wafi_common::{http_date, glob, rand, util::ct_eq}` | httpdate 1.0.4, glob 0.3.4, fastrand 2.5.0, subtle 2.6.1 | `tools.rs` | `tools` |
| `wafi_common::cli` | clap 4.6.10 | `cli.rs` | (none: start-up only) |
| `wafi_common::metrics` | prometheus 0.14.0 | `metrics.rs` | `cache` |
| `wafi_common::cache` | moka 0.12.16 | `cache.rs` | `cache` |
| `wafi_common::yaml` | serde_yaml 0.9.34 | `yaml.rs` | `text` |
| `wafi_common::{unicode, idna, ecma_regex}` | icu_normalizer 2.4.0, idna 1.1.0, jsonschema 0.67.0's formats; V8 for ECMA-262 | `unicode.rs` | `text` |
| `wafi_common::unicode::{nfd, nfkc, skeleton, is_default_ignorable}` | unicode-normalization 0.1.26, unicode-security 0.1.4 | `nfkc_skeleton.rs` | `text` |
| `wafi_common::json_schema` (validator and JSON reader; re-exported by `wafi_core`) | jsonschema 0.67.0, serde_json 1.0.157 | `json_schema.rs`, `json.rs` | `json` |
| `wafi_core::redis` (reply reader) | redis 1.8.5 | `resp.rs` | `io` |
| `wafi_core::dns` (answer reader) | hickory-proto 0.26.4 (hickory-resolver's) | `dns.rs` | `io` |
| `wafi_common::mmdb` (with `wafi_core::security::geo`) | maxminddb 0.34.1 | `geo.rs` | `io` |
| `wafi_classifier::tokenizer` | tokenizers 0.23.2 | `tokenizer.rs` | `text` |
| `wafi_classifier::safetensors` | safetensors 0.8.0 | `safetensors.rs` | `io` |
| `wafi_modsec` `t:md5`, `t:sha1`, `t:htmlEntityDecode` | md-5 0.10.6, sha1 0.10.7, html-escape 0.2.15 | `modsec.rs` | `modsec` |
| `wafi_http::client` (outbound HTTP/1.1) | reqwest 0.13.5 | `crates/wafi-http/tests/it/client.rs` | `http_client` |
| `wafi_http::url` (WHATWG http(s) URLs, for SSRF checks) | url 2.5.9 | `url.rs` | (none) |
| `wafi_inspect::xml` (the WAF's XML body reader, re-exported as `wafi_modsec::xml`) | quick-xml 0.41.0 | `xml.rs` | `modsec` |
| `wafi_http::ws` (WebSocket frames, the relay's) | tungstenite / tokio-tungstenite 0.28.0 | `websocket.rs` | `websocket` |
| `wafi_core::x509` (certificate subject, SANs, validity) | x509-parser 0.18.1 | `x509.rs` | `io` |
| `wafi_common::form` (query strings and form bodies, serde) | serde_urlencoded 0.7.1 | `form.rs` | `tools` |
| `wafi_common::ordered` (the WAF's collections: ARGS, headers, TX) | indexmap 2.15.0 with foldhash 0.2.0 | `ordered.rs` | `cache` |
| `wafi_http::Body::from_channel` (bodies fed by a task) | tokio-stream 0.1.19 (`ReceiverStream`) | `crates/wafi-http/src/body.rs` | `http_client` |
| `wafi_common::tar` (reading CRS releases) | tar 0.4.47 | `tar.rs` | `io` |
| `wafi_common::multi_literal` (the WAF's literal prefilter, `@pm`, `@rx`'s required strings) | aho-corasick 1.1.5 | `multi_literal.rs` (random sets; the CRS's groups on captured values, `benches/data/`) | `modsec` |
| `wafi_common::cidr` (networks: allow/deny lists, bans, GeoIP networks) | ipnet 2.12.3 | `ipnet.rs` (text, networks, aggregation) | `tools` |
| `wafi_common::sha256` (`t:sha256`, fingerprints, PKCE, release digests; SHA-NI and Armv8 SHA2 kernels) | sha2 0.10.9 | `sha256.rs` | `modsec` |
| `wafi_common::json` (the LLM API's values: reading, writing, `json!`, serde conversions) | serde_json 1.0.157 (in wafi-llm) | `json.rs` (documents, edits, nesting, floats, typed values) | `json` |
| `wafi_common::current` (values replaced as a whole: policy, keys, TLS clients) | arc-swap 1.9.5 | (behaviour: unit tests) | `sync` |
| `wafi_common::sharded` (concurrent maps: per-client counters, bans, caches) | dashmap 6.2.1 | (behaviour: unit tests, against a `BTreeMap` model) | `sync` |
| `wafi_common::future` (`join_all`, stream helpers, `AtomicWaker`) | futures-util 0.3.34 | (behaviour: unit tests) | (none: glue) |
| `wafi_common::logging` (log lines, text and JSON; `RUST_LOG` directives; the `log` bridge) | tracing-subscriber 0.3.24 (with tracing-log, tracing-serde, serde_json, sharded-slab and 6 more) | (behaviour: unit tests; wafi-modsec's log-capturing tests) | (none: off the request path) |
| `wafi_common::find` (the WAF's byte and byte-string searches; AVX2/SSE2/NEON kernels) | memchr 2.8.4 | `find.rs` | `find` |
| `wafi_modsec::Error` (Display, source) | thiserror 2 (a derive: no run-time code) | `crates/wafi-modsec/src/error.rs` | (none) |
| `wafi_http_types` (Request, Response, Uri, headers, Method, StatusCode; `body`, `body::util`) | http 1.6.0, http-body 1.0, http-body-util 0.1 | `crates/wafi-http-types/tests/*_differential.rs`, `header_diff.rs` | `http_uri`, `http_header`, `http_misc` |
| `wafi_http` servers and clients (HTTP/1.1, HTTP/2, HTTP/3) | hyper, h2, h3, h3-quinn | `crates/wafi-http/tests` (`cross_version.rs`, the security suites); h2spec, h3spec and the rig (docs/benchmarks/evaluation.md) | the rig (docs/benchmarks/proxy-results.md) |
| `wafi_common::zstd` (not used by the gateway: libzstd decodes and encodes; [component-results.md](../../docs/performance/component-results.md)) | zstd 0.14.4 (libzstd 1.5.7) | `zstd.rs` (generated, edited, cut and random frames; the zstd project's corpus) | `zstd` |

Three benchmarks compare WaFi's code with an earlier version of itself
rather than with a third-party crate: `inspect` (the request analysis model
against wafi-modsec's own request extraction), `runtime` (the compute pool
against the pool it replaced and tokio's `spawn_blocking`; the per-request
arena; the result cache) and `waf_response` (inspecting a response by
continuing the request's WAF transaction against replaying the request
phases).

## Running the differential tests

```sh
cd tools/compare
cargo test --profile compare                    # everything, a few seconds per test
COMPARE_SCALE=100 cargo test --profile compare  # 100 times the inputs (millions)
COMPARE_SEED=42 cargo test --profile compare    # other inputs (the default seed is fixed)
```

The nightly run (`.github/workflows/nightly.yml`, and `scripts/dev/daily.sh`
by hand on a fuzz machine:
[build-and-rigs.md](../../docs/development/build-and-rigs.md#the-daily-run))
runs them with all the optional data below, strict (`WAFI_TEST_STRICT=1`:
missing data fails), `COMPARE_SCALE=20` and the date as seed
(`COMPARE_SEED=20261230`), so each night tries new inputs; rerun a failure
with the seed it printed.

The `compare` profile is optimized but builds quickly, and it keeps overflow
checks and debug assertions on; `cargo test --release` runs the same tests
without them. What each test does:
- Inputs come from a seeded generator (`src/lib.rs`): random and generated
  inputs, valid ones with edits, and edge-case corpora.
- A failure shows its first inputs (`COMPARE_SHOW`, 5 by default) and the seed.
  `COMPARE_DUMP=<dir>` writes each failing input to a file.
- Tests of code with vector kernels run at every SIMD level the CPU has
  (`WAFI_SIMD`, set by re-running themselves). These are `codec.rs` and
  `modsec.rs`'s digests.

Optional data. A test that needs data skips (and passes) without it:

| variable | what | used by |
| --- | --- | --- |
| `WAFI_TEST_MMDB` | directory with `dbip-country.mmdb`, `dbip-asn.mmdb` (DB-IP lite) | `geo.rs`, bench `io` |
| `WAFI_TEST_GUARD_MODEL` | the guard model (`wafi-gateway guard fetch-model --dir ...`) | `tokenizer.rs`, `safetensors.rs`, benches `text`, `io` |
| `WAFI_TEST_JSON_SCHEMA` | JSON-Schema-Test-Suite's `validation` directory (`scripts/test/testdata/fetch.sh jsts`) | `json_schema.rs` |
| `WAFI_TEST_YAML_CORPUS` | more YAML files (OpenAPI descriptions) | `yaml.rs`, bench `text` |
| `WAFI_TEST_DATA` | `zstd/`: zstd's golden files and decodecorpus frames (`scripts/test/testdata/fetch.sh zstd`) | `zstd.rs` |
| `node` on the `PATH` | V8, the ECMA-262 oracle | `unicode.rs` |

## Running the benchmarks

The harness is crates/wafi-modsec/benches/harness, copied. Every group has an
`ours` member and one named after the crate it replaced.

```sh
cargo bench                                  # best against best (each side's fastest path)
cargo bench -- base64::decode                # groups whose names hold the filter
WAFI_SIMD=portable cargo bench --features soft   # portable against portable
WAFI_BENCH_QUICK=1 cargo bench               # every benchmark briefly (CI: do they run)
```

`--features soft` builds sha1 with its portable rounds. The other replaced
crates have no vector paths of their own. Results are kept in
`$CARGO_TARGET_DIR/wafi-bench.tsv` for the next run to compare with. Times on
a shared development machine are noisy, so measure on a quiet machine
([machines.md](../../docs/development/machines.md): `scripts/dev/machine run --class quiet -- ...`).

Instruction counts, which don't depend on the machine's load:
`scripts/perf/micro/callgrind-check.sh` runs key benchmarks under
`valgrind --tool=callgrind` at `WAFI_SIMD=portable`. It compares instructions
per iteration, ours and theirs, with `benches/callgrind-baseline.tsv`. The
nightly run runs it, and `--update` rewrites the baseline.

## Deliberate differences

Where ours and the original crate disagree by design, the tests tell those
inputs apart (and count them) rather than fail. Each test file's header
describes its own. All of them:

**Codecs.** None. `percent::decode` borrows when there is no `%`
(percent-encoding's `Cow` borrows when nothing was decoded).

**httpdate.**
- Ours trims surrounding whitespace. It also trims white space HTTP does not
  have (VT, FF, U+0085, U+2002…); reported, and left out until decided.
- Ours reads years before 1970.
- Ours reads asctime with any spacing between fields.
- Ours reads RFC 850 two-digit years with RFC 9110's 50-year window
  (httpdate: 19yy from 70).

**glob.**
- A malformed class is reported only when matching reaches it.
- A final `**` lists the files below, not entering linked directories
  (glob: the directories).

**rand.** Another generator: compared by its distribution only.

**cli.**
- A value starting with `-` must be written `--opt=-x`.
- After `--`, ours still reads a subcommand name (but no option, the
  subcommand's either: `guard -- fetch-model --dir=/srv` is a usage error
  in both).
- When a line both asks for help and has a usage error, ours reports what
  comes first.
- `help help` is not help to ours.
- (A positional declared `multiple()` takes one value. No binary declares one.)

**metrics.**
- prometheus runs a child's label values together when hashing it, so
  `["", "a"]` and `["a", ""]` are one child to it (a prometheus bug).
- Ours refuses `le` on a histogram when the family is made. prometheus refuses
  it when a child is made (and panics in `with_label_values`).

**cache.**
- Eviction: ours is S3-FIFO per shard by weight, moka is TinyLFU; neither is an
  exact LRU. So the two are compared where neither evicts (exactly a map there),
  and ours alone is checked against its documented contract under evictions: a
  key answers its latest value or nothing, a value just set is kept, the weight
  stays within the capacity (over it only by insertions in flight, from many
  threads) and equals the entries present.

**YAML** (ours reads YAML 1.2, libyaml 1.1). The `diff_yaml` fuzz target
compares values where both read a document; which documents each refuses is
compared by `yaml.rs` on documents near well-formed ones.
- U+0085, U+2028 and U+2029 are no line breaks.
- A top-level block scalar's indentation indicator counts from column -1.
- `007` is the integer 7.
- `-0o7`, `+0x1F` and `0b101` are text: the core schema's hexadecimal and
  octal integers have no sign, and it has no binary ones (serde_yaml reads
  -7, 31 and 5).
- In flow, a lone `-` (`[-]`, `{a: -}`) is refused: `-` starts a plain scalar
  only before a character the scalar may hold (yaml-test-suite G5U8);
  libyaml reads `-`.
- Anchors may hold any non-flow character.
- `[:x]` is a plain scalar, after an anchor or tag too (`[&a :x]` is `":x"`;
  YAML 1.2.2 §7.3.3, `ns-plain-first`; libyaml reads an empty key and `x`),
  and `{a:}` is `a` with an empty value.
- In flow, `#` right after an indicator (`{a,#x}`) starts no comment (ours
  refuses it), `{?x}` is the plain scalar `?x`, and keys may run over lines
  (`{a\n b: c}`, yaml-test-suite NJ66), double-quoted ones too with their
  value right after the `:` (`{"a\n\nb":"c"}` is `{"a\nb": "c"}`; YAML 1.2.2
  §7.4.2, `c-ns-flow-map-json-key-entry`, yaml-test-suite 9SA2: only
  implicit keys of block mappings (§8.2.2) and of pairs in flow sequences
  (§7.4.2's single-pair notation; yaml-test-suite C2SP, DK4H, ZXT5) are
  limited to one line). libyaml refuses all of them.
- An alias is the latest node with its anchor (YAML 1.2.2 §3.2.2.2, §7.1),
  also after the anchor was defined again. serde_yaml 0.9.34 numbers anchors
  by how many names it has seen (`anchors.len()` in its loader), so after a
  name is defined again, the next new anchor takes the latest number, and
  aliases of the redefined name read the new anchor's node
  (`a: &b 1\nb: &b 2\nc: &i\nd: *b` gives `d: null`). Documents whose values
  differ where anchors collide so are left out.
- Ours refuses things it does not read: several documents, complex keys, tags
  other than the standard ones, merge keys, anchors or tags on implicit keys,
  repeated keys, single-pair mappings in flow sequences.
- Ours refuses flow collections that go back to their key's indentation, and a
  block scalar indicator on the line after its key at the key's indentation
  (also where a lone CR ends the key's line: `k:\r|-`).
- Ours keeps integers past 64 bits and `.inf`/`.nan` as text.
- Ours accepts control characters YAML does not allow in a stream (NUL among
  them).
- A stream of only `...` is empty to ours (libyaml refuses it).
- A line of spaces ending the input without a line break is an empty line of
  a block scalar before it (yaml-test-suite JEF9: `- |+\n   ` is `["\n"]`);
  libyaml drops it.
- Byte order marks (YAML 1.2.2 §5.2, §9.1.1): one may start any line of a
  document's prefix (the blank and comment lines before its content, the
  stream's start among them) or of what follows its end, and is no content
  there; inside a document only quoted scalars may hold one. Ours refuses
  one anywhere else (a key, a plain or block scalar, an anchor); libyaml
  skips one at the start of any line and takes one inside a line as text.
  libyaml also reads what follows a mark in the prefix otherwise than
  without it (`\u{feff}---` is the string `---`, and the line after a mark
  past the stream's start is indented by one); ours reads the same with
  and without the marks, and the rest is compared without them. A mark
  starting a line after a top-level plain scalar ends the document (a
  plain scalar cannot hold one; the stream may go on with one, §9.2
  `l-yaml-stream`); libyaml reads it into the scalar (`f\n\u{feff}` is
  `"f \u{feff}"` to it, `"f"` to ours).
- Ours refuses empty explicit keys (`{? , a: 1}`) and tags it does not read
  (`!!binary`, `!!!`).
- Reported 2026-12-25, excluded until fixed: ours takes tags libyaml cannot
  scan on flow keys (`{!d": 1}`).
- libyaml refuses some long multi-line scalars, tabs before comments, and
  `!!null` without a value.

**Unicode and IDNA.**
- Ours follows Unicode 18. The crates follow older versions, so inputs with
  characters new to them are counted, not failed.
- jsonschema's `idn-hostname` took almost any text, so ours is compared one way
  (what ours accepts, it accepted, and idna's strict ToASCII accepts).
- `hostname` with A-labels is checked against idna.
- R-LDH labels (`ab--cd`) are accepted by ours, refused by jsonschema and UTS 46
  CheckHyphens (not yet decided which is wanted).
- Ours refuses Punycode past 1,000 characters to encode or 2,000 bytes to
  decode (quadratic time; a DNS label is 63 bytes at most). idna takes any
  length, so longer strings are left out.
- In ToUnicode, idna refuses labels whose Unicode form passes 1,000
  characters; ours takes them (bounded by its Punycode limits): left out.

**JSON reader.**
- Numbers are kept exactly (compared as serde_json holds them).
- Ours reads numbers beyond f64's range.

**Byte search.**
- None in results. Speed (bench `find`): reverse, two- and three-byte
  searches, counting, and byte strings with rare bytes (a multipart
  boundary) are as fast or faster; a single byte forward is 10-20% slower
  (dispatch), and a byte string whose rare bytes recur in near misses
  (`the lazy cat` in text full of `the lazy dog`) about 1.7x slower: memchr
  checks a vector's candidates without leaving its loop. To do.

**JSON values.**
- None: both read the same values (floats to the bit: this workspace's
  serde_json has `float_roundtrip` on; the gateway's had not, and could be
  one unit in the last place off on long numbers) and write the same text.
- Ours reads `from_str::<T>` for a type other than `Value` through a
  `Value`, so a struct with a repeated field takes the last one where
  serde_json refuses it.
- Speed (bench `json`, `value/` groups): reading is faster on every body;
  writing is faster on long text but still slower on small bodies (about
  1.3x) and on float arrays (about 1.5x: serde_json 1.0.157 writes floats
  with zmij, a Schubfach variant with vector digit output). To do.

**JSON Schema.**
- `pattern` uses the regex crate (no lookaround).
- Numbers are exact.
- Ours asserts every known format in drafts 4–7, including formats a draft
  doesn't define (`uuid`, `duration`, ...). jsonschema passed those. This is
  reported for review.
- jsonschema's `idn-hostname` and `idn-email` are lax, so compared one way.

**RESP.**
- RESP2 only.
- Limits: bulk 64 MiB, arrays 2^20 items, nesting 8.
- Integer and length lines hold the number alone (redis trims and takes `+`).
- No negative length but -1, the null (redis reads any as null).
- No bare LF inside a line.

**DNS.**
- Ours reads only the header, the question and the answer records, so damage
  elsewhere can still be an answer to ours. This is compared one way.
- An empty TXT record is no strings. An address record of the wrong length
  fails the answer.
- Names are written with RFC 1035 `\DDD` decimal escapes (hickory: octal and
  more).

**MaxMind.**
- Ours reads only the metadata it uses.
- On damaged files, one side may give no answer where the other gives one, but
  never a different answer.

**safetensors.**
- Ours knows the types the model uses: no F4, F6, F8_E8M0, FNUZ or C64.
- Ours is stricter where a header could be read two ways:
  - It refuses repeated keys (safetensors takes the last).
  - It refuses a `__metadata__` that is not an object of strings
    (safetensors takes null).
  - It refuses shapes that overflow beside a zero dimension.

**ModSecurity transformations.**
- `t:htmlEntityDecode` follows ModSecurity v3, not HTML. It is compared with
  html-escape on what both read alike.
- Digests of some inputs differ in a rare encoding case, tracked separately.
  Inputs and digests holding the byte EF are left out until it is fixed.

**XML (`wafi_inspect::xml`, the WAF's body reader).** Ours refuses what
XML 1.0 forbids and quick-xml takes (libxml2, and so ModSecurity v3, refuse
them too): `<` or bare `"`/`'` quotes inside a start tag, `<` in an attribute
value or name, attributes not separated by white space, an attribute or tag
without a name, a character reference to a character XML does not allow,
abrupt-closing `<!-->` / `<!--->` comments (`--` before `>`), a PI without a
valid XML `Name` as its target, a DOCTYPE keyword in another case
(`<!doctype`: XML 1.0 §2.8 spells it `<!DOCTYPE` and §6 matches literals
exactly), a second DOCTYPE (§2.8), an XML declaration anywhere but at the
very start (§2.8), `]]>` in character data (§2.4), `<!DOCTYPE` outside the
prolog or without white
space and a name or with trailing tokens / bare quotes / incomplete
`SYSTEM`/`PUBLIC` external IDs, and a malformed XML declaration (read as one
without a version, so the processor refuses the document as quick-xml's reading
also came to). In addition, ours deliberately refuses `>` inside processing
instruction data (`<?x><q>...</q>?>`), which XML 1.0 §2.6 allows as opaque PI
text, so HTML5 bogus-comment smuggling triggers `REQBODY_ERROR` and routes the
range to lenient XML salvage. Entity references quick-xml takes with odd names
(`&;`, `&l t;`) ours refuses; the processor refused those documents for the
unresolved entity anyway. A DOCTYPE with an internal subset is refused by the
processor whichever reader reads it.

**WebSocket.** The same messages, or both end the connection: a stream
ending without a close (tungstenite reports a reset, ours ends), a frame cut
off at the end, an invalid close frame (tungstenite answers with a close of
its own, 1002), and a truncated trailing frame whose header already violates
RFC 6455 (ours rejects the header immediately without buffering for payload
bytes, whereas tungstenite reports `ResetWithoutClosingHandshake` at EOF) are
the same outcome for the relay.

**X.509.** None: the same subject text, DNS names, validity and extension
OIDs for every system CA certificate and generated certificate.

**Forms.** None: the same values and errors as serde_urlencoded for
structs, maps and pairs, and the same text written.

**Ordered map.** None: the same answers, order and lengths as indexmap
through inserts, removals (`shift_remove`) and clears.

**tar.** Ours refuses GNU sparse entries (`S`), which tar reads; the CRS
updater refused them as a type anyway. Ours also bounds a pax header or
GNU long name at 1 MiB, where tar reads any size. For CVE-2025-62518
(TARmageddon) hardening, ours parses PAX extended headers strictly by
POSIX.1-2001 declared byte length rather than splitting on `\n`, and fails
closed on malformed PAX records, non-numeric PAX `size`, duplicate PAX
`path`/`linkpath`/`size`, conflicting GNU long name (`L`/`K`) vs PAX
`path`/`linkpath`, non-canonical/negative GNU base-256 sizes, and signed
(`+`/`-`) octal fields (where tar 0.4.47 silently fell back or ignored errors).
Otherwise the same entries, paths, links, sizes and data, and errors at the
same entry.

**Bugs these tests found** (all reported, most fixed the same day): see
[testing.md](../../docs/development/testing.md#6-what-the-tests-found-2026-12-25-to-28).
Fixed ones have regression tests in the crates' own `tests/`
(`crates/wafi-common/tests/it/yaml_conformance.rs`, `limits.rs`;
`crates/wafi-core/tests/it/json_limits.rs`).

The comparisons the differential fuzz targets (fuzz/) share are in
`src/diff/` (codecs, httpdate, JSON, YAML, Unicode), and the deliberate
differences they allow are written out there.
