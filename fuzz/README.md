# fuzz: libFuzzer targets for what WaFi reads from outside

Fuzzing feeds a function millions of generated inputs, guided by the code
paths they reach, to find crashes, hangs and runaway memory use. This
directory has one target per parser or decoder that sees untrusted input,
and differential targets that compare WaFi's code with the crates it
replaced. It is a cargo-fuzz workspace of its own (excluded from the main
one), built with AddressSanitizer, debug assertions and overflow checks.
How fuzzing fits with the other tests: [testing.md](../docs/development/testing.md#3-fuzzing-limits-and-hostile-input).

```sh
cargo install cargo-fuzz             # once; targets need a nightly toolchain
fuzz/run.sh 60                       # every target, a minute each
fuzz/run.sh 600 yaml json_schema     # some, longer
JOBS=8 fuzz/run.sh 3600              # 8 processes per target, on a big machine
# A long campaign on a fuzz machine (48 cores; docs/development/machines.md), its
# failing inputs, logs and corpora in the job's results (scripts/dev/machine fetch <job id>):
scripts/dev/machine run --class fuzz --priority batch --env JOBS=8 --env AT_ONCE=6 \
  --persist fuzz-corpus=fuzz/corpus --results fuzz/artifacts --results fuzz/logs -- fuzz/run.sh 3600
# The daily run's fuzzing alone, ten minutes per target (testing.md, layer 2):
scripts/dev/machine run --class fuzz --priority batch --env DAILY_FUZZ_SECONDS=600 \
  --persist fuzz-corpus=fuzz/corpus --persist fuzz-corpus-http=crates/wafi-http/fuzz/corpus --results daily -- scripts/dev/daily.sh daily fuzz
cargo +nightly fuzz run yaml fuzz/corpus/yaml fuzz/seeds/yaml   # one, by hand
```

- **Dictionaries**: `dict/<target>.dict`, where there is one, gives libFuzzer
  the words its input is made of; `run.sh` passes it.
- **Seeds** are in `seeds/<target>` (small, kept in the repository).
  Differential targets use the seeds of the target they compare (`diff_yaml`
  uses `seeds/yaml`). An input that once failed is kept there too, once
  its bug (or the target's) is fixed, under a name saying what it found
  (`seeds/inspect_ir/cookie-stand-in-code-point-1`), so every run tries it
  again; the fix itself gets a regression test in its crate.
- **Corpora** grow in `corpus/<target>` (not in the repository; a machine job keeps them with `--persist`). `run.sh` minimises a
  corpus past `CORPUS_MAX_MB` (64) before fuzzing it, keeping only the
  inputs that reach code the others do not (libFuzzer's `-merge=1`, as
  `cargo fuzz cmin`); `CMIN=always` minimises every corpus (the daily and
  nightly runs do on Sundays), `CMIN=never` none.
- **Crashes, hangs** (over 10 s) and runs out of memory (4 GiB) land in
  `artifacts/<target>/`. To reproduce one:
  `cargo +nightly fuzz run <target> artifacts/<target>/<file>`.
- **Every night** `.github/workflows/nightly.yml` fuzzes every target of
  both workspaces on GitHub's runners, 10 minutes each, in shards whose
  corpora the Actions cache keeps between nights; a failing input is
  uploaded as the run's artifact `fuzz-failures-<workspace>-<shard>`.
  `scripts/dev/daily.sh <out> fuzz` does the same as a job on a fuzz
  machine, by hand: every target at once for 30 minutes, failing inputs
  run again alone and saved in `<out>/fuzz/`, the corpora kept across
  machines by the job's `--persist`. Both run the codec targets a
  second time at `WAFI_SIMD=portable`, as `run.sh` always does
  ([build-and-rigs.md](../docs/development/build-and-rigs.md#the-daily-run)).

## Targets

Every target asserts that nothing panics (and, through libFuzzer's limits, that
nothing hangs or exhausts memory). The targets that compare split with whole
delivery (`l4_*`, and `fuzz_h1_chunked` of the HTTP workspace) also fail when
the split reads cost more than a bounded multiple of the whole one
(`wafi_common::work`, [testing.md](../docs/development/testing.md#work-stays-linear-however-the-input-is-cut)).
Each also checks:

| target | what it reads | also checks |
| --- | --- | --- |
| `resp` | Redis RESP2 replies, through the connection's reader (`redis::read_replies`, `--features test-hooks`), in fuzz-chosen read sizes | nesting within the limit; replies written again the shortest way are no longer and read back the same |
| `dns` | DNS answers (`dns::parse_answer`), asked the question they hold | names end in their dot, within the bound; TXT no longer than the message |
| `mmdb` | MaxMind DB files (`security::Geo`): lookups and network listings | country codes upper case; no runaway listing |
| `yaml` | YAML (`yaml::to_json`) | nesting ≤ 128, ≤ 1M values with aliases expanded; the JSON of what it read reads back the same |
| `json` | JSON request bodies (`json_schema::Value::parse_bytes`) | nesting ≤ 128; written again, reads back the same |
| `json_schema` | a schema (compiled) and an instance (validated), split at a 0xff byte | `is_valid` agrees with the errors; error limit kept; bytes and value give the same errors |
| `safetensors` | safetensors files (`safetensors::Tensors::parse`) | each tensor's bytes match its shape and type; together they are the data, exactly |
| `tokenizer` | prompts (`tokenizer::Tokenizer`, on `data/tokenizer-mini.json`: the model's tokenizer.json, vocabulary cut to 3000) | ids within the vocabulary |
| `idna` | domain names: UTS #46 ToASCII/ToUnicode, IDNA2008 host names, Punycode | ToASCII gives ASCII within DNS lengths and is idempotent; Punycode round trip |
| `codecs` | hex, Base64 (both alphabets), percent-encoding, forms; also run at `WAFI_SIMD=portable` | round trips both ways (the decoders are strict); percent-decoding never grows; form values read back |
| `http_date` | HTTP dates (three forms) | a date read, written, reads back the same |
| `ecma_regex` | ECMA-262 patterns (`format: regex` on request strings) | no stack overflow; `is_valid` agrees with `check` |
| `glob` | glob patterns and names, split at NUL | an escaped name matches itself |
| `html_entities` | `t:htmlEntityDecode` | `leaves_unchanged` keeps its promise |
| `waf_transformations` | chains of the WAF's transformations (chosen by the first bytes) on a value | each keeps its `leaves_unchanged` promise; the pipeline gives what they give one after another |
| `sql_detect` | any bytes, by the SQL injection analyser (`wafi_semantic::sql::detect`, `@detectSQLi2`) | a finding's span lies within the value |
| `semantic_detect` | any bytes, across all 13 semantic analysers and bounded decoding (`wafi_semantic::Engine`, `@detectSemantic`) | finding spans lie within the value, `%PDF-` decoy cannot suppress findings, `detect_request` is order-independent |
| `response_detect` | any bytes and random chunk splits through the streaming response leakage/DLP/L2 scanner (`wafi_semantic::response::ResponseScanner`, `@detectResponseLeak`) | no panic/hang, spans within scan limit, bounded redacted snippets, streaming chunk invariance |
| `api_contract` | arbitrary OpenAPI specs and NUL-delimited path/query/header/JSON bodies through `wafi_core::api` (`PathTrie`, `Spec::evaluate_request`, `check_body_contract`, `Inventory::reconcile_at`, `BolaTracker`, `MiniHll`, `ProvenanceBloom`) | no panic/hang/stack overflow, `BolaTracker` entry caps, `shadow_high_risk <= shadow`, zero Bloom false negatives |
| `graphql_parse` | arbitrary GraphQL HTTP JSON/batch/raw/GET inputs through `wafi_inspect::graphql` | no panic, hang, or stack overflow under deep nesting, circular fragments, or DAG bombs |
| `protobuf_inspect` | arbitrary Protobuf `FileDescriptorSet` and gRPC frames (raw & gzip) through `wafi_inspect::protobuf` | no panic, hang, gzip-bomb OOM, or stack overflow |
| `grammar_spec` | a `wafi-grammar` language spec and a value (`<spec>\n===\n<value>`): the spec compiler, then the compiled spec on the value | a span lies in the value; the derived prefilter never changes a verdict |
| `grammar_match` | any bytes through the shipped declarative specs (wafi-semantic's LDAP and XPath) | a span lies in the input; the languages together judge as each alone; prefilters never change a verdict; a finding behind a little harmless padding stays a finding (or the inspection says it is incomplete) behind a lot of it |
| `multi_literal` | string sets and a text (NUL-separated; the first byte picks case folding and DFA, NFA or a hybrid) | all strings found and the first one found are what a naive search finds |
| `waf_request` | whole requests (request line, headers, body) through the gateway's rules (OWASP CRS, `third_party/coreruleset`, the gateway's tuning) | an intervention's status is a status |
| `waf_reencode` | a value, sent as a parameter and as a file name in every spelling an application reads alike (query, form, multipart, JSON, XML), through the gateway's default rules | what one spelling is refused for, every spelling of its kind is ([testing.md](../docs/development/testing.md#bypasses-by-re-encoding)) |
| `form` | query strings and form bodies through serde (`wafi_common::form`) | pairs written and read back are the same |
| `xml` | the WAF's XML body reader (`wafi_inspect::xml`, re-exported by wafi-modsec) | each event takes input forward; attribute values normalise or fail cleanly |
| `inspect_ir` | whole requests through wafi-inspect's IR | every part within its budgets; arguments, body error and cookies as wafi-modsec's request model reads them from the same text |
| `h3_frame` | HTTP/3 frames as the server reads a stream (`wafi_http::proto::h3::frame`) | a decoded SETTINGS re-encodes to what decodes alike |
| `h3_qpack` | QPACK field sections (`wafi_http::proto::h3::qpack`) | within the size limit; what decodes re-encodes to the same fields |
| `websocket` | WebSocket frames, server and client side, with and without permessage-deflate (`wafi_http::ws`) | under small limits, so the limit paths run |
| `zstd` | zstd frames (`wafi_common::zstd`) | output within the bound asked for; agrees with libzstd |
| `tar` | the tar reader (`wafi_common::tar`, for CRS releases) | an entry's data never exceeds its size |
| `x509` | DER certificates (`wafi_core::x509`, ACME renewals and client certificates) | a parsed certificate answers every question |
| `http_uri` | request targets: wafi-http-types' `Uri` against the `http` crate | equal parts and text, but for the one deliberate difference (`"<>` percent-encoded) |
| `l4_postgres`, `l4_mysql`, `l4_redis`, `l4_ssh` | client and server reads through the layer-4 proxies' pre-connect stage and inspectors (`wafi_core::l4_protocols`), under a fuzz-chosen policy | splitting the reads changes nothing that reaches either peer; a blocked statement or command never reaches the server; an accepted SSH banner is one line the policy allows |
| `l4_mongodb`, `l4_mqtt` | the same, through the MongoDB and MQTT inspectors | splitting the reads changes nothing that reaches either peer; a blocked or read-only command and a publish outside the topic list never reach the server |
| `sql_lex` | SQL text, by the proxies' statement lexer in both dialects | the same verbs each time, upper case, no more than one per byte |
| `proxy_proto` | PROXY protocol v1 and v2 headers (`proxy_proto::read_header`) in fuzz-chosen reads | exactly the header is consumed; parsed alone it gives the same answer; a v1 address written again reads back |
| `jwt` | bearer JWTs through `wafi_auth`'s validator (keys preloaded, `--features test-hooks`) and the unsigned-token detector | only a token the provider's key signed passes, unexpired and with its scope; an accepted token is not called unsigned |
| `csp_report` | browser CSP violation reports, both formats (`security::client_scripts::parse`) | bounded; no query, fragment or credentials kept |
| `login_fields` | usernames and passwords from form, JSON and multipart login bodies (`--features test-hooks`) | what is read is what a plain form or JSON reader reads; a field given twice reads as nothing |
| `selector` | `x-wafi-selector` readers (query, form, header, JSON, XML-RPC, SOAP) with any Content-Type | at most 8 bounded values; a clean reading holds every occurrence |
| `llm_guard_request` | a caller's JSON request through the LLM guard (`wafi_llm::guard::LlmGuard::inspect_api_request_for`), validated first, with the canary pattern blocked or redacted | a request that passes holds the canary in none of its strings or keys |
| `llm_stream` | a model backend's event stream (its bytes, or a script of events) through the output filter (`SseProcessor` with a `StreamFilter`), in fuzz-chosen chunk sizes | the canary is nowhere in what is released, nor in any choice's joined text |
| `plugin_abi` | the header pairs a Proxy-Wasm plugin hands the host (`wafi_wasm::abi::decode_pairs`) | what decodes is no larger than the input and encodes back to the same |
| `diff_codecs` | against hex, base64, percent-encoding, form_urlencoded | |
| `diff_json` | against serde_json | |
| `diff_yaml` | against serde_yaml | |
| `diff_idna` | against idna (UTS #46, Punycode) | |
| `diff_nfc` | against icu_normalizer and unicode-normalization | |
| `diff_httpdate` | against httpdate | |
| `diff_tokenizer` | against tokenizers, on `data/tokenizer-mini.json` | |
| `diff_find` | against memchr | |
| `diff_mem` | `wafi_mem` (the static release's `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`) against byte loops | no access outside the regions (AddressSanitizer) |
| `diff_ipnet` | against ipnet | |
| `diff_json_value` | `wafi_common::json` (the LLM API's values) against serde_json | |
| `diff_sha256` | against sha2, whole and in pieces | |

The HTTP/1.1 and HTTP/2 codecs and drivers have their own cargo-fuzz
workspace, `crates/wafi-http/fuzz` (`fuzz_h1_request`, `fuzz_h1_response`,
`fuzz_h1_chunked`, `fuzz_h1_server`, `fuzz_h2_frame`, `fuzz_hpack`,
`fuzz_h2_server`, `fuzz_h2_client`, `fuzz_h3_server`, `fuzz_router_sse_simd`), run by the
same script: `FUZZ_DIR=crates/wafi-http/fuzz fuzz/run.sh <seconds>
[target...]`. The nightly run fuzzes both workspaces.

The differential targets use the comparisons of `tools/compare`'s tests
(`tools/compare/src/diff`). The deliberate differences are listed there and in
`tools/compare/README.md`. Inputs that hit them pass.
