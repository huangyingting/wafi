# LLM gateway

## What it does and for whom

The LLM gateway is a single OpenAI-compatible endpoint in front of language
model backends. It is for teams that run their own model servers (such as
[vLLM](https://github.com/vllm-project/vllm)) or call hosted OpenAI-compatible
services, and want one place that:

- authenticates callers and limits what each one may use;
- routes a public model name to servers, balances them and fails over;
- counts tokens and cost per caller;
- inspects prompts and answers for personal data, credentials, harmful content
  and **prompt injection** (text that tries to override a model's
  instructions), redacting or blocking them;
- optionally answers repeated requests from memory.

It is part of the `wafi-gateway` binary, serving sites and routes whose
`kind` is `llm`. The `wafi-edge` binary does not include it.

Out of scope: running or training models; the native APIs of Anthropic, Google
Vertex AI or AWS Bedrock; storing prompts or answers; spending budgets; and
creating or destroying backend machines (an external orchestrator such as
[spotkeeper](https://github.com/huangyingting/spotkeeper) does that and tells
the gateway through an API).

Terms used below: a **token** is the unit a model reads and writes (a short word
or part of one). A **pool** is a named set of backend servers. A **provider** is
an external OpenAI-compatible endpoint. A **node** is one backend server in a
pool.

## Where the code is

| Path | Content |
| --- | --- |
| `crates/wafi-llm/src/lib.rs` | module registration, API routes, admin routes, CLI (`guard`) |
| `crates/wafi-llm/src/proxy.rs` | the request path: checks, admission, forwarding |
| `crates/wafi-llm/src/proxy/stream.rs` | how a streamed answer reaches the client |
| `crates/wafi-llm/src/config.rs` | `gateway.toml` keys |
| `crates/wafi-llm/src/validate.rs`, `responses.rs` | what a request may contain, per endpoint |
| `crates/wafi-llm/src/limits.rs`, `quota.rs` | per-caller quotas; their shared buckets in Redis |
| `crates/wafi-llm/src/upstream.rs`, `health.rs` | circuits and `Retry-After`; health probes of pool nodes |
| `crates/wafi-llm/src/routing.rs` | model name to targets, providers and their credentials |
| `crates/wafi-llm/src/nodes.rs`, `node_table.rs`, `load.rs` | nodes, node choice, load scraping, prefix affinity |
| `crates/wafi-llm/src/usage.rs` | usage and cost per caller, shared through Redis |
| `crates/wafi-llm/src/answer_cache.rs` | exact-match response cache |
| `crates/wafi-llm/src/sse.rs` | processing of streamed answers |
| `crates/wafi-llm/src/guard/` | protection: `request.rs` (input), `response.rs` and `stream.rs` (output), `injection_model.rs` (classifier queue), `injection.rs`, `encoded.rs`, `normalize.rs`, `content_safety.rs`, `cross_scan.rs`, `api_shapes.rs`, `stage.rs` (one direction's detectors), `json_escape.rs` |
| `crates/wafi-core/src/security/detectors.rs` | personal data and credential detectors |
| `crates/wafi-classifier/src/` | `tokenizer/`, `model.rs`, `attention.rs`, `packed.rs`, `cpu.rs`, `safetensors.rs` |

## Architecture

```mermaid
flowchart LR
    C["client SDK"] --> E["edge guard and authentication (wafi-core, wafi-auth)"]
    E --> V
    subgraph LLM["wafi-llm"]
        V["request checks: validation, WAF, quotas"]
        V --> G["input guard"]
        G --> CA["response cache"]
        CA --> R["router and node choice"]
        R --> O["output guard and stream relay"]
    end
    R --> N["own model servers (pools)"]
    R --> P["external providers"]
    G --> M["injection classifier (wafi-classifier)"]
    G --> CS["Azure AI Content Safety"]
    O --> CS
    V --> U["usage ledger"]
    U <--> RD["Redis (optional)"]
    A["orchestrator"] -- "PUT /admin/v1/nodes" --> R
    R -. "GET /metrics" .-> N
```

## Key flows

### A chat completion

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant K as Classifier
    participant B as Backend
    C->>G: POST /v1/chat/completions
    Note over G: edge guard, authentication
    G->>G: request checks and quotas
    G->>G: detectors and heuristics on every text
    G->>K: score texts (if configured)
    K-->>G: probability per text
    alt blocked
        G-->>C: 400 content_filter
    else cache hit
        G-->>C: kept answer (x-wafi-cache: hit)
    else forward
        G->>B: request (redacted, model renamed)
        B-->>G: answer or event stream
        G->>G: output guard
        G-->>C: answer
        G->>G: count tokens and cost, write request log
    end
```

### Failover

The gateway moves to another node or provider only while nothing has reached
the client.

```mermaid
flowchart TD
    A["plan: targets of the model"] --> B["providers with an open circuit or backing off go last"]
    B --> T{"next target left and attempts below max_attempts?"}
    T -- no --> Z["429 if the last failure was a rate limit, 503 if nothing could be tried, else 502"]
    T -- yes --> S["choose a node of the pool, or the provider"]
    S -- "pool has no untried ready node" --> T
    S --> X["send"]
    X --> R{"result"}
    R -- "2xx, first bytes arrived" --> OK["commit: relay to client"]
    R -- "other 4xx" --> PASS["pass the error to the client"]
    R -- "connect or read error, timeout, 5xx, 429, 401 or 403" --> TRIP["count the failure (circuit), honour Retry-After, record the reason"]
    TRIP --> T
```

A pool target may be tried several times with different nodes; a provider
target once.

### Usage shared between gateways

```mermaid
sequenceDiagram
    participant R as Requests
    participant L as Ledger (one gateway)
    participant D as Redis
    R->>L: start, tokens, cost (in memory)
    loop every second
        L->>D: script: batch with sequence number, requests in flight
        alt reply received
            D-->>L: ok, batch dropped
        else reply lost
            L->>D: same batch, same number, applied at most once
        end
    end
    R->>L: GET /v1/usage
    L->>D: read windows (cached for 1 s)
    L-->>R: totals plus what is not yet sent
```

## Important algorithms and data structures

### Endpoints and request validation

Served: `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`,
`/v1/responses`, `/v1/models`, `/v1/usage`, `/healthz`, the same under
`/openai/v1/`, and the Azure form
`/openai/deployments/{deployment}/...` (the deployment names the model).

Validation is positive (`validate.rs`, `responses.rs`): the body must be a JSON
object of `application/json`, with a non-empty `model`; parameters that drive
backend cost (`max_tokens`, `n`, `logprobs`, `stop`, message count) are bounded
by `[request_limits]`; other sampling parameters pass through. Query strings
are refused except `api-version` on `/openai/` paths. An unknown model and a
model the caller may not use get the same 404, so the catalogue is not leaked.

The **Responses API** can refer to state and tools held by the backend. Because
all callers share the gateway's backend credential, those are refused:
`previous_response_id`, `conversation`, stored prompts, `store: true`,
`background`, `include`, item references, file IDs, and any tool other than
`function` and `custom`. The gateway sends `store: false`.

### Authentication and the WAF

Authentication is done by `wafi-auth` before the handler runs (API keys,
OAuth/OpenID Connect tokens, Entra ID; see
[the manual](../gateway.md#authentication)). Each identity carries `rpm`,
`tpm`, `max_concurrency` and an optional model list.

The WAF inspects LLM requests too. Prompts legitimately contain SQL, HTML and
shell commands, so on LLM scopes the prompt arguments of the chat, completion
and embedding endpoints are excluded from the CRS injection rules and the
semantic rules (`waf_tuning.rs`). Headers and the query string are still
inspected. If the compute pool is too busy to inspect a large body, `block`
mode answers 503 and `detect` mode lets it through.

The guard's detectors, joins and signature rules over a prompt or a
non-streamed answer of `edge.waf_offload_bytes` or more run on the compute pool
too, so they do not hold up other connections. A pool too busy to take them
refuses the request or answer (503 `guard_busy`) where a check redacts or
blocks, and passes it unread, recorded as `inspection_busy`, where checks only
detect.

### Quotas

```mermaid
flowchart TD
    B{"free slot for this caller and globally?"}
    B -- "caller full" --> R1["429 concurrency_limit"]
    B -- "gateway full" --> R2["503 overloaded"]
    B -- yes --> A["read the body (413 over the site's limit, 503 if the body budget is full), check it, estimate prompt tokens: text bytes / 4 plus token ids"]
    A --> C{"token bucket covers the estimate?"}
    C -- no --> R3["429 rate_limit_tokens, Retry-After"]
    C -- yes --> D{"request bucket has one?"}
    D -- no --> R4["429 rate_limit_requests, Retry-After"]
    D -- yes --> E["take both, admit"]
    E --> F["at the end: replace the estimate with the real usage"]
```

The slot is taken before the body is read. The body is limited to the site's
`max_body_bytes` and counts against `[edge] max_buffered_body_bytes` until the
backend answers.

Each bucket holds one minute's allowance and refills continuously. The two are
checked and taken together, so a refusal consumes nothing. Charging the
estimate at admission stops a burst of concurrent requests from all passing
against the same balance. Afterwards the balance is corrected to the usage the
backend reports and may go negative, which blocks the caller until it refills.
A request refused by the guard is refunded. One that failed upstream keeps its
estimate.

With `[security.redis]`, the two rate buckets live in Redis (`quota.rs`), so a
caller behind several gateways gets its limit once: a Lua script refills and
takes from them on Redis's clock. The gateway's own buckets are charged too,
and decide while Redis does not answer. The concurrency limit, and without
Redis everything, is each gateway's.

### Routing

A `[[models]]` entry maps a public name to targets. With `priority` (default)
they are tried in order; with `weighted` the first is drawn by weight and the
rest remain fallbacks. Without `[[models]]`, every pool is published under its
own name. The model name is rewritten per target.

The **circuit breaker** is passive: `[circuit] consecutive_failures` failed
attempts in a row (1 by default) mark the node or provider "open" for
`[circuit] open_ms` (10 s by default), and one success closes it. An open node
is still used when no other node of the pool is left. **Health checks**
(`[pool_health_check]`, off by default) probe pool nodes; an unhealthy node is
treated as an open one until probes succeed again. A **`Retry-After`** on a
429, 503 or 529 is honoured up to `max_retry_after_secs`: until then a
provider's model is tried after every other target, as an open one is. Providers authenticate with a key file (any header)
or an Azure managed identity token.

### Choosing a node

```mermaid
flowchart TD
    A["ready nodes of the pool, not yet tried"] --> B["drop unhealthy nodes and open circuits, unless that leaves none"]
    B --> C{"prefix affinity on and a prompt prefix exists?"}
    C -- yes --> D["rank nodes by rendezvous hash of the prefix"]
    D --> E["first node below the load bound and without a queue"]
    E -- none --> F
    C -- no --> F["pick two nodes at random"]
    F --> G{"both have a fresh load scrape?"}
    G -- yes --> H["lower score wins"]
    G -- no --> I["fewer requests in flight wins"]
```

- **Power of two choices**: comparing two random nodes spreads load almost as
  well as comparing all, without every request herding to one node.
- **Load scrape** (`[load_aware_routing]`): each ready node's `/metrics` gives
  the queue length, running requests and KV cache use (memory a model server
  keeps for the conversations it is processing). The score is
  `(1 + held + waiting) × (1 + KV use)`, `held` being the larger of this
  gateway's count and the node's own. A scrape is used for three intervals plus
  2 s. A scrape that is missing, over 1 MiB or malformed is not used, so a
  broken node never looks idle.
- **Prefix affinity** (`[prefix_affinity]`): model servers reuse work for
  prompts that start alike. A chat is keyed by the SHA-256 of its messages up
  to the first user message (at most `prefix_bytes`), which later turns repeat,
  and a completion by the start of its prompt.
  Rendezvous hashing gives every key its own node order, the same on all
  gateways, and moves only a departed node's keys. A node takes the request
  while it holds fewer than `max(load_factor × mean, min_inflight)` requests,
  so one popular prefix cannot overload a node.

### The dynamic node table

`PUT /admin/v1/nodes` on the admin listener replaces the whole table. A version
older than the current one is refused. One invalid node refuses the whole
table: URLs must be origin-only, without credentials, and may not point at
unspecified, multicast, link-local or cloud metadata addresses (checked again
at connect time, after DNS). Nodes that keep their id, address and model keep
their counters; a removed or `draining` node gets no new requests but finishes
those it has. Nodes from `[[pools]]` are always present. With
`node_table_file` the table is saved and restored after a restart.

### Usage and cost

For each caller the ledger counts requests, prompt and completion tokens, cost
and cache hits by model, for the current minute, day and month (UTC). Cost is
tokens times the serving target's `price`, kept in millionths. When a backend
reports no usage, tokens are estimated. With `[security.redis]`, counts are
added to Redis every second by a script that applies each numbered batch once,
so a lost reply does not double count; without Redis, or while it is
unreachable, a gateway reports its own counts and says so (`source: local`).

### Streaming

A streamed answer is a sequence of server-sent events. The gateway asks for a
final usage event (`stream_options.include_usage`) and hides it from clients
that did not ask. It waits for the first chunk before committing, so a backend
that dies early can still be replaced. It then reads the backend only as fast
as the client takes data, joining events that are already available into one
write (up to 64 KiB); `stream_coalesce_ms` optionally waits a few milliseconds
to join more. `[timeouts]` `first_byte_ms`, `idle_ms` and `total_ms` bound the
stream. When the client goes away the backend connection is closed, which makes
vLLM stop generating.

### Response cache

Off unless `[llm_cache]` is set. The key is a SHA-256 of the endpoint, caller,
authentication method, site, route, guard generation (it changes when the
policy is reloaded) and the whole body as a backend would get it. No request
text is stored, and one caller never gets another's answer. Only non-streamed,
non-stored requests are eligible, and by default only `temperature: 0` and
embeddings. Only complete 200 answers that passed output protection are kept.
`Cache-Control: no-cache` and `no-store` are honoured. Lookups happen after
authentication, quotas, WAF and input guard.

### Protection: what and how

Protection is the `llm` section of the security policy, attached per site or
route. Each finding type has a mode: `off`, `detect` (log), `redact` or
`block`. The built-in `llm` profile *detects* personal data, credentials and
injection in prompts and does not scan answers.

| Check | On | How |
| --- | --- | --- |
| Personal data, credentials, your patterns | input and output | regular expressions, confirmed by checksums or dates where the format has them |
| Injection heuristics | input | nine patterns (English, Chinese, Japanese, Korean), on the raw and the normalised text |
| Injection classifier | input | the local model (below) |
| Prompt Shields, harm categories | input, and output with `check_output` | Azure AI Content Safety |

Built-in detectors: email, phone, payment card, IBAN, national identifiers of
China, Hong Kong, Taiwan, Japan, Korea, Singapore, Malaysia, India, Thailand and
Indonesia, IP address (off by default), private keys, AWS, GitHub, OpenAI,
Anthropic, Slack, Google, Stripe and WaFi keys, JWTs, Azure storage keys and
SAS, connection-string passwords.

### Input inspection

```mermaid
flowchart TD
    A["request JSON"] --> B{"cannot be read as text, and a check redacts or blocks?"}
    B -- yes --> X["400"]
    B -- no --> C["walk every key and value: messages, tool calls, tools, any other field"]
    C --> D["detect and redact each text"]
    D --> J["scan joined texts: content parts, messages, whole transcript"]
    J --> E["decode one layer of base64 and hex that yields prose"]
    E --> F{"blocked?"}
    F -- yes --> X
    F -- no --> G["classifier, then Content Safety"]
    G --> OK["forward the redacted body"]
```

- Some content cannot be read as text: images, audio and files, pre-tokenised
  prompts and token-ID inputs, encrypted reasoning, and backend-specific fields
  that change the prompt (`chat_template_kwargs`, `guided_*`, `extra_body` and
  others). While every input check only detects (the built-in profile), it is
  passed on and recorded (`detect:uninspectable_prompt`,
  `detect:uninspectable_content_part`, `detect:uninspectable_request_field`),
  and the text beside it is still judged. Once any input check redacts or
  blocks (the classifier blocks unless its `mode` says otherwise), it is
  refused. Nesting is limited to 64 levels and a message to 64 parts in every
  mode.
- A secret split between parts or messages is found by scanning joined texts.
  What cannot be redacted in place there is blocked instead.
- One kind of finding is only recorded: one put together from two or more
  separate texts that are each nothing but a number (digits with spaces,
  hyphens, dots and a leading `+`, as a JSON number or a string of digits is).
  Numbers that stand apart add up to card and identity numbers by chance, so
  such a finding is reported as `detect:<kind>` and neither redacts nor blocks,
  whatever the detector's mode. A match inside one field or in unbroken text,
  and a join where any piece has other characters (a key, an IBAN, prose), is
  enforced as configured. The strings and numbers of a function call's
  arguments are each a text of their own; in a stream they are not also joined
  as the JSON they stand in.
- Embeddings and Responses requests are mapped onto the chat shape, checked,
  and redactions written back where they came from.
- **Normalisation** (`normalize.rs`) applies Unicode NFKC, removes invisible
  characters and stray combining marks, and folds look-alike letters to Latin,
  so that styled or disguised text is judged as plain text.

### Output inspection

A complete answer is checked choice by choice: message text, reasoning,
refusal and tool-call arguments. A blocked choice is withheld with
`finish_reason: content_filter`. An answer that cannot be parsed is a 502
(fail closed), as is a streamed request answered with neither an event stream
nor JSON. Log probabilities are removed, since they repeat the text.

Streamed answers cannot be checked as a whole, so the filter holds text back
until no detector could still match across the boundary.

```mermaid
stateDiagram-v2
    [*] --> Holding
    Holding --> Holding : new delta added to the pending text
    Holding --> Releasing : a safe cut point exists
    Releasing --> Holding : release up to the cut, redacted
    Holding --> Stopped : blocked finding, or unbroken run over 16 KiB
    Holding --> Stopped : event that cannot be inspected
    Holding --> Done : DONE, remaining text released
    Done --> Stopped : anything sent after DONE
    Stopped --> [*] : finish_reason content_filter
    Done --> [*]
```

- The last 60 bytes are always held, and release happens only at a
  delimiter, never inside a word, a detected span, a private-key header or a
  possible account number.
- Text is tracked per choice and per field, and also scanned across fields,
  choices and stream metadata, with fixed bounds on how much is tracked
  (exceeding one stops the stream). The scans across them may read up to a
  total that grows with the stream: 64 MiB, and 2 MiB with each event and
  8 KiB with each byte of text. Past it, and past a single scan's limits, a
  stream is stopped where a check redacts or blocks.
- With Content Safety on output, released text is analysed in windows of
  `output_window_chars` before it is sent.
- A streamed Responses request is refused when output is protected, because the
  filter reads completion chunks only.

### The injection classifier: serving

The model is
[protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2),
run inside the gateway process. Optionally a second model, fine-tuned for
instructions hidden in documents and tool output (`tool_model_dir`), judges
tool and function results. Its files are checked against pinned SHA-256
digests. The first model judges everything else: every message whatever its
role, tool definitions, other request fields, and the joined conversation.
With `latin_only` (the default), only Latin-script content is scored.

```mermaid
flowchart TD
    A["text"] --> B["normalise, collapse whitespace"]
    B --> C{"latin_only and mostly another script?"}
    C -- "little or no Latin content" --> S["skipped"]
    C -- otherwise --> D{"verdict cached?"}
    D -- yes --> V["score"]
    D -- no --> E["tokenise, check size budget"]
    E -- "over budget" --> T["truncated"]
    E --> F{"client over its share?"}
    F -- yes --> TH["throttled"]
    F -- no --> G{"queue would exceed timeout_ms?"}
    G -- yes --> O["no verdict"]
    G -- no --> H["shared queue, round robin by client, batched"]
    H --> V
    H -- "deadline passed" --> O
```

| Verdict | `block` mode | `detect` mode |
| --- | --- | --- |
| score at or above `threshold` | 400 | recorded |
| truncated | 400 | recorded |
| throttled (the caller's own excess) | 429 | recorded |
| no verdict, `fail_open = true` | passes, recorded | passes, recorded |
| no verdict, `fail_open = false` | 503 | 503 |

- **Budget.** The texts of one request (each message, tool definition and other
  field) share `max_windows × 512` model tokens (2,048 by default; verdicts
  already cached cost nothing), and a request may have at most 256 texts.
  Parameters that hold only numbers are not texts. Text over the budget is
  *truncated*: the unread part could hide an injection. So is a request whose
  texts would take more than 85% of `timeout_ms` to score, once the speed has
  been measured.
- **Joined texts.** All the user turns, the whole transcript, the documents and
  a message's parts joined with spaces are judged only where their texts meet
  (1,024 bytes either side, in pieces of at most 1,800 bytes), since each text
  is judged on its own already. A payload split across texts is read there. The
  pieces have a budget of their own, four times the texts', so they take nothing
  from it: a conversation judged turn by turn does not use up the texts' budget
  as it grows.
- **Cache.** 4,096 recent verdicts by text digest, so a conversation's history
  is not scored again.
- **Batching.** Queued texts share one pass through the weights, up to
  `max_batch` texts and 2,048 tokens. `max_concurrency` threads of the compute
  pool are reserved for the classifier.
- **Fairness.** A caller may always queue `client_floor_windows`; beyond that,
  while others wait, at most an equal share. Its excess is never let through by
  `fail_open`, so one flooding caller cannot push others' prompts past the
  timeout unchecked.
- **Overload.** A text whose expected wait (queued work times the measured
  time per window) exceeds `timeout_ms` gets no verdict at once.

### The classifier: inference

`wafi-classifier` is pure Rust: no Python, PyTorch or ONNX runtime.

```mermaid
flowchart LR
    T["text"] --> N["SentencePiece normalisation"]
    N --> U["Unigram Viterbi search, double-array trie"]
    U --> W["windows of 510 tokens, 64 overlap, plus CLS and SEP"]
    W --> EM["embeddings, read from the mapped file"]
    EM --> L["12 encoder layers with relative-position attention"]
    L --> P["pooler and classifier, softmax"]
    P --> M["highest window probability"]
```

- The **tokenizer** reproduces Hugging Face's token ids. The Viterbi search
  picks the vocabulary pieces with the highest total score. Unsupported
  `tokenizer.json` components are refused at load. Input far larger than the
  budget is rejected before normalisation, so it cannot exhaust CPU or memory.
- The **model** is DeBERTa-v2: attention scores include terms for the distance
  between tokens. The distance projections are computed once at load, only the
  distances a sequence uses are multiplied, and the last layer computes only
  the classification row.
- **Weights** are packed into panels at load, in `f16` by default (f32
  arithmetic), or `f32`, `bf16`, `int8`.
- **Kernels** exist for x86-64-v4 (AVX-512), x86-64-v3 (AVX2), NEON and
  portable code, plus AMX, AVX-512 BF16/VNNI and Arm BF16/I8MM for reduced
  precision. The gateway times the candidates on the actual CPU and keeps the
  fastest rather than trusting the feature list.
- Weights files are read with an own, strict safetensors reader.

`bf16` and `int8` change some verdicts close to the threshold and are opt-in.
Measured differences are listed in [the manual](../gateway.md#llm-protection).

## Configuration

`gateway.toml`:

| Key | Default | Meaning |
| --- | --- | --- |
| `[[pools]]` `name`, `backends` | none | static backends |
| `[[providers]]` `name`, `base_url`, `auth`, `headers` | none | external endpoints |
| `[[models]]` `name`, `strategy`, `targets` (`pool` or `provider`, `model`, `weight`, `price`) | pools by name | public models |
| `backend_api_key_file` | none | bearer key sent to pool nodes |
| `node_table_file` | none | saved node table |
| `max_concurrent_requests` | 2048 | all callers together |
| `max_attempts` | 3 | backends tried per request |
| `max_retry_after_secs` | 60 (0: ignored) | longest `Retry-After` honoured |
| `[pool_health_check]` `path`, `interval_ms`, `timeout_ms`, `fails`, `passes` | off (`/health`, 5000, 2000, 3, 2) | probe pool nodes |
| `stream_coalesce_ms` | 0 (at most 100) | stream write window |
| `[request_limits]` | 16384 output tokens, `n` 4, 2048 messages, 20 logprobs, 8 stops | request bounds |
| `[load_aware_routing] interval_ms` | off (1000) | scrape node load |
| `[prefix_affinity]` `prefix_bytes`, `load_factor`, `min_inflight` | off (4096, 1.25, 8) | keep a prefix on a node |
| `[llm_cache]` `max_bytes`, `max_entry_bytes`, `ttl_secs`, `endpoints`, `nondeterministic` | off (256 MiB, 64 KiB, 3600, all four, false) | response cache |

Security policy (`[defaults.llm]`, or a site's or route's): `input` and
`output` (`pii`, `secrets`; `injection` on input), `pii_types`, `patterns`,
`content_safety` (`endpoint`, `auth`, `prompt_shields`, `harm`,
`harm_threshold` 4, `check_output` false, `output_window_chars` 500,
`fail_open` true, `timeout_ms` 3000), and `injection_model`:

| `injection_model` key | Default |
| --- | --- |
| `model_dir`, `tool_model_dir` | required, off |
| `mode` | `block` |
| `threshold` | 0.5 |
| `latin_only` | true |
| `threads`, `max_concurrency`, `max_batch` | 2, 2, 8 |
| `precision` | `f16` |
| `timeout_ms`, `fail_open` | 3000, true |
| `max_windows`, `client_floor_windows` | 4, 32 |

`wafi-gateway guard fetch-model` downloads the default model at a pinned
revision and verifies each file; `guard score` scores text from standard input.

## Observability

- **Metrics** (prefix `wafi_gateway_`): `requests_total{model,status,outcome}`,
  `request_duration_seconds`, `time_to_first_byte_seconds`,
  `tokens_total{model,kind}`, `cost_micros_total`, `inflight_requests`,
  `upstream_attempts_total{node,outcome}`, `node_inflight_requests`,
  `node_ready`, `node_healthy`, `node_probe_failures_total`,
  `node_table_version`, `node_waiting_requests`,
  `node_kv_cache_usage_permille`, `node_scrape_failures_total`,
  `prefix_affinity_total{result}`, `llm_cache_{hits,misses,evictions}_total`,
  `llm_cache_bytes`, `injection_model_seconds`,
  `injection_model_batch_size`, `injection_model_results_total{result}`,
  `rejected_total{reason}`, `security_decisions_total`.
- **Request log**: one record per request, written even when the client
  disconnects, with model, node, region, attempts, tokens, cost, cache state,
  stream flag, outcome and security findings.
- **Security audit log**: `llm_input` and `llm_output` events with the kinds
  of finding and the action, never the matched text.
- **Admin**: `GET` and `PUT /admin/v1/nodes`.

## Testing

| Where | What |
| --- | --- |
| `crates/wafi-llm/tests/it/` | guard invariants, positions where text can hide, unusual response shapes, stream processing under any chunking, quotas and request bounds, node table, encoded prompts |
| unit tests in `crates/wafi-llm/src/` | routing, node choice, cache, usage, classifier queue |
| `crates/wafi-gateway/tests/it/llm_*.rs`, `usage.rs` | end to end through the gateway |
| `crates/wafi-classifier/tests/it/` | probabilities against PyTorch, token ids against Hugging Face (both need the model files), kernels against portable code, hostile safetensors and prompts |
| `fuzz/fuzz_targets/llm_guard_request.rs`, `llm_stream.rs` | fuzzing of the guard's request walk and the stream filter: a blocked or redacted pattern never gets through |
| `fuzz/fuzz_targets/tokenizer.rs`, `safetensors.rs`, `diff_tokenizer.rs` | fuzzing of the tokenizer and weights reader |
| `crates/wafi-classifier/examples/` | kernel, batch, latency and load benchmarks |
| `scripts/eval/llm/` | detection quality on public prompt sets and gateway load |

Results: [component results](../performance/component-results.md) and
[evaluation](../benchmarks/evaluation.md).

## Industry comparison

"Yes" for another product means it documents the feature; details and editions
vary and change quickly.

| Capability | Industry | WaFi |
| --- | --- | --- |
| API surface | LiteLLM, Portkey and Kong AI Gateway translate many providers' APIs, including Anthropic and Bedrock | OpenAI and Azure OpenAI shapes only, no translation |
| Keys and quotas | LiteLLM virtual keys with budgets; Azure API Management token limits; shared counters are common | requests and tokens per minute per caller, shared through Redis; concurrency per gateway; no budgets |
| Fallback | retries and fallbacks with cooldowns; honouring `Retry-After`; health checks | passive circuit and failover before the first byte |
| Load balancing for own model servers | Gateway API Inference Extension (Envoy AI Gateway, llm-d) picks by queue, KV cache and prefix | two choices by queue and KV cache, prefix affinity with a load bound |
| Caching | exact everywhere; semantic (by embedding similarity) in LiteLLM, Kong, Portkey, Azure API Management | exact only, per process, non-streamed |
| Guardrails | external services or plugins (NeMo Guardrails, LLM Guard, Lakera Guard, Llama Guard, Azure Content Safety) | built in: detectors, heuristics, local classifier; Azure Content Safety optional |
| Streamed output filtering | varies: Azure OpenAI offers buffered or asynchronous content filtering | holdback filter across chunk and field boundaries |
| Classifier runtime | ONNX Runtime or PyTorch, often a separate service | in process, own kernels |
| Logging and analytics | prompt and response logs, dashboards, many exporters | metadata only, Prometheus and logs |

## Not done yet and known limitations

Decided against, or waiting for a user to need it:

- Anthropic `/v1/messages`, Bedrock and Vertex authentication.
- Logging prompts and answers: it stores personal data.
- Caching streamed answers, and output filtering of streamed Responses.
- Non-Latin text is not scored by the classifier: the model is English-trained
  and unreliable on other scripts. `latin_only = false` scores it anyway.

Limitations:

- Quotas are in requests and tokens per minute and concurrent requests; there
  are no longer windows or spending budgets, and the concurrency limit is each
  gateway's.
- The token estimate is bytes divided by four, not a tokeniser.
- A long conversation the classifier has not seen (after a restart, or on
  another gateway) is refused where the classifier blocks. Raising the budget
  would not help: on an 8-vCPU Xeon 8370C with the default two threads, 2,000
  words cost 6-11 CPU-seconds (3-6 s of wall time), 8,000 words 30-45 (16-23 s)
  and 32,000 words 115 (59 s), against a `timeout_ms` of 3 s.
- The scan for secrets split across fields follows each detector's partial
  matches from the end of one text into the others, and has the detector confirm
  what completes. Up to four pieces (five among five texts or fewer) are found
  in any order where they lie within 64 texts of each other; pieces in
  neighbouring texts, in order or backwards, however many. Of a long run of
  texts that are each only a number (token IDs), the 64 at either end are read.
  Text that keeps many partial matches alive uses up the scan's allowance (16
  MiB for a request or response; for a stream 64 MiB, 2 MiB an event and 8 KiB a
  byte of text, which also pays for what each scan reads of the texts it holds):
  where a personal-data or credential check (or a pattern) redacts or blocks,
  such a request is refused (`cross_segment_scan_limit_exceeded`); where all of
  them only detect, it passes with the finding recorded; with none nothing is
  scanned.
- A circuit stays open for a fixed time; it does not half-open with a trial
  request.
- The cache is per process and does not notice a backend change behind a model
  name before `ttl_secs`.
- An input check that redacts or blocks refuses images, audio, files and
  several vLLM request fields. Vision models and vLLM's guided decoding need
  every input check at `detect` or `off` on that route.
- Classifier recall on instructions hidden in documents is limited with the
  default model (see the evaluation), and the fine-tuned model's weights are
  not public.
- With the classifier in `block` mode, prompts of more than about a thousand
  tokens can be refused. For long prompts raise `max_windows`, and `timeout_ms`
  with it (see *Budget*).
