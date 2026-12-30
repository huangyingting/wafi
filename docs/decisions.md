# Decisions

Decisions that shape the project, dated, with who made them (the owner, or
us with the owner's standing permission to decide) and why. Newest last
within each area. Technical detail lives in the linked documents.

## Product and scope

| Date | Decision | By | Why |
| --- | --- | --- | --- |
| 2026-12-22 | Fleet: open-source LLMs on vLLM on Azure Spot GPU VMs across Asian regions, behind a fixed gateway VM that routes, keeps statistics and restarts evicted VMs. A self-built Rust gateway, not LiteLLM or Bifrost; statistics to ClickHouse and Prometheus/Grafana. | owner | Spot-aware draining, load-aware routing and owning the statistics don't fit off-the-shelf gateways (README.md). |
| 2026-12-22 | Azure actions on the GPU VMs go through a per-tenant actuator (an Azure Function with that tenant's managed identity). | owner | Some tenants allow no app registrations; managed identities are bound to their tenant. |
| 2026-12-23 | The gateway is split into `wafi-core` and modules (`wafi-auth`, `wafi-llm`, `wafi-wasm`), shipped as `wafi-gateway` (all) and `wafi-edge` (no LLM). Auth runs before the WAF on authenticated sites, so unauthenticated probes on LLM sites get 401, not 403. | owner | A reverse proxy + WAF others can reuse, with LLM and auth as add-ons (docs/extensions.md). |
| 2026-12-24 | The product is **WaFi** (repository `huangyingting/wafi`); a self-hosted edge in the manner of Cloudflare: reverse proxy, WAF, XDP firewall ("judge at L7, enforce at the lowest layer"), epic #62. Deployed Azure resources keep their `fleet-*` names. | owner | The gateway grew into the product. |
| 2026-12-28 | The repository is **private**; findings go into `docs/` in full. | owner | Every report and lesson belongs in the repository. |
| 2026-12-30 | One switch for every protection: `mode = "off" \| "detect" \| "block"` (`wafi_core::mode::Mode`) for `[waf]`, a site's `waf`, `[sites.api]` and each of its parts (BOLA, sensitive data, which adds `redact`, GraphQL, gRPC, `policy` overrides), in place of `enforce`, BOLA's `enabled`, sensitive data's `action` (`log`) and the policy's `ignore`. No backward compatibility for this release: the old keys are refused at load (`deny_unknown_fields`), not translated. | owner | One concept for operators and reviewers; the release comes before users depend on the old names (docs/gateway.md). |
| 2026-12-30 | One home for a site's protection settings: API protection moves from gateway.toml (`[sites.api]` on a `[[sites]]` entry) into the security policy as `[sites."<host>".api]`, beside WAF tuning and deep inspection, hot-reloaded with it (a site's state kept while its `api` and files are unchanged); the policy's per-route `schemas` (JSON Schema request bodies) are removed, the API contract covering them (`[[...api.endpoints]]` `request_body_schema`, OpenAPI request bodies). No compatibility: the old keys are refused. | owner | Two mechanisms for one check, and protection split between a reload-time file and a hot-reloaded one, were unclear boundaries (docs/gateway.md, **APIs**). |

## Owning the code

| Date | Decision | By | Why |
| --- | --- | --- | --- |
| 2026-12-25 | Third-party crates on the hot or untrusted-input path are replaced with in-house code that must be conformant, safe and faster in every measured case, on the portable path too and on every CPU family (AGENTS.md §2). | owner | Own the request path. |
| 2026-12-25 | CPU instructions per CPU family, chosen at run time with a portable fallback (`WAFI_SIMD=portable`); algorithm and data layout first; where a crate wins without SIMD, read its source and find out why. | owner | AGENTS.md §2, optimisation policy (#95). |
| 2026-12-25 | Benchmark against the fastest implementation of each class (nginx, simdjson, Hyperscan, llama.cpp/ggml, simdutf, hiredis, quick_cache…), not only the crate replaced. | owner | Best in class is the goal (AGENTS.md §2.3). |
| 2026-12-25 | Classifier precision: f16 by default (identical verdicts); bf16 and int8 opt-in; bf16x3 safe to use by default where a matrix engine makes it pay. | us, owner approved | bf16 activations flip 1–3 of 779 verdicts, int8 about 40 (#98, docs/gateway.md). |
| 2026-12-26 | Replacement list: serde_json in wafi-llm, sha2, dashmap, futures-util, arc-swap, http types, ipnet, memchr. | owner | Request-path ownership. |
| 2026-12-27 | Not replaced: `regex` (best in class, weeks of work, WAF risk); `toml` and `anyhow` dropped (start-up and error paths only). Kept: rustls/aws-lc, quinn/h3, tokio, wasmtime, aya, mimalloc, compression crates. | owner | AGENTS.md §2: hot or untrusted path only. |
| 2026-12-29 | The rule for third-party crates (#137): replace one only when it is on the request path or reads untrusted input, we can do measurably better (memory safety, speed in every measured case, or control the WAF needs), and conformance can be proven (suite or differential tests, fuzzing). Never replaced: cryptography, the async runtime, QUIC, the Wasm sandbox, kernel interfaces. `regex` is kept for good. **Exception:** a replacement made for memory safety (C or unsafe code on untrusted input) may be kept while slower than the crate, if its path is cold in real traffic and the slowdown is measured, bounded and recorded here. | owner | Owning code is not a goal in itself; the zstd decoder (libzstd on attacker-controlled bodies) is the first case. |
| 2026-12-29 | **libzstd decodes zstd request bodies again**; `wafi_common::zstd` stays in the repository (conformance and differential tests, fuzzing) but the gateway does not use it. The memory-safety exception of the row above is withdrawn: no slower replacement is kept. A mature, widely deployed and continuously fuzzed C library (libzstd: OSS-Fuzz, the Linux kernel, browsers) is not replaced for being C; ours would come back only if faster in every measured case. | owner | Ours was 1.3–2.1× slower on bodies of 16 KiB and up (docs/component-results.md); libzstd gives the bounds the WAF needs (window cap, output read in bounded chunks). |
| 2026-12-29 | Gateway releases are built with **PGO** by default (scripts/package-gateway.sh, `PGO=0` to skip); BOLT opt-in. Only measured gains are merged, and CPU-specific code keeps a portable fallback chosen at run time. | owner, us | PGO: 8–27% less CPU a request on Intel, AMD Zen 4 and Arm Cobalt 100, identical verdicts, no change of instruction set (docs/performance-tuning.md §27). |
| 2026-12-27 | **Port first, optimise later**: a replacement lands when correct (differential tests, fuzzing, gates), its slower cases recorded and tuned afterwards. | owner | Per-case tuning was holding the whole list back. |
| 2026-12-28 | Replace the `http`, `http-body` and `http-body-util` crates all at once with our own types (`wafi-http-types`, `wafi-http-body`, `wafi-http-body-util`, used under the old names; the two body crates were later folded into `wafi-http-types` as `body` and `body::util`, and code uses the own names), then test and fix; a request target's raw `"` `<` `>` are percent-encoded instead of refused (#135, #136). | owner | Control of the request path; one switch is faster than step by step. |
| 2026-12-28 | Replace `h3`/`h3-quinn` with our own HTTP/3 (frames, QPACK, server driver); keep `quinn` for QUIC. Supersedes the 2026-12-27 row's "quinn/h3". | owner | `h3` is 0.0.x and caused most h3spec failures (18 → 1 after). |
| 2026-12-28 | HTTP/1.1, /2 and /3 share one model, one set of semantic rules, one limits struct and one error taxonomy; only the wire differs (docs/http-architecture.md). Final crates: `wafi-http-types` (model and body traits) and `wafi-http` (codecs, drivers, router). | owner, design by us | Coherence; smuggling comes from parsers disagreeing. |
| 2026-12-28 | Replace `instant-acme` with our own ACME client (RFC 8555, `acme_client.rs`), reading its stored account files unchanged; it was the last crate pulling `http`/`http-body` into production builds. | owner | No third-party HTTP types left on production paths. |
| 2026-12-28 | Not done: translating nginx's C to Rust; borrow its acceptance rules and techniques instead. | us, owner agreed | Our parsers exist, are fuzzed and lead nginx on the rig. |
| 2026-12-27 | **Generality** is a requirement: an optimisation must hold for every valid input, configuration, rule set and CPU (AGENTS.md §2). | owner | Optimisations fitted to one rule set's shape break when the rules change. |

## The WAF

| Date | Decision | By | Why |
| --- | --- | --- | --- |
| 2026-12-26 | `block` with no `SecDefaultAction` **denies** (v3 and Coraza pass). | owner | A rule that says block should block. |
| 2026-12-26 | Compatibility rule: a loss of detection against ModSecurity v3 is never accepted; a stricter (fail-closed) deviation is accepted only when recorded in the `.known` ratchet with its reason (docs/waf-feature-parity.md). | owner | Two machines editing Content-Type handling broke v3 suite cases four times. |
| 2026-12-26 | CI gates on the ModSecurity v3 suites and the CRS corpus (jobs `waf-modsecurity-suites`, `waf-conformance`). | owner | Suite results had changed unseen on a machine without the test data. |
| 2026-12-26 | Build a Hyperscan-style multi-literal matcher for the WAF hot path (#91, #108). | owner | The full CRS was 50–80% of gateway CPU. |
| 2026-12-28 | Bodies of a type no processor takes stay parsed into ARGS by default (fail-closed); `SecRequestBodyUnknownArgs Off` gives v3's behaviour per rule set. | us | Keeps the hardening, lets API sites that allow `text/plain` avoid its false positives (docs/evaluation.md, E11). |
| 2026-12-28 | Per-site WAF tuning runs as engine presets, prepared per site (no dependence on CRS file names). | us | Generality; replaced an interim fix that placed tuning after `REQUEST-901-*`. |
| 2026-12-29 | `wafi-inspect/src/decode.rs::zip()` stays a small, strict, bounded standard ZIP extractor (~300 lines, `O(N)` CPU, KB-scale memory) rather than emulating 7-Zip/Info-ZIP/OpenJDK/Go/Python quirks on polyglot archives; if `wafi-inspect::ir` is wired to live traffic later, structurally ambiguous/malformed ZIPs are flagged/blocked fail-closed at the policy layer (#172). | owner | 52 review passes grew `decode.rs` from 670 to 17,703 lines (52.6 MiB peak cache) on code with zero live callers without converging; full multi-parser prototype archived at commit `8456822`, lessons in `docs/engineering-lessons.md` §4, review cost-benefit rule added to `AGENTS.md` §2. |
| 2026-12-30 | The gateway assembles the WAF's rules itself: built-in engine settings and semantic rules (`crates/wafi-core/waf/`), the LLM API's CRS settings generated for its sites alone, with `[waf] crs` (the CRS directory), `semantic` (default on) and `rules` (extra files, loaded last) in place of an ordered list of rule files. | owner | The load order (the body limit from the sites, tuning before CRS's initialization, semantic rules before REQUEST-949) is the gateway's to get right, not each operator's (docs/gateway.md, docs/security-model.md). |
| 2026-12-30 | **wafi-datasets** (github.com/huangyingting/wafi-datasets) is the only data for evaluation and testing; the earlier layout (`cleaned/`, the `semantic-eval` Dev/Holdout slices, the #143 cleaning scripts) is retired without backward compatibility (docs/evaluation.md). | owner | One reproducible, leakage-checked source of data, shared with the competitor benchmarks. |
| 2026-12-30 | wafi-datasets' `train` split is for model training (and diagnosing misses), never a baseline; baselines and threshold calibration use `val`; `locked_holdout` only at a release's final gate (docs/evaluation.md). | owner | Numbers on data a model trains on, or that tuning looks at, flatter it. |

## Infrastructure and cost

| Date | Decision | By | Why |
| --- | --- | --- | --- |
| 2026-12-22 | No NAT gateway: each test VM gets a public IP for outbound, with no inbound rules. | owner | Cost. |
| 2026-12-23 | Volumetric DDoS: no paid Azure DDoS IP Protection (~US$199/month) or Front Door; Azure's free infrastructure protection plus XDP and edge limits. The switch exists (`gateway.ddos_ip_protection`, `ddosIpProtection` in infra/gateway/main.bicep). | owner | Cost (docs/ddos-runbook.md). |
| 2026-12-23 | Governance constraints accepted as given: no SSH to the gateway VM (run-command), no storage account keys (Entra auth and user-delegation SAS), gateway VM kept deallocated except for tests. | subscription policy | docs/fleet-operations.md, docs/build-and-rigs.md. |
| 2026-12-24 | Test VMs for CPU work are created without asking (Spot, own resource group) and deleted when results are in. Other spending needs the owner. | owner | Testing on every CPU family is routine. |
| 2026-12-27 | Build and test VMs live in the development machine's VNet, reached by SSH on private addresses; the build VM starts on demand and deallocates after 20 idle minutes; every worker builds there (docs/build-and-rigs.md). | owner | Speed (13 min gates against 1–1.5 h) and cost. |
| 2026-12-27/28 | Deallocate a worker's VMs as soon as it finishes; rigs are a shared, leased pool used only while measuring. | owner | Cost; three VMs are not needed to write code. |
| 2026-12-28 | **No paid services**, even short tests (an Application Gateway WAF comparison at ~US$2–5 was declined). Free and self-hosted comparators only (open-appsec, SafeLine CE, public datasets). | owner | Cost. |
| 2026-12-28 (later) | One exception: an Azure Application Gateway WAF_v2 (DRS 2.1) test, about US$5–10, deleted right after (it cost about US$2 over 2.6 h). Front Door was not approved; any other paid service needs the owner's word. | owner | To see where Azure's own WAF stands (evaluation.md, "Azure Application Gateway WAF"). |
| 2026-12-28 | E8 (exploit outcomes against vulnerable applications) is not run. | owner | — |

## Working

| Date | Decision | By | Why |
| --- | --- | --- | --- |
| 2026-12-25 | Commit and push every verified unit to `security/hardening`; never force push, never push `main`. | owner | A second machine syncs from the branch. |
| 2026-12-28 | `security/hardening` merged into `main` (PR #99); all work continues on `main`, `security/hardening` frozen. | owner | Consolidate the code on one branch. |
| 2026-12-28 | The performance machine works on `main` and integrates: it reviews, gates and merges the other machines' pull requests. Other machines work on their own branches (e.g. `security/<topic>`) and send a pull request per verified unit with the gate results. | owner | One integrator on one branch. |
| 2026-12-29 | Both machines work on the security VM's branch `security/review` and push to it (fetch and rebase before every push, never force); the performance machine no longer integrates through pull requests to `main`. | owner | Chosen over keeping this machine on `main` as integrator. |
| 2026-12-28 | `AGENTS.md` holds general guidelines only; machine roles, workflow and test-machine state live in this log, `docs/` and each agent's own memory. | owner | AGENTS.md is shared by every machine. |
| 2026-12-25 | Results, test data and secrets in `~/wafi-work`; `/tmp` for build caches only. | owner | `/tmp` is wiped on reboot. |
| 2026-12-25 | Record lessons as they happen: GitHub issues (index #97) and `docs/`. | owner | The experience is a project asset. |
| 2026-12-25 → 27 | Parallel agents only on request, each with its own worktree, crates, build label and rig. | owner | Five agents in one tree interleaved hunks; concurrency pays only when work is disjoint. |
| 2026-12-27 | All performance work is this machine's; the other machine fixes security issues only. | owner | Division of work. |
| 2026-12-27 | Decide autonomously and report, except for destructive or outward-facing actions the standing rules cover. | owner | Momentum. |
