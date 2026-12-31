#!/usr/bin/env bash
# Run all systematic security-invariant, adversarial-matrix, and wire-fuzz
# test suites across the WaFi workspace in one command.
#
# Usage:
#   ./scripts/security-audit-tests.sh
#   WAFI_TEST_DATA=~/wafi-work/testdata ./scripts/security-audit-tests.sh --with-ext
#
# Needs cargo-nextest (docs/development/testing.md, "Running tests").
set -euo pipefail

# The tests of the named files of a crate's tests/it/ (modules of its one
# test binary), with cargo-nextest; nextest arguments go first:
#   files [--cargo-profile=gate] <crate> <file>...
files() {
    local args=()
    while [[ "$1" == -* ]]; do args+=("$1"); shift; done
    local crate=$1; shift
    local names; names=$(IFS='|'; echo "$*")
    cargo nextest run "${args[@]}" -p "$crate" -E "binary(it) & test(/^($names)::/)"
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WITH_EXT=0
if [[ "${1:-}" == "--with-ext" ]]; then
    WITH_EXT=1
fi

echo "==> [1/12] wafi-common: tar/PAX, Unicode/IDNA, S3-FIFO LRU, YAML/regex/codecs invariants"
files wafi-common security_invariants limits

echo "==> [2/12] wafi-auth: auth/strip_credentials differential, lockout, SSRF/config invariants, hostile JWTs and introspection, keys file, console sign-in"
files wafi-auth security_invariants oauth_tokens credentials admin_signin
cargo nextest run -p wafi-auth -E 'binary(module)'

echo "==> [3/12] wafi-inspect: IR body-processor salvage (#126), NDJSON/XML/multipart/JSON budgets & decoding"
files wafi-inspect ir graphql_lexer

echo "==> [4/12] wafi-modsec: chain symmetry, audit redaction, persistent TTL/overflow, RFC 9110 CT, WAFFLED salvage, hostile bodies"
files wafi-modsec security_invariants audit_log crs_request_bodies hostile_bodies persistent_collections wafi_extensions audit_response_redaction

echo "==> [5/12] wafi-http-types: RFC 3986 URI/authority/port/scheme and HeaderName differential invariants"
files wafi-http-types uri_differential header_diff msg_differential

echo "==> [6/12] wafi-http: H1/H2/H3 server+client smuggling, cross-version parity, floods, wire fuzzing, router traversal"
files wafi-http h1_security h2_server_security h2_client h3_server cross_version router_security client h2_data_queues router_catch_all h1_response_framing h3_response_framing

echo "==> [7/12] wafi-core: decompression/polyglot, CRS/CT agreement, SSRF, SQL lexer, X.509 fuzz, origin, parser limits"
files wafi-core security_invariants dns_validation json_limits mmdb_crafted redis_limits schema_recursion operational_hardening api_security mysql_policy http_redirect zstd_frames api_auth_schemes postgres_policy redis_policy api_contract_responses

echo "==> [8/12] wafi-classifier: crafted safetensors & tokenizer resource-bound invariants"
files wafi-classifier safetensors_crafted tokenizer_limits

echo "==> [9/12] wafi-llm: Unicode/SSE/schema/streaming/combinatorial cross-surface split discovery, request bounds, quotas, stream processor"
files wafi-llm guard_invariants request_limits sse_stream request_guard_positions response_guard_shapes node_table

echo "==> [10/12] wafi-wasm: WASM plugin sandbox isolation & resource limits"
cargo nextest run -p wafi-wasm -E 'binary(plugins)'

echo "==> [11/12] wafi-semantic, wafi-grammar: no silent clean, FP guards that cannot drop an attack, linear lexers, response leaks (timing bounds need an optimised build)"
files --cargo-profile=gate wafi-semantic budget_and_exemption_invariants robustness linearity response declarative
cargo nextest run --cargo-profile gate -p wafi-grammar -E 'binary(engine)'

echo "==> [12/12] wafi-gateway: end-to-end edge, auth, CRS updater, LLM guard & security integration"
files wafi-gateway security scopes edge_security admin_auth upstream_auth crs_update llm_guard api_response_inspection grpc_framing admin_contract websocket_hostile h2_response_framing admin_xdp_feeds

if [[ "$WITH_EXT" == "1" ]]; then
    if [[ -z "${WAFI_TEST_DATA:-}" ]]; then
        echo "ERROR: --with-ext requires WAFI_TEST_DATA to point to fetched testdata (see scripts/test/testdata/fetch.sh)" >&2
        exit 1
    fi
    echo "==> [EXT 1/4] wafi-common external conformance (IDNA/WPT/YAML/Test262)"
    cargo test --profile gate -p wafi-common --test 'ext_*'
    echo "==> [EXT 2/4] wafi-core external conformance (JSONTestSuite/MaxMind/protocols)"
    cargo test --profile gate -p wafi-core --test 'ext_*'
    echo "==> [EXT 3/4] wafi-classifier external conformance (safetensors)"
    cargo test --profile gate -p wafi-classifier --test 'ext_*'
    echo "==> [EXT 4/4] wafi-modsec upstream ModSecurity / libinjection / digest regression suites"
    cargo test --profile gate -p wafi-modsec --test 'ext_*'
fi

echo "ALL SECURITY AUDIT TEST SUITES PASSED."
