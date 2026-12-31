#!/usr/bin/env bash
# Run all systematic security-invariant, adversarial-matrix, and wire-fuzz
# test suites across the WaFi workspace in one command.
#
# Usage:
#   ./scripts/security-audit-tests.sh
#   WAFI_TEST_DATA=~/wafi-work/testdata ./scripts/security-audit-tests.sh --with-ext
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WITH_EXT=0
if [[ "${1:-}" == "--with-ext" ]]; then
    WITH_EXT=1
fi

echo "==> [1/12] wafi-common: tar/PAX, Unicode/IDNA, S3-FIFO LRU, YAML/regex/codecs invariants"
cargo test -p wafi-common --test security_invariants --test limits

echo "==> [2/12] wafi-auth: auth/strip_credentials differential, lockout, SSRF/config invariants, hostile JWTs and introspection, keys file, console sign-in"
cargo test -p wafi-auth --test security_invariants --test oauth_tokens --test credentials --test admin_signin --test module

echo "==> [3/12] wafi-inspect: IR body-processor salvage (#126), NDJSON/XML/multipart/JSON budgets & decoding"
cargo test -p wafi-inspect --test ir --test graphql_lexer

echo "==> [4/12] wafi-modsec: chain symmetry, audit redaction, persistent TTL/overflow, RFC 9110 CT, WAFFLED salvage, hostile bodies"
cargo test -p wafi-modsec --test security_invariants --test audit_log --test crs_request_bodies --test hostile_bodies --test persistent_collections --test wafi_extensions --test audit_response_redaction

echo "==> [5/12] wafi-http-types: RFC 3986 URI/authority/port/scheme and HeaderName differential invariants"
cargo test -p wafi-http-types --test uri_differential --test header_diff --test msg_differential

echo "==> [6/12] wafi-http: H1/H2/H3 server+client smuggling, cross-version parity, floods, wire fuzzing, router traversal"
cargo test -p wafi-http --test h1_security --test h2_server_security --test h2_client --test h3_server --test cross_version --test router_security --test client --test h2_data_queues --test router_catch_all --test h1_response_framing --test h3_response_framing

echo "==> [7/12] wafi-core: decompression/polyglot, CRS/CT agreement, SSRF, SQL lexer, X.509 fuzz, origin, parser limits"
cargo test -p wafi-core --test security_invariants --test dns_validation --test json_limits --test mmdb_crafted --test redis_limits --test schema_recursion --test operational_hardening --test api_security --test mysql_policy --test http_redirect --test zstd_frames --test api_auth_schemes --test postgres_policy --test redis_policy --test api_contract_responses

echo "==> [8/12] wafi-classifier: crafted safetensors & tokenizer resource-bound invariants"
cargo test -p wafi-classifier --test safetensors_crafted --test tokenizer_limits

echo "==> [9/12] wafi-llm: Unicode/SSE/schema/streaming/combinatorial cross-surface split discovery, request bounds, quotas, stream processor"
cargo test -p wafi-llm --test guard_invariants --test request_limits --test sse_stream --test request_guard_positions --test response_guard_shapes --test node_table

echo "==> [10/12] wafi-wasm: WASM plugin sandbox isolation & resource limits"
cargo test -p wafi-wasm --test plugins

echo "==> [11/12] wafi-semantic, wafi-grammar: no silent clean, FP guards that cannot drop an attack, linear lexers, response leaks (timing bounds need an optimised build)"
cargo test --profile gate -p wafi-semantic --test budget_and_exemption_invariants --test robustness --test linearity --test response --test declarative
cargo test --profile gate -p wafi-grammar --test engine

echo "==> [12/12] wafi-gateway: end-to-end edge, auth, CRS updater, LLM guard & security integration"
cargo test -p wafi-gateway --test security --test scopes --test edge_security --test admin_auth --test upstream_auth --test crs_update --test llm_guard --test api_response_inspection --test grpc_framing --test admin_contract --test websocket_hostile --test h2_response_framing --test admin_xdp_feeds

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
