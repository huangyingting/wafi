#!/usr/bin/env bash
# E9 and E10 (docs/benchmarks/evaluation.md): third-party attack data and public CVE
# proof-of-concept requests through each WAF (attackset.py builds the sets
# and replays them). Sets:
#   payloads  PayloadsAllTheThings and SecLists payloads (MIT, pinned by
#             commit and SHA-256), PER_CLASS (300) a class, seeded, each in a
#             query argument, a form field, a JSON member and a header (XXE
#             as an XML body);
#   csic      the CSIC 2010 HTTP dataset, SAMPLE (3,000) benign and as many
#             anomalous requests, seeded;
#   cve       35 request-level PoCs of 23 high-impact web CVEs and 6 benign
#             look-alikes;
#   httpparams  E16: HttpParamsDataset (MIT), every one of its 31,067
#             labelled parameter values as a query argument.
# The files are fetched at run time into $DATA (~/wafi-work/testdata/evalx),
# never into this repository. Judged by status: 403 blocked; 400, 405, 413,
# 414, 431 refused before or by the protocol layer; anything else passed.
# JSON lines (attackset.py summarize) in $OUT/datasets.jsonl; every
# request's status in $OUT/datasets/<engine>-<set>.jsonl. SET_LINES=n sends
# n requests of each set, spread over it (env.sh sample_lines).
#
# NEW_CONN=1 opens a connection for every request (else each of the
# sender's CONC workers keeps one); its files and rows are named
# <engine>-newconn.
#
#   [OUT=dir] [SETS="payloads csic cve httpparams"] datasets.sh <engine>...
#   e.g. datasets.sh wafi-waf nginx-waf caddy-waf envoy-waf wafi-pl4 nginx-pl4
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
for engine in "$@"; do validate_name "$engine" engine; done
DATA=${DATA:-$HOME/wafi-work/testdata/evalx}
read -r -a SETS <<< "${SETS:-payloads csic cve httpparams}"
PER_CLASS=${PER_CLASS:-300} SAMPLE=${SAMPLE:-3000} SEED=${SEED:-7} CONC=${CONC:-32}
validate_uint "$PER_CLASS" PER_CLASS; validate_uint "$SAMPLE" SAMPLE; validate_uint "$CONC" CONC
SEND_FLAGS= SUFFIX=
[ "${NEW_CONN:-}" != 1 ] || SEND_FLAGS=--new-conn SUFFIX=-newconn
mkdir -p "$OUT/datasets"
python3 -I "$EVAL/lib/attackset.py" fetch "$DATA" || exit 1
for set in "${SETS[@]}"; do
  case $set in
    payloads) python3 -I "$EVAL/lib/attackset.py" build payloads "$DATA" "$OUT/datasets/set-payloads.jsonl" --per-class "$PER_CLASS" --seed "$SEED" ;;
    csic) python3 -I "$EVAL/lib/attackset.py" build csic "$DATA" "$OUT/datasets/set-csic.jsonl" --sample "$SAMPLE" --seed "$SEED" ;;
    cve) python3 -I "$EVAL/lib/attackset.py" build cve "$OUT/datasets/set-cve.jsonl" ;;
    httpparams) python3 -I "$EVAL/lib/attackset.py" build httpparams "$DATA" "$OUT/datasets/set-httpparams.jsonl" ;;
    *) echo "unknown set: $set" >&2; exit 2 ;;
  esac || exit 1
  sample_lines "$OUT/datasets/set-$set.jsonl"
done
rig_ready
[[ " $* " == *"-rec "* ]] && { make_rec_variants || exit 1; }
[[ " $* " == *" wafi-default "* ]] && { make_default_variant || exit 1; }
ssh -n "$CLIENT" 'mkdir -p ~/eval/sets'
scp -q "$EVAL/lib/attackset.py" "${CLIENT}:eval/"
for set in "${SETS[@]}"; do scp -q "$OUT/datasets/set-$set.jsonl" "${CLIENT}:eval/sets/"; done
for engine in "$@"; do
  use_proxy "$engine"
  for set in "${SETS[@]}"; do
    start=$(date +%s.%N)
    ssh -n "$CLIENT" "python3 -I eval/attackset.py send eval/sets/set-$set.jsonl $TARGET:443 eval/sets/out.jsonl --conc $CONC $SEND_FLAGS" \
      || echo "send failed: $engine $set" >&2
    scp -q "${CLIENT}:eval/sets/out.jsonl" "$OUT/datasets/$engine$SUFFIX-$set.jsonl"
    secs=$(echo "$(date +%s.%N) - $start" | bc)
    python3 -I "$EVAL/lib/attackset.py" summarize "$OUT/datasets/set-$set.jsonl" "$OUT/datasets/$engine$SUFFIX-$set.jsonl" "$engine$SUFFIX" \
      | jq -c --argjson s "$secs" '. + {seconds: $s}' >> "$OUT/datasets.jsonl"
    printf '%s %s: %d requests in %.0f s\n' "$engine$SUFFIX" "$set" "$(wc -l < "$OUT/datasets/$engine$SUFFIX-$set.jsonl")" "$secs"
  done
done
