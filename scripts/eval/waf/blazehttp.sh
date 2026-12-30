#!/usr/bin/env bash
# E7 (docs/benchmarks/evaluation.md): BlazeHTTP (Chaitin, github.com/chaitin/blazehttp,
# v0.3.0, GPL-3.0), an external WAF efficacy tool: 33,877 recorded requests,
# 658 attacks (*.black) and 33,219 benign ones (*.white), replayed raw
# (Connection: close). Run as an external tool: the release and source are
# pinned by SHA-256 and kept under ~/wafi-work/tools, never in this
# repository.
#
# For each engine, at paranoia level 1 (<engine>-waf) and 4 (<engine>-pl4:
# CRS's default anomaly threshold, as BlazeHTTP's own "ModSecurity PARANOIA
# 4"), three runs, CONC (32) at a time:
#   official   the release binary as published. It finds the WAF's block
#              status from one probe request, whose target holds raw ", <
#              and > (RFC 9112/3986 do not allow them): an engine that
#              refuses such a target with 400 is then judged by 400.
#   block403   the pinned source with blazehttp-eval.patch (-block: the block
#              status given, here 403; BLAZE_STATUS: each sample's status
#              printed), with Host: bench.test (BlazeHTTP's default Host,
#              the target's IP, matches CRS 920350 on every request). The
#              headline numbers.
#   white      the benign samples alone, the engine's log read for the rules
#              behind each false positive (wafi: the gateway's "WAF match"
#              lines; nginx: ModSecurity's [id "..."] in its error log).
# JSON lines in $OUT/blazehttp.jsonl.
#
#   RIG=n [OUT=dir] [LEVELS="waf pl4"] blazehttp.sh <engine>...
#   e.g. blazehttp.sh wafi nginx caddy envoy; LEVELS="waf tuned" for E11
#   (tuned.sh makes the -tuned variants)
# BLAZE_SAMPLE=n: every run on the first n attack and n benign samples only
# (the official binary too, through -g), instead of all.
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
CONC=${CONC:-32}
validate_uint "$CONC" CONC
for engine in "$@"; do validate_name "$engine" engine; done
TOOLS=${BLAZE_TOOLS:-$HOME/wafi-work/tools/blazehttp}
RELEASE_SHA=b4bda6cbb452140f5f4343f37439304ea7619d0976592cf7997084d8bd412ece
SOURCE_SHA=9f3ad0abb7cd9bc8d9e3857b3b08fe16cf875478f3093f8238b06fed60c51acb
mkdir -p "$TOOLS"
fetch() { # url, file, sha256
  [ -f "$TOOLS/$2" ] || curl -fsSL "$1" -o "$TOOLS/$2"
  echo "$3  $TOOLS/$2" | sha256sum -c --quiet || { echo "checksum mismatch: $2" >&2; exit 1; }
}
fetch https://github.com/chaitin/blazehttp/releases/download/v0.3.0/blazehttp_0.3.0_linux_amd64.zip \
  blazehttp_0.3.0_linux_amd64.zip "$RELEASE_SHA"
fetch https://github.com/chaitin/blazehttp/archive/refs/tags/v0.3.0.tar.gz blazehttp-v0.3.0.tar.gz "$SOURCE_SHA"
if [ ! -x "$TOOLS/release/blazehttp" ]; then
  mkdir -p "$TOOLS/release" && unzip -o -q "$TOOLS/blazehttp_0.3.0_linux_amd64.zip" -d "$TOOLS/release"
fi
if [ ! -x "$TOOLS/blazehttp-eval" ] || [ "$EVAL/waf/blazehttp-eval.patch" -nt "$TOOLS/blazehttp-eval" ]; then
  src=$(mktemp -d)
  tar -xzf "$TOOLS/blazehttp-v0.3.0.tar.gz" -C "$src"
  (cd "$src/blazehttp-0.3.0" && patch -s -p1 < "$EVAL/waf/blazehttp-eval.patch" \
    && CGO_ENABLED=0 go build -o "$TOOLS/blazehttp-eval" ./cmd/blazehttp) || { rm -rf "$src"; exit 1; }
  rm -rf "$src"
fi
rig_up
ssh -n "$CLIENT" 'rm -rf ~/blaze && mkdir -p ~/blaze'
scp -q "$TOOLS/release/blazehttp" "${CLIENT}:blaze/blazehttp-official"
scp -q "$TOOLS/blazehttp-eval" "${CLIENT}:blaze/blazehttp-eval"
# The benign samples alone, in a directory of their own for the white-only
# run (-g takes a directory to walk, whatever its help says).
tar -C "$TOOLS" -xzf "$TOOLS/blazehttp-v0.3.0.tar.gz" blazehttp-0.3.0/testcases 2>/dev/null
tar -C "$TOOLS/blazehttp-0.3.0" -czf - testcases | ssh "$CLIENT" 'tar -xzf - -C blaze && cd blaze/testcases && mkdir -p ../white && find . -name "*.white" -print0 | tar --null -T - -cf - | tar -xf - -C ../white'
ALL=
if [ -n "${BLAZE_SAMPLE:-}" ]; then
  validate_uint "$BLAZE_SAMPLE" BLAZE_SAMPLE
  printf -v cmd 'cd blaze && rm -rf white sample && mkdir white sample && cd testcases && { find . -name "*.black" | sort | head -n %q; find . -name "*.white" | sort | head -n %q; } | tar -T - -cf - | tar -xf - -C ../sample && cd ../sample && find . -name "*.white" | tar -T - -cf - | tar -xf - -C ../white' \
    "$BLAZE_SAMPLE" "$BLAZE_SAMPLE"
  ssh -n "$CLIENT" "$cmd" || exit 1
  ALL="-g sample"
fi

# The summary BlazeHTTP prints (in Chinese): detection, false positives,
# accuracy, average time, as numbers.
summary() {
  python3 -I -c '
import json, re, sys
t = sys.stdin.read()
def num(p, g=1):
    m = re.search(p, t)
    return float(m.group(g)) if m else None
print(json.dumps({
    "samples": num(r"总样本数量: (\d+)"), "errors": num(r"错误: (\d+)"),
    "detection_pct": num(r"检出率: ([\d.]+)%"), "black": num(r"恶意样本总数: (\d+)"), "black_blocked": num(r"正确拦截: (\d+)"),
    "fp_pct": num(r"误报率: ([\d.]+)%"), "white": num(r"正常样本总数: (\d+)"), "white_blocked": num(r"误报拦截: (\d+)"),
    "accuracy_pct": num(r"准确率: ([\d.]+)%"), "avg_ms": num(r"平均耗时: ([\d.]+)毫秒")}))'
}

# The rules behind the benign requests an engine blocked, from its log since
# byte $2 of file $1 (wafi's "WAF match ... rules=a,b"; ModSecurity's [id "n"]).
rules_since() {
  local cmd
  printf -v cmd 'sudo tail -c +%q %q 2>/dev/null' "$(( $2 + 1 ))" "$1"
  ssh -n "$PROXY" "$cmd" | python3 -I -c '
import collections, json, re, sys
ansi = re.compile(r"\x1b\[[0-9;]*m")
c = collections.Counter()
for line in sys.stdin:
    line = ansi.sub("", line)
    m = re.search(r"WAF match .*?rules=([0-9,]+)", line)
    ids = m.group(1).split(",") if m else re.findall(r"\[id \"(\d+)\"\]", line)
    for i in ids:
        # Scoring and bookkeeping rules are not why: the detections are.
        if not re.match(r"9[45]9\d{3}|98\d{4}|90[01]\d{3}", i):
            c[i] += 1
print(json.dumps(dict(c.most_common(20))))'
}
log_size() { ssh -n "$PROXY" "sudo stat -c %s $(printf %q "$1") 2>/dev/null || echo 0"; }

for engine in "$@"; do
  for level in ${LEVELS:-waf pl4}; do
    variant=$engine-$level
    use_proxy "$variant"
    case $engine in
      wafi) log=/var/log/bench-$variant.log ;;
      nginx) log=/var/log/nginx/error.log ;;
      *) log= ;;
    esac
    # official: as published (the probe picks the block status).
    printf -v cmd 'cd blaze && ./blazehttp-official -t %q -c %q -timeout 10000 %s 2>&1 | tail -6' "https://$TARGET" "$CONC" "$ALL"
    s=$(ssh -n "$CLIENT" "$cmd" | summary)
    echo "$s" | jq -c --arg e "$variant" '{kind: "blazehttp", engine: $e, mode: "official"} + .' | tee -a "$OUT/blazehttp.jsonl"
    # block403: judged by 403, Host: bench.test; every sample's status kept.
    printf -v cmd 'cd blaze && BLAZE_STATUS=1 ./blazehttp-eval -t %q -H bench.test -block 403 -c %q -timeout 10000 %s 2> status.txt | tail -6' \
      "https://$TARGET" "$CONC" "$ALL"
    s=$(ssh -n "$CLIENT" "$cmd" | summary)
    statuses=$(ssh -n "$CLIENT" 'awk "/^STATUS/ { k = (\$3 ~ /black\$/ ? \"black\" : \"white\"); n[k \" \" \$2]++ } END { for (x in n) print x, n[x] }" blaze/status.txt' \
      | jq -Rsc 'split("\n") | map(select(length > 0) | split(" ") | {key: (.[0] + "_" + .[1]), value: (.[2] | tonumber)}) | from_entries')
    echo "$s" | jq -c --arg e "$variant" --argjson st "${statuses:-{\}}" \
      '{kind: "blazehttp", engine: $e, mode: "block403"} + . + {statuses: $st,
        fp_per_10k: (if .white then (.white_blocked / .white * 10000 * 10 | round / 10) else null end)}' \
      | tee -a "$OUT/blazehttp.jsonl"
    # white: the benign samples alone, for the rules behind false positives.
    # (nginx: a variant logging at info, the level ModSecurity-nginx writes
    # rule matches at; the benchmark variants keep nginx's default.)
    if [ "$engine" = nginx ]; then
      log=/var/log/nginx/eval-$variant.log
      printf -v cmd 'sudo sh -c %q' "rm -f $log; sed '1i error_log $log info;' /etc/bench/$variant.conf > /etc/bench/$variant-log.conf"
      ssh -n "$PROXY" "$cmd"
      use_proxy "$variant-log"
    fi
    if [ -n "$log" ]; then
      before=$(log_size "$log")
      printf -v cmd 'cd blaze && ./blazehttp-eval -t %q -H bench.test -block 403 -c %q -timeout 10000 -g white 2>&1 | tail -6' \
        "https://$TARGET" "$CONC"
      s=$(ssh -n "$CLIENT" "$cmd" | summary)
      rules=$(rules_since "$log" "${before:-0}")
      echo "$s" | jq -c --arg e "$variant" --argjson r "${rules:-{\}}" \
        '{kind: "blazehttp_fp_rules", engine: $e, white: .white, white_blocked: .white_blocked, rules: $r}' \
        | tee -a "$OUT/blazehttp.jsonl"
    fi
  done
done
ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null
