#!/usr/bin/env bash
# E15 (docs/benchmarks/evaluation.md): AutoSpear and WAF-A-MoLE searching for SQL
# injection variants each WAF passes (mutation.py says how). Both tools'
# sources are fetched at run time, pinned by commit and SHA-256, and run on
# the client machine (their Python dependencies in a virtual environment
# there, the versions recorded in $OUT/mutation/pip-freeze.txt). Seeds: the
# SQL injection payloads of E9 (datasets.sh's files), N (60) of them.
# JSON lines in $OUT/mutation.jsonl; every seed's outcome, and the variant
# that passed, in $OUT/mutation/<engine>-<tool>.jsonl.
#
#   [RIG=7] [OUT=dir] [N=60] [TOOLS="autospear wafamole"] mutation.sh <engine>...
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
for engine in "$@"; do validate_name "$engine" engine; done
DATA=${DATA:-$HOME/wafi-work/testdata/mutation}
N=${N:-60} SEED=${SEED:-7}
validate_uint "$N" N; validate_uint "$SEED" SEED
read -r -a TOOLS <<< "${TOOLS:-autospear wafamole}"
mkdir -p "$OUT/mutation" "$DATA"
fetch() { # name, commit, sha256, repo
  local f="$DATA/$1-$2.tar.gz"
  [ -f "$f" ] || curl -sSfL -o "$f" "https://codeload.github.com/$4/tar.gz/$2" || return 1
  echo "$3  $f" | sha256sum -c --quiet || { echo "checksum mismatch: $f" >&2; return 1; }
  mkdir -p "$DATA/$1" && tar -xzf "$f" -C "$DATA/$1" --strip-components=1 --no-same-owner
}
fetch autospear 97e7163f8568440bdeb9ce58e918ea6fa7d0bc54 eee0998bc69ed05824393b2e57909f847eac229b5f42571d92de482dadcafcb6 u21h2/AutoSpear || exit 1
fetch wafamole 4a2cb9438f874ec0d09acaa04402174cc6334880 362cea80e20566c90162a9a8499f6b28eaa869730cdeb4b2d0da22ee17bfed17 AvalZ/WAF-A-MoLE || exit 1
python3 -I "$EVAL/lib/attackset.py" fetch "$HOME/wafi-work/testdata/evalx" > /dev/null || exit 1
rig_up
[[ " $* " == *"-rec "* ]] && { make_rec_variants || exit 1; }
ssh -n "$CLIENT" 'rm -rf ~/eval/mutation && mkdir -p ~/eval/mutation/sqli'
tar -C "$DATA" -czf "$OUT/mutation/tools.tgz" autospear wafamole
scp -q "$OUT/mutation/tools.tgz" "$EVAL/waf/mutation.py" "${CLIENT}:eval/mutation/"
scp -q "$HOME"/wafi-work/testdata/evalx/*sqli*.txt "${CLIENT}:eval/mutation/sqli/"
ssh -n "$CLIENT" 'set -e; cd ~/eval/mutation && tar xzf tools.tgz
  python3 -c "import ensurepip" 2> /dev/null || { sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv > /dev/null; }
  [ -x venv/bin/pip ] || { rm -rf venv; python3 -m venv venv; }
  venv/bin/pip install -q numpy sqlparse randomwords Levenshtein sql-metadata
  venv/bin/pip freeze' > "$OUT/mutation/pip-freeze.txt" || { echo "client setup failed" >&2; exit 1; }
printf -v cmd 'cd ~/eval/mutation && venv/bin/python mutation.py seeds sqli autospear seeds.jsonl --n %q --seed %q' "$N" "$SEED"
ssh -n "$CLIENT" "$cmd" || exit 1
scp -q "${CLIENT}:eval/mutation/seeds.jsonl" "$OUT/mutation/seeds.jsonl"
for engine in "$@"; do
  use_proxy "$engine"
  for tool in "${TOOLS[@]}"; do
    case $tool in autospear|wafamole) ;; *) echo "unknown tool: $tool" >&2; exit 2 ;; esac
    printf -v cmd 'cd ~/eval/mutation && AUTOSPEAR=autospear WAFAMOLE=wafamole venv/bin/python mutation.py run seeds.jsonl %q %q out.jsonl --seed %q' \
      "$TARGET:443" "$tool" "$SEED"
    ssh -n "$CLIENT" "$cmd" | tail -1 | sed "s/^/$engine $tool: /"
    scp -q "${CLIENT}:eval/mutation/out.jsonl" "$OUT/mutation/$engine-$tool.jsonl"
    python3 -I "$EVAL/waf/mutation.py" summarize "$OUT/mutation/$engine-$tool.jsonl" "$engine" "$tool" | tee -a "$OUT/mutation.jsonl"
  done
done
