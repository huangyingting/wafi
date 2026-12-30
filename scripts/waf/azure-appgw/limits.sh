#!/usr/bin/env bash
# What each engine does with large request bodies (docs/benchmarks/evaluation.md,
# "Azure Application Gateway WAF"): one SQL injection placed at a given
# offset of a JSON body or of a urlencoded form, and a multipart file
# upload of a given size; the status each engine answers (403 blocked, 413
# refused as too large, 200 passed, ...). One JSON line per probe in
# $OUT/limits.jsonl.
#
#   RIG=n OUT=dir limits.sh [engine...]   (default: appgw-waf wafi-waf nginx-waf)
set -uo pipefail
source "$(dirname "$0")/../../eval/lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=(appgw-waf wafi-waf nginx-waf)
for e in "${ENGINES[@]}"; do validate_name "$e" engine; done
rig_up
# The probes run on the client: bodies are made there.
cat > "$OUT/.limits-client.sh" <<'CLIENT'
#!/usr/bin/env bash
set -u
engine=$1 target=$2
attack="1' UNION SELECT password FROM users--"
probe() { # kind offset_kib body_file content_type
  local code
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 60 --resolve "bench.test:443:$target" \
    -H "Content-Type: $4" --data-binary "@$3" "https://bench.test/submit")
  printf '{"kind":"limits","engine":"%s","probe":"%s","offset_kib":%s,"bytes":%s,"status":%s}\n' \
    "$engine" "$1" "$2" "$(stat -c %s "$3")" "${code:-0}"
}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for kib in 0 8 64 120 136 256 1024 1900 2100; do
  # JSON: filler fields of plain words, then the attack.
  python3 -I -c "
import json,sys
kib=int(sys.argv[1]); pad='alpha order delivery note '*40
d={}; i=0
while len(json.dumps(d))<kib*1024: d['f%d'%i]=pad; i+=1
d['q']=sys.argv[2]; sys.stdout.write(json.dumps(d))" "$kib" "$attack" > "$tmp/j"
  probe json "$kib" "$tmp/j" application/json
  python3 -I -c "
import sys,urllib.parse as u
kib=int(sys.argv[1]); pad='alpha+order+delivery+note+'*40
parts=[]; n=0
while n<kib*1024: p='f%d=%s'%(len(parts),pad); parts.append(p); n+=len(p)+1
parts.append('q='+u.quote_plus(sys.argv[2])); sys.stdout.write('&'.join(parts))" "$kib" "$attack" > "$tmp/f"
  probe form "$kib" "$tmp/f" application/x-www-form-urlencoded
done
# Multipart: a file part of the given size (zeros), then a field with the attack.
for mib in 1 10 100; do
  b=----wafibench
  { printf -- '--%s\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\n' $b
    head -c $((mib * 1048576)) /dev/zero
    printf -- '\r\n--%s\r\nContent-Disposition: form-data; name="q"\r\n\r\n%s\r\n--%s--\r\n' $b "$attack" $b; } > "$tmp/m"
  probe multipart $((mib * 1024)) "$tmp/m" "multipart/form-data; boundary=$b"
done
CLIENT
scp -q "$OUT/.limits-client.sh" "$CLIENT:limits-client.sh"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  printf -v cmd 'bash limits-client.sh %q %q' "$engine" "$TARGET"
  ssh -n "$CLIENT" "$cmd" | tee -a "$OUT/limits.jsonl"
done
use_proxy stop
