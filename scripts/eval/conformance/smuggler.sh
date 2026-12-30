#!/usr/bin/env bash
# C8 (docs/benchmarks/evaluation.md): a public smuggling scanner beside our own probes
# (smuggle.sh): defparam/smuggler (pinned commit, SHA-256 checked), its
# default and exhaustive Transfer-Encoding mutation sets, through each
# proxy to the backend's nginx. Smuggler sends each mutation as a CL.TE and
# a TE.CL timing probe and reports it OK, DISCONNECTED (the proxy closed:
# refused), or a potential desync. It is timing-based and its authors warn
# of false positives and negatives: a potential finding is checked by hand
# (It runs on the client with its own lib/ on the path, so not with -I.)
# (smuggle.py's backend log) before it counts.
#
#   RIG=n [OUT=dir] smuggler.sh [engine...]   (default: every plain engine)
#   CONFIGS: smuggler's mutation sets ("default exhaustive")
#
# Output: $OUT/smuggler/<engine>-<config>.log and one line per engine and
# config in $OUT/smuggler.jsonl: mutations OK (of them refused with 4xx to
# both probes), disconnected, potential
# CL.TE and TE.CL, and the potential ones' names.
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
COMMIT=2be871e6151ce85167a277fab21c74c851d8b20b
SHA256=b90437bb161a1ab4a1ed3decdc7d803a844d7bfdf4684801afeb0d5cd7d7a059
TOOLS=$HOME/wafi-work/tools/smuggler
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=("${PLAIN_ENGINES[@]}")
for engine in "${ENGINES[@]}"; do validate_name "$engine" engine; done
read -r -a CONFIG_LIST <<< "${CONFIGS:-default exhaustive}"
for config in "${CONFIG_LIST[@]}"; do
  case $config in default|exhaustive) ;; *) echo "unknown config: $config" >&2; exit 2 ;; esac
done
if [ ! -f "$TOOLS/smuggler-$COMMIT/smuggler.py" ]; then
  mkdir -p "$TOOLS"
  curl -fsSL -o "$TOOLS/s.tgz.part" "https://github.com/defparam/smuggler/archive/$COMMIT.tar.gz"
  printf '%s  %s\n' "$SHA256" "$TOOLS/s.tgz.part" | sha256sum -c - > /dev/null || exit 1
  tar -xz -f "$TOOLS/s.tgz.part" -C "$TOOLS" && rm -f "$TOOLS/s.tgz.part"
fi
rig_up
trap 'ssh -n "$PROXY" "sudo bench-proxy stop < /dev/null" > /dev/null 2>&1' EXIT
ssh -n "$CLIENT" 'rm -rf smuggler && mkdir -p smuggler'
scp -q -r "$TOOLS/smuggler-$COMMIT"/* "$CLIENT:smuggler/"
# Its client speaks TLS 1.2 only; the proxies here take TLS 1.3 alone.
ssh -n "$CLIENT" "sed -i 's/ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)/ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); self.context.check_hostname = False; self.context.verify_mode = ssl.CERT_NONE/' smuggler/lib/EasySSL.py"
mkdir -p "$OUT/smuggler"
for engine in "${ENGINES[@]}"; do
  use_proxy "$engine"
  for config in "${CONFIG_LIST[@]}"; do
    printf -v cmd 'cd smuggler && timeout 3600 python3 smuggler.py -u %q -v bench.test -t 4 --no-color -c %q.py -l %q > /dev/null 2>&1; cat %q' \
      "https://$TARGET/" "$config" "$engine-$config.log" "$engine-$config.log"
    ssh -n "$CLIENT" "$cmd" > "$OUT/smuggler/$engine-$config.log"
    python3 -I - "$OUT/smuggler/$engine-$config.log" "$engine" "$config" <<'PY' | tee -a "$OUT/smuggler.jsonl" | cut -c1-240
import json, re, sys
ok = disc = refused = 0
clte, tecl = [], []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.match(r"\[(.+?)\]\s*:\s*(.*)", line.strip())
    if not m or m.group(1) == "CRITICAL":
        continue
    name, msg = m.groups()
    if msg.startswith("OK"):
        ok += 1
        # Both probes answered 4xx: refused rather than forwarded.
        if re.search(r"TECL: [0-9.]+ - 4\d\d\) \(CLTE: [0-9.]+ - 4\d\d\)", msg):
            refused += 1
    elif msg.startswith("DISCONNECTED"):
        disc += 1
    elif "Potential CLTE" in msg:
        clte.append(name)
    elif "Potential TECL" in msg:
        tecl.append(name)
print(json.dumps({"kind": "smuggler", "engine": sys.argv[2], "config": sys.argv[3], "ok": ok,
                  "disconnected": disc, "refused_4xx": refused, "potential_clte": len(clte), "potential_tecl": len(tecl),
                  "potential": clte + tecl}))
PY
  done
done
